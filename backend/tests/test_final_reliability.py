import asyncio
import gzip
from hashlib import sha256
import json
import socket
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import create_engine

from backend.app import analyst, jobs, passive_zap, reports, store, zap_runtime
from backend.app.finding_guidance import review_context
from backend.app.ml.experiment_impact import nvd_records


@pytest.mark.skipif(not hasattr(socket, "SO_EXCLUSIVEADDRUSE"), reason="Windows managed service")
def test_busy_managed_port_is_not_touched():
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        assert zap_runtime._loopback_port(port) != port
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            pass


def test_managed_runtime_publishes_only_verified_service_and_releases_child(monkeypatch, tmp_path):
    async def check(version):
        stopped = asyncio.Event()
        started = asyncio.Event()
        returned = asyncio.Event()
        process = SimpleNamespace(returncode=None, wait=stopped.wait)

        async def launch(_args):
            started.set()
            return process

        async def health(settings):
            assert settings == (12345, "test-key") and zap_runtime.settings() is None
            await returned.wait()
            return {"version": version}

        async def stop(child):
            assert child is process
            child.returncode = 0
            stopped.set()

        monkeypatch.setattr(zap_runtime, "DIRECTORY", tmp_path)
        monkeypatch.setattr(zap_runtime, "enabled", lambda: True)
        monkeypatch.setattr(zap_runtime, "_prepare", lambda *args: ([], (12345, "test-key")))
        monkeypatch.setattr(zap_runtime, "_launch", launch)
        monkeypatch.setattr(zap_runtime, "stop_process", stop)
        monkeypatch.setattr(passive_zap, "health", health)
        worker = asyncio.create_task(zap_runtime._serve(8091))
        await started.wait()
        assert zap_runtime.settings() is None
        returned.set()
        await asyncio.sleep(0)
        if version == zap_runtime.VERSION:
            assert zap_runtime.settings()[0] == 12345
            worker.cancel()
            with pytest.raises(asyncio.CancelledError):
                await worker
        else:
            with pytest.raises(OSError, match="Unexpected"):
                await worker
        assert stopped.is_set() and zap_runtime.settings() is None
        assert not list(tmp_path.iterdir())

    asyncio.run(check("9.9"))
    asyncio.run(check(zap_runtime.VERSION))


def test_restart_recovers_interrupted_rows_and_summary_preserves_order(monkeypatch, tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'run.sqlite3').as_posix()}")
    monkeypatch.setattr(store, "engine", engine)
    try:
        store.initialize()
        older = jobs.create("https://one.example/", "quick", "Offline fixture", [])
        newer = jobs.create("https://two.example/", "quick", "Offline fixture", [])
        older.update(created="2020-01-01T00:00:00Z", status="Complete", findings=[{"title": "Test"}])
        for item in (older, newer):
            store.save(item)
        store.initialize()
        assert store.get(newer["id"])["status"] == "Stopped"
        assert store.get(older["id"])["status"] == "Complete"
        assert [row["count"] for row in store.history_summary()] == [0, 1]
        assert store.history_summary(1, 1)[0]["id"] == older["id"]
        assert store.history_summary(offset=1)[0]["target"] == older["target"]
    finally:
        engine.dispose()


def test_nvd_holdout_filters_non_independent_and_duplicate_records(tmp_path):
    def row(number, text, *, source="nvd@nist.gov", conf="NONE"):
        return {"cve": {"id": str(number), "descriptions": [{"lang": "en", "value": text}],
                        "configurations": [{"nodes": [{"cpeMatch": [
                            {"vulnerable": True, "criteria": "cpe:2.3:a:training:fixture:*"}
                        ]}]}],
                        "metrics": {"cvssMetricV31": [{"type": "Primary", "source": source, "cvssData": {
                            "availabilityImpact": "HIGH", "confidentialityImpact": conf, "integrityImpact": "NONE",
                        }}]}}}
    keeper = "The background scheduler halts processing asynchronous work permanently."
    overlap = "The catalog contains exactly the same normalized description."
    records = [row(1, keeper), row(2, keeper), row(3, overlap),
               row(4, keeper, source="other@example.org"), row(5, keeper, conf="LOW")]
    raw = json.dumps({"vulnerabilities": records}).encode()
    path, metadata = tmp_path / "feed.gz", tmp_path / "feed.meta"
    path.write_bytes(gzip.compress(raw))
    metadata.write_text(f"size:{len(raw)}\nsha256:{sha256(raw).hexdigest()}\nlastModifiedDate:fixture\n")
    outside, provenance = nvd_records(path, metadata, [overlap])
    assert [(row["id"], row["label"]) for row in outside] == [("1", "Availability")]
    assert sum(provenance["exclusions"].values()) == len(records) - 1
    metadata.write_text(f"size:{len(raw)}\nsha256:invalid")
    with pytest.raises(ValueError, match="published metadata"):
        nvd_records(path, metadata, [])


def test_ollama_malformed_frame_falls_back_without_showing_thinking(monkeypatch):
    async def installed():
        return ["local-model"]

    def transport(request):
        assert json.loads(request.content)["think"] is False
        return httpx.Response(200, text='{"message":{"thinking":"private model trace"}}\n{"message":null}\n')

    client = httpx.AsyncClient(transport=httpx.MockTransport(transport))
    monkeypatch.setattr(analyst, "models", installed)
    monkeypatch.setattr(analyst.httpx, "AsyncClient", lambda **opts: client)
    finding = {"title": "Header absent", "category": "Headers", "evidence": "Header missing",
               "remediation": "Set the header."}

    async def collect():
        return [part async for part in analyst.answer(finding, "explain", "local-model")]

    result = asyncio.run(collect())
    assert len(result) == 1 and result[0][0] == "Rule-based guidance"
    assert "Header missing" in result[0][1] and "private model trace" not in result[0][1]


def test_report_layout_includes_branding_and_safe_wrapped_fixture():
    item = jobs.create("https://example.test/" + "a" * 350, "demo", "Local fixture", [])
    item["status"] = "Complete"
    for executive in (False, True):
        pdf, content_type = reports.render(item, "pdf", executive=executive)
        assert pdf.startswith(b"%PDF") and b"CyberGuard AI" in pdf
        assert content_type == "application/pdf"
    advisory = {"limitation": "", "status_label": "Advisory", "findings": {
        "sample": {"category": None, "status_label": "Abstained", "model_id": "linear-svm"},
    }}
    rows = list(reports.impact_lines(advisory, [{"id": "sample", "title": "Sample"}], executive=False))
    assert rows[-1] == "Sample [sample] | Abstained | linear-svm"


def test_explanations_honor_operator_decision_over_due_date_and_duplicate_link():
    finding = {"id": "a", "resource": "https://example.test/", "method": "GET", "confidence": "High",
               "status": "Observed", "severity": "Low", "remediation_task": {"state": "Open", "due": "2020-01-01"}}
    job = {"profile": "quick", "findings": [finding]}
    assert review_context(job, finding)["priority"] == "Overdue remediation"
    finding["remediation_task"]["state"] = "Verified"
    assert review_context(job, finding)["priority"] == "Verified in retest"
    finding["duplicate_review"] = {"primary_id": "b"}
    finding["status"] = "False positive"
    assert review_context(job, finding)["priority"] == "Operator decision recorded"
    assert finding["severity"] == "Low" and finding["duplicate_review"]["primary_id"] == "b"
