
"""Offline regression tests for report intake and durable review decisions."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import sqlite3
from uuid import uuid4

import pytest

from backend.app import jobs, store
from backend.app.evidence_store import EvidenceLibrary, ReviewConflict
from backend.app.gemini_education import classify
from test_app import client
from test_evidence_review import job, pdf_content


def upload(client, data):
    text = data if isinstance(data, str) else json.dumps(data)
    return client.post("/api/artifacts", json={"mode": "artifact", "asset": "Phase 2 fixture",
                                               "authorized": True, "content": text})


def test_npm_audit_normalizes_only_supported_fields(client):
    report = {"auditReportVersion": 2, "vulnerabilities": {
        "@example/widget": {"name": "@example/widget", "severity": "moderate", "via": ["marker-secret-via"],
                            "fixAvailable": {"marker-secret-fix": True}},
    }}
    response = upload(client, report)
    assert response.status_code == 201
    item = response.json()
    assert item["requests"] == 0 and "marker-secret" not in response.text
    finding, = item["findings"]
    assert finding["severity"] == "Medium" and finding["confidence"] == "Unverified"
    assert finding["source_locator"] == "/vulnerabilities/@example~1widget"
    exported = client.get(f"/api/jobs/{item['id']}/reports/json")
    assert "marker-secret" not in exported.text and finding["evidence_id"] in exported.text


def test_cyclonedx_normalizes_inventory_without_asserting_vulnerabilities(client):
    raw = {"type": "library", "name": "widget", "version": "2.0",
           "properties": [{"name": "secret", "value": "marker-secret"}]}
    response = upload(client, {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                               "components": [raw, raw, {"type": "application", "name": "sample"}],
                               "vulnerabilities": [{"id": "marker-secret"}]})
    assert response.status_code == 201
    item = response.json()
    inventory = item["artifact"]["inventory"]
    assert not item["findings"] and item["requests"] == 0 and "marker-secret" not in response.text
    assert inventory["reported"] == 3 and inventory["normalized_display_rows"] == 2
    assert inventory["components"][0] == {"type": "library", "name": "widget", "version": "2.0",
                                         "source_locator": "/components/0"}


@pytest.mark.parametrize("document", [
    '{"bomFormat":"CycloneDX","bomFormat":"CycloneDX","specVersion":"1.6"}',
    {"runs": [], "auditReportVersion": 2},
    {"auditReportVersion": True, "vulnerabilities": {}},
    {"auditReportVersion": 2, "vulnerabilities": {"test": {"severity": ["high"]}}},
    {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": True},
    {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": "invalid"},
])
def test_invalid_artifacts_leave_no_assessment(client, document):
    before = client.get("/api/jobs").json()
    assert upload(client, document).status_code == 422
    assert client.get("/api/jobs").json() == before


def test_sarif_redacted_paths_do_not_merge_distinct_evidence(client):
    def row(uri):
        return {"ruleId": "RULE-one", "level": "warning", "message": {"text": "private marker"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 2}}}]}
    one, two = row("file:///private/first.py"), row("file:///private/second.py")
    response = upload(client, {"version": "2.1.0", "runs": [{"results": [one, one, two]}, {"results": [one]}]})
    assert response.status_code == 201
    item = response.json()
    assert item["artifact"]["inventory"]["deduplicated"] == 1
    assert len({finding["id"] for finding in item["findings"]}) == 3
    assert [f["source_locator"] for f in item["findings"]] == ["/runs/0/results/0", "/runs/0/results/2", "/runs/1/results/0"]
    assert all(f["resource"] == "Imported result:2" for f in item["findings"])
    assert "first.py" not in response.text and "private marker" not in response.text


def test_review_conflict_history_and_matching_executive_export(client):
    item = upload(client, {"auditReportVersion": 2, "vulnerabilities": {"widget": {"severity": "high"}}}).json()
    endpoint = f"/api/jobs/{item['id']}"
    finding = item["findings"][0]["id"]
    data = {"finding": finding, "status": "False positive", "expected_version": 0, "reason": "Rule does not apply"}
    assert client.post(endpoint + "/findings/review", json=data).status_code == 200
    assert client.post(endpoint + "/findings/review", json=data).status_code == 409
    updated = client.post(endpoint + "/findings/review", json={**data, "expected_version": 1}).json()
    assert len(updated["findings"][0]["history"]) == 1
    assert updated["findings"][0]["history"][0]["reason"] == data["reason"]
    technical = client.get(endpoint + "/reports/html").text
    executive = client.get(endpoint + "/reports/html?view=executive")
    pdf = client.get(endpoint + "/reports/pdf?view=executive")
    assert "-executive.html" in executive.headers["content-disposition"]
    for expected in ("High: 1", "False positive: 1", "0 HTTP requests", "Reported severity and advisory applicability"):
        assert expected in executive.text
    assert item["id"] in executive.text and "High: 1" in technical and "High: 1" in pdf_content(pdf.content)
    assert client.get(endpoint + "/reports/csv?view=executive").status_code == 422
    assert client.get("/api/jobs?limit=1&offset=1").json() == []
    assert client.get("/api/jobs?limit=201").status_code == 422


def test_parallel_assessment_edits_serialize_and_failed_edit_rolls_back(client):
    item = upload(client, {"auditReportVersion": 2, "vulnerabilities": {}}).json()
    def append(n):
        return store.mutate(item["id"], lambda saved: saved["errors"].append(f"event {n}"))
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(append, range(8)))
    def broken(record):
        record["errors"].append("not committed")
        raise RuntimeError("synthetic interrupted edit")
    with pytest.raises(RuntimeError):
        store.mutate(item["id"], broken)
    errors = store.get(item["id"])["errors"]
    assert sorted(error for error in errors if error.startswith("event")) == [f"event {n}" for n in range(8)]
    assert "not committed" not in errors


def test_storage_error_response_has_no_backend_exception(client, monkeypatch):
    def unavailable(*_args, **_kwargs):
        raise sqlite3.OperationalError("private-storage-error-marker")
    monkeypatch.setattr(store, "list_jobs", unavailable)
    response = client.get("/api/jobs")
    assert response.status_code == 503
    assert "Local storage" in response.text and "private-storage-error-marker" not in response.text


def test_batch_deduplication_uses_effective_environment(client, monkeypatch, tmp_path):
    monkeypatch.setenv("CYBERGUARD_EVIDENCE_DB", str(tmp_path / "library.sqlite3"))
    sample = job(profile="demo", findings=[])
    store.save(sample)
    result = client.post("/api/evidence/batch", json={"records": [
        {"assessment_id": sample["id"]}, {"assessment_id": sample["id"], "environment": "Demo"},
    ], "preview": False})
    assert [item["status"] for item in result.json()["items"]] == ["Saved", "Duplicate selection"]
    assert len(client.get("/api/evidence/records").json()) == 1


def test_followup_coverage_history_and_legacy_snapshot(tmp_path):
    library = EvidenceLibrary(tmp_path / "library.sqlite3")
    earlier = job(findings=[])
    baseline = library.import_job(earlier, "Private")["revision_id"]
    library.decide(baseline, "response_count", 0, "Accepted", "Matched saved value")
    task = library.assign(baseline, "response_count", "Owner 1", "2027-01-10")
    later = {**earlier, "id": str(uuid4()), "created": "2026-12-02T10:00:00+00:00"}
    weak = library.import_job({**later, "responses": earlier["responses"][:1]}, "Private")["revision_id"]
    library.decide(weak, "response_count", 0, "Accepted", "Matched saved value")
    with pytest.raises(ValueError, match="matching recorded path"):
        library.close_followup(task["id"], weak, 0)
    comparable = library.import_job(later, "Private")["revision_id"]
    with pytest.raises(ValueError, match="self-reviewed"):
        library.close_followup(task["id"], comparable, 0)
    library.decide(comparable, "response_count", 0, "Accepted", "Matched saved value")
    closed = library.close_followup(task["id"], comparable, 0)
    archived = library.snapshot(baseline)
    with pytest.raises(ReviewConflict):
        library.reopen_followup(task["id"], 0, "Evidence recheck needed")
    reopened = library.reopen_followup(task["id"], 1, "Evidence recheck needed")
    assert closed["closure_revision"] == comparable and reopened["closure_revision"] is None
    assert [event["status"] for event in reopened["history"]] == ["Closed", "Open"]
    assert reopened["history"][-1]["revision"] == comparable
    restarted = EvidenceLibrary(library.path)
    assert restarted.followups(baseline) == [reopened]
    assert restarted.report(archived.id).followups[0].status == "Closed"


def test_urdu_script_translation_retains_point_count():
    prior = classify("Explain CSP in 3 points")
    result = classify("Ab isi jawab ko Urdu script mein likho.", {"education": prior.metadata()})
    assert (result.language, result.action, result.formatting.layout, result.formatting.count) == (
        "ur", "translate", "bullets", 3)


@pytest.mark.parametrize("profile, expected, dns", [
    ("quick", ("https://phase2.example/",), False),
    ("comprehensive", ("http://phase2.example/", "https://phase2.example/"), True),
    ("private", ("https://phase2.example/",), False),
])
def test_network_profile_orchestration_without_socket_access(monkeypatch, client, profile, expected, dns):
    observed, lookups, resolutions = [], [], []
    async def resolve(host, port):
        resolutions.append((host, port))
        return "192.0.2.1"
    async def receive(url, address, sent):
        observed.append((url, address))
        sent()
        if url.startswith("http:"):
            return 301, [("location", "https://phase2.example/")], b"", None, 0.1
        return 200, [("content-type", "text/html")], b"", None, 0.1
    async def dns_summary(host):
        lookups.append(host)
        return {"A": 1}
    monkeypatch.setattr(jobs, "resolve", resolve)
    monkeypatch.setattr(jobs, "receive", receive)
    monkeypatch.setattr(jobs, "dns_summary", dns_summary)
    item = jobs.create("https://phase2.example/", profile, "synthetic", [])
    active = jobs.ActiveJob(item, private_address="10.0.0.10" if profile == "private" else None)
    active.gate.set()
    asyncio.run(jobs.run(active))
    assert item["status"] == "Complete" and item["requests"] == len(expected)
    assert tuple(url for url, _ in observed) == expected
    assert lookups == (["phase2.example"] if dns else [])
    if profile == "private":
        assert observed[0][1] == "10.0.0.10" and not resolutions

def test_compose_yaml_handles_common_dialect_without_execution(client):
    content = """services:
  worker:
    image: marker-secret.registry/team/image
    privileged: true
    network_mode: host
  api:
    image: example
    privileged: false
    pid: host
"""
    response = client.post("/api/artifacts", json={"mode": "container", "asset": "Compose fixture",
                                                   "content": content, "authorized": True})
    assert response.status_code == 201
    item = response.json()
    assert item["artifact"]["inventory"] == {"format": "Compose YAML", "services": 2}
    assert {finding["rule"] for finding in item["findings"]} == {"compose-privileged", "compose-network_mode", "compose-pid"}
    assert "marker-secret" not in response.text and item["requests"] == 0


@pytest.mark.parametrize("content", [
    "services:\n  app: &unsafe {privileged: true}\n  duplicate: *unsafe",
    "services:\n  worker: {privileged: true, privileged: false}",
    "services:\n  worker: !unsafe {}",
    "services:\n  first: {}\n---\nservices:\n  second: {}",
])
def test_compose_ambiguous_or_unsupported_yaml_is_rejected(client, content):
    response = client.post("/api/artifacts", json={"mode": "container", "asset": "Compose fixture",
                                                   "content": content, "authorized": True})
    assert response.status_code == 422 and client.get("/api/jobs").json() == []


def test_research_manifest_without_model_training(tmp_path):
    pytest.importorskip("sklearn")
    from backend.app.ml.train import group_split, load_dataset, manifest

    dataset = tmp_path / "fixture.csv"
    rows = ["source_group,category,method,https,status_code,evidence_count,header_present,severity,confidence,false_positive,priority"]
    for group in range(6):
        for index in range(4):
            label = "low" if index % 2 else "medium"
            rows.append(f"group-{group},headers,GET,true,200,1,true,{label},{label},no,{label}")
    dataset.write_text("\n".join(rows), encoding="utf-8")
    records, features = load_dataset(dataset)
    _, _, train, test = group_split(records, features)
    assert not train & test
    output = manifest(dataset, records, features)
    assert output == manifest(dataset, records, features)
    assert sum(output["label_support"]["severity"]["test"].values()) == output["test_rows"]
    assert not any(group in json.dumps(output) for group in train | test)


def test_registered_loopback_runs_end_to_end_against_benign_fixture(client, monkeypatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    from test_app import wait_completed
    seen = []

    class Fixture(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as fixture:
        origin = f"http://localhost:{fixture.server_port}"
        monkeypatch.setenv("LOCAL_LAB_SCOPES", json.dumps({origin: "127.0.0.1"}))
        background = Thread(target=fixture.serve_forever, daemon=True)
        background.start()
        try:
            response = client.post("/api/jobs", json={"profile": "private", "target": origin})
            assert response.status_code == 201
            result = wait_completed(client, response.json()["id"])
        finally:
            fixture.shutdown()
            background.join()
    assert result["local_lab"] and result["requests"] == 1 and seen == ["/"]
    assert result["responses"][0]["status"] == 200 and result["dns"] == {}


def test_followup_rejects_later_import_of_older_capture(tmp_path):
    library = EvidenceLibrary(tmp_path / "library.sqlite3")
    earlier = job(collection_time="2026-12-01T09:00:00+00:00")
    baseline = library.import_job(earlier, "Private")["revision_id"]
    library.decide(baseline, "response_count", 0, "Accepted", "Matched saved value")
    task = library.assign(baseline, "response_count", "Owner 1", "2027-01-10")
    older_capture = {**earlier, "id": str(uuid4()), "created": "2026-12-02T10:00:00+00:00",
                     "collection_time": "2026-11-30T10:00:00+00:00"}
    current = library.import_job(older_capture, "Private")["revision_id"]
    library.decide(current, "response_count", 0, "Accepted", "Matched saved value")
    with pytest.raises(ValueError, match="later collected evidence"):
        library.close_followup(task["id"], current, 0)
