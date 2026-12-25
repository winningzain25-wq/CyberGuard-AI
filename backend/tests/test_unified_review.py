"""Control the HTTP and ZAP inputs while exercising the unified application routes."""
import json

import pytest

from backend.app import passive_zap, reports, store
from backend.app.jobs import create, now
from test_app import client
from test_live_config import completed, fixture
from test_passive_sync import ALERT, TARGET, approved, zap_service


def test_demo_runs_offline_and_downloads_saved_pdf(client, monkeypatch):
    async def no_network(*_args, **_kwargs):
        pytest.fail("A synthetic run accessed a live service")

    monkeypatch.setattr("backend.app.jobs.receive", no_network)
    monkeypatch.setattr(passive_zap, "fetch", no_network)
    monkeypatch.setenv("CYBERGUARD_EXPERIMENTAL_ML", "1")
    path, item = completed(client, client.post("/api/jobs", json={"profile": "demo", "unified": True}))
    assert item["requests"] == 0 and item["unified"]["configuration"] == "synthetic"
    assert item["unified"]["pdf"] == "ready"
    assert item["zap_sync"]["state"] == "synthetic"
    assert item["impact_snapshot"]["findings"]
    hsts = next(row for row in item["findings"] if row["rule"] == "hsts")
    assert [row["source_tool"] for row in hsts["observations"]] == ["Synthetic HTTP fixture", "Synthetic ZAP-format fixture"]
    assert not any(row.get("historical_references") for row in item["findings"])
    assert item["id"] in [row["id"] for row in client.get("/api/jobs").json()]
    stored = store.prepared_pdf(item["id"])
    assert stored.startswith(b"%PDF")
    monkeypatch.setattr(reports, "render", lambda *_a, **_k: pytest.fail("Download attempted to render again"))
    assert client.get(path + "/prepared-pdf").content == stored
    assert client.get(path + "/findings/" + hsts["id"] + "/impact").json() == item["impact_snapshot"]["findings"][hsts["id"]]


def test_live_configuration_completes_without_zap(client, monkeypatch):
    monkeypatch.delenv("CYBERGUARD_ZAP_PORT", raising=False)
    monkeypatch.delenv("CYBERGUARD_ZAP_API_KEY", raising=False)
    with fixture(headers=[("Content-Type", "text/html"), ("Set-Cookie", "private-cookie=fixture-secret")]) as (origin, hits):
        monkeypatch.setenv("LOCAL_LAB_SCOPES", json.dumps({origin: "127.0.0.1"}))
        path, item = completed(client, client.post("/api/jobs", json={
            "target": origin, "profile": "private", "unified": True,
        }))
        assert hits == ["/"] and item["requests"] == 1
        assert item["unified"]["configuration"] == "reviewed" and item["unified"]["pdf"] == "ready"
        assert item["zap_sync"]["state"] == "unavailable" and item["zap_sync"]["connection"] == "disabled"
        assert item["verification"]["evidence_eligibility"] == "eligible"
        assert "fixture-secret" not in json.dumps(item) and "private-cookie" not in json.dumps(item)
        assert any(area["state"] == "not tested" for area in item["unified"]["coverage"])
        assert item["findings"] and all(row["observations"] for row in item["findings"])
        assert client.get(path + "/prepared-pdf").headers["content-type"] == "application/pdf"


@pytest.mark.parametrize("traffic", [0, 2])
def test_missing_http_never_substitutes_zap_session_history(client, monkeypatch, traffic):
    async def offline(*_):
        raise OSError("controlled transport failure")

    monkeypatch.setattr("backend.app.jobs.resolve", offline)
    with zap_service(traffic=traffic, interrupted=True) as (port, calls):
        approved(monkeypatch, port)
        posted = client.post("/api/jobs", json={"target": TARGET, "profile": "quick", "unified": True})
        path, item = completed(client, posted, timeout=45)
        assert item["unified"]["configuration"] == "unavailable" and item["unified"]["pdf"] == "ready"
        assert item["requests"] == 0 and not item["responses"] and not item["findings"]
        assert item["status"] == "Failed"
        assert item["zap_sync"]["state"] == "insufficient-evidence"
        assert item["zap_sync"]["connection"] == "connected"
        assert [row[0] for row in calls] == [passive_zap.VERSION_PATH]
        assert client.get(path + "/prepared-pdf").is_success


def test_old_evidence_links_use_exact_project_target_and_finding(client, monkeypatch):
    from backend.app.assessment import finding

    async def address(*_):
        return ("127.0.0.1", 443)

    async def response(_url, _address, sent):
        sent()
        return 200, [("Content-Type", "text/html")], b"OK", None, 1

    monkeypatch.setattr("backend.app.jobs.resolve", address)
    monkeypatch.setattr("backend.app.jobs.receive", response)

    def past(project, target):
        item = create(target, "quick", project, [])
        item.update(status="Complete", created="2025-01-01T00:00:00+00:00", finished=now())
        item["findings"].append(finding("hsts", "A prior HSTS observation", "Low", "Headers", target, "Previous observation", "Review"))
        item["findings"][0]["status"] = "False positive"
        store.save(item)
        return item

    same = past("Default workspace", TARGET)
    other_project = past("Other project", TARGET)
    other_target = past("Default workspace", TARGET + "elsewhere")
    with zap_service(alert={**ALERT, "alertRef": "10035-1"}) as (port, calls):
        approved(monkeypatch, port)
        path, item = completed(client, client.post("/api/jobs", json={
            "target": TARGET, "profile": "quick", "unified": True,
        }), timeout=45)
    assert item["requests"] == 1 and item["zap_sync"]["state"] == "unsupported"
    assert item["zap_sync"]["version"] == "2.17.0"
    assert [row[0] for row in calls] == [passive_zap.VERSION_PATH]
    report = client.get(path + "/reports/html")
    assert "ZAP requires a recorded HTTP exchange" in report.text
    assert "session information | not tested" in report.text
    assert not any(row["rule"] == "zap-passive-10035-1" for row in item["findings"])
    hsts = next(row for row in item["findings"] if row["rule"] == "hsts")
    assert hsts["status"] == "Observed"
    assert [row["source_tool"] for row in hsts["observations"]] == ["CyberGuard HTTP configuration review"]
    assert [row["assessment_id"] for row in hsts["historical_references"]] == [same["id"]]
    for baseline in (same, other_project, other_target):
        assert store.get(baseline["id"])["findings"][0]["status"] == "False positive"



def test_pdf_failure_keeps_the_assessment_in_history(client, monkeypatch):
    def render_error(*_args, **_kwargs):
        raise RuntimeError("private render diagnostic")

    monkeypatch.setattr(reports, "render", render_error)
    path, item = completed(client, client.post("/api/jobs", json={"profile": "demo", "unified": True}))
    assert item["unified"]["pdf"] == "unavailable" and item["findings"]
    assert "private render diagnostic" not in json.dumps(item)
    assert client.get(path + "/prepared-pdf").status_code == 404


def test_unavailable_zap_service_keeps_configuration_and_pdf(client, monkeypatch):
    async def address(*_):
        return ("127.0.0.1", 443)

    async def response(_url, _address, sent):
        sent()
        return 200, [("Content-Type", "text/html")], b"OK", None, 1

    monkeypatch.setattr("backend.app.jobs.resolve", address)
    monkeypatch.setattr("backend.app.jobs.receive", response)
    with zap_service() as (port, _):
        approved(monkeypatch, port)
    path, item = completed(client, client.post("/api/jobs", json={
        "target": TARGET, "profile": "quick", "unified": True,
    }), timeout=45)
    assert item["unified"]["configuration"] == "reviewed" and item["unified"]["pdf"] == "ready"
    assert item["findings"] and item["zap_sync"]["connection"] == "unavailable"
    assert item["zap_sync"]["state"] == "unsupported"
    assert client.get(path + "/prepared-pdf").is_success
