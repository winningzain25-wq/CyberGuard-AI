"""Exercise passive sync without dispatching any request to the assessed site."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from time import monotonic, sleep
from threading import Thread
from urllib.parse import urlsplit, parse_qs

import pytest

from backend.app import live_approval, passive_zap
from test_app import client
from test_live_config import completed, configure

TARGET = "https://approval.example/"
KEY = "synthetic-zap-key"
ALERT = {"sourceid": "3", "pluginId": "10035", "id": "0", "risk": "Medium", "confidence": "Low",
         "cweid": "319", "url": TARGET + "?token=must-not-leak", "description": "must-not-leak",
         "evidence": "must-not-leak"}


@contextmanager
def zap_service(*, traffic=2, interrupted=False, alert=ALERT):
    calls = []
    polls = 0
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            nonlocal polls
            url = urlsplit(self.path)
            calls.append((url.path, parse_qs(url.query), self.headers.get("X-ZAP-API-Key")))
            if self.headers.get("X-ZAP-API-Key") != KEY:
                self.send_error(403)
                return
            if url.path == passive_zap.VERSION_PATH:
                data = {"version": "2.17.0"}
            elif url.path == passive_zap.ALERT_PATH:
                polls += 1
                if interrupted and polls == 1:
                    self.send_error(503)
                    return
                rows = [alert, {**alert, "sourceid": "1"}, {**alert, "url": TARGET + "other"}]
                if polls > 1:
                    rows.append({**alert, "id": "7"})
                data = {"alerts": rows if traffic else []}
            elif url.path == passive_zap.MESSAGES_PATH:
                data = {"numberOfMessages": str(traffic)}
            elif url.path == passive_zap.QUEUE_PATH:
                data = {"recordsToScan": "0"}
            else:
                self.send_error(404)
                return
            payload = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as handle:
        worker = Thread(target=handle.serve_forever, daemon=True)
        worker.start()
        try:
            yield handle.server_address[1], calls
        finally:
            handle.shutdown()
            worker.join()


def approved(monkeypatch, port):
    async def owned(*_):
        return True
    monkeypatch.setattr(live_approval, "confirm_ownership", owned)
    monkeypatch.setenv("CYBERGUARD_ZAP_PORT", str(port))
    monkeypatch.setenv("CYBERGUARD_ZAP_API_KEY", KEY)
    monkeypatch.setattr(passive_zap, "POLL_INTERVAL", .03)
    configure(monkeypatch, "https://approval.example")


@pytest.mark.parametrize("traffic", [0, 2])
def test_passive_assessment_real_mock_service_and_exports(client, monkeypatch, traffic):
    async def never(*_):
        pytest.fail("Passive synchronization reached target transport")
    monkeypatch.setattr("backend.app.jobs.receive", never)
    monkeypatch.setattr("backend.app.jobs.resolve", never)
    monkeypatch.setenv("CYBERGUARD_EXPERIMENTAL_ML", "1")
    with zap_service(traffic=traffic, interrupted=True) as (port, wire):
        approved(monkeypatch, port)
        assert client.get("/api/local-zap/status").json() == {"state": "connected", "version": "2.17.0"}
        assert client.get("/api/local-zap/scopes?project=Other").json() == []
        assert client.get("/api/local-zap/scopes").json()[0]["url"] == TARGET
        body = {"target": TARGET, "project": "Default workspace"}
        assert client.post("/api/local-zap/assessments", json={**body, "project": "Other"}).status_code == 403
        assert client.post("/api/local-zap/assessments", json={**body, "target": TARGET + "other"}).status_code == 403
        path, first = completed(client, client.post("/api/local-zap/assessments", json=body), timeout=40)
        assert first["profile"] == "zap-passive" and first["requests"] == 0 and first["status"] == "Complete"
        assert first["zap_sync"]["traffic"] == traffic and first["zap_sync"]["successful_polls"] == 3
        assert all(item[0] in passive_zap.ALLOWED_VIEWS and item[2] == KEY for item in wire)
        assert KEY not in json.dumps(first) and "must-not-leak" not in json.dumps(first)
        if not traffic:
            assert first["findings"] == [] and first["zap_sync"]["state"] == "insufficient-traffic"
            return
        assert len(first["findings"]) == 1 and first["findings"][0]["source_alert_ids"] == ["0", "7"]
        row = first["findings"][0]
        assert row["source_reported_risk"] == "Medium" and row["assessment_id"] == first["id"]
        for kind in ("json", "html", "pdf", "csv", "sarif"):
            report = client.get(path + "/reports/" + kind + "?include_impact=true")
            assert report.is_success
            if kind == "json":
                assert row["id"] in report.json()["ai_impact"]["findings"]
            if kind == "pdf":
                assert report.content.startswith(b"%PDF")
            if kind == "sarif":
                assert report.json()["runs"][0]["results"][0]["properties"]["sourceTool"] == "OWASP ZAP"
        reviewed = client.post(path + "/findings/review", json={"finding": row["id"], "status": "False positive", "expected_version": 0})
        assert reviewed.is_success
        second_path, second = completed(client, client.post("/api/local-zap/assessments", json=body), timeout=40)
        comparison = client.get(second_path + "/regression/" + first["id"]).json()
        assert comparison["persistent"][0]["id"] == row["id"]
        assert client.get(path).json()["findings"][0]["status"] == "False positive"


def test_disconnected_zap_does_not_fabricate_findings(client, monkeypatch):
    with zap_service() as (port, _):
        approved(monkeypatch, port)
    assert client.get("/api/local-zap/status").json()["state"] == "unavailable"
    _, item = completed(client, client.post("/api/local-zap/assessments", json={"target": TARGET}), timeout=40)
    assert item["status"] == "Failed" and item["requests"] == 0 and item["findings"] == []



def test_shared_zap_scope_is_rejected(client, monkeypatch):
    with zap_service() as (port, calls):
        approved(monkeypatch, port)
        registry = json.loads(os.environ[live_approval.ENV])
        registry.append({**registry[0], "project": "Other"})
        monkeypatch.setenv(live_approval.ENV, json.dumps(registry))
        response = client.post("/api/local-zap/assessments", json={"target": TARGET})
        assert response.status_code == 403
        assert "multiple projects" in response.json()["detail"]
        assert not calls


def test_stop_retains_saved_evidence(client, monkeypatch):
    with zap_service() as (port, calls):
        approved(monkeypatch, port)
        monkeypatch.setattr(passive_zap, "POLL_INTERVAL", 30)
        start = client.post("/api/local-zap/assessments", json={"target": TARGET})
        assert start.status_code == 201
        path = "/api/jobs/" + start.json()["id"]
        deadline = monotonic() + 20
        while monotonic() < deadline:
            job = client.get(path).json()
            if job.get("findings"):
                break
            sleep(.05)
        else:
            pytest.fail("No passive snapshot was saved")
        stopped = client.post(path + "/stop", json={})
        assert stopped.is_success
        saved = client.get(path).json()
        assert saved["status"] == "Stopped" and saved["zap_sync"]["state"] == "stopped"
        assert saved["findings"] == job["findings"] and saved["requests"] == 0
        assert sum(call[0] == passive_zap.ALERT_PATH for call in calls) == 1

def test_zap_installation_inventory_is_read_only_outside_windows_launcher(client, monkeypatch):
    from backend.app import zap_runtime

    monkeypatch.setattr(zap_runtime, "inventory", lambda: {
        "installed": True, "installed_version": "2.17.1", "java_version": "21.0.13.1",
        "enabled": True, "running": True, "configuration_error": None,
    })
    reply = client.get("/api/local-zap/installation").json()
    assert reply["installed"] and reply["installed_version"] == "2.17.1"
    assert reply["java_version"] == "21.0.13.1" and not reply["can_manage"]
    assert "not supported" in reply["evidence_compatibility"]
    assert client.post("/api/local-zap/installation", json={"enabled": False}).status_code == 403




def test_managed_process_exit_is_reported_as_unavailable(client, monkeypatch):
    from types import SimpleNamespace
    from backend.app import zap_runtime

    monkeypatch.delenv("CYBERGUARD_ZAP_PORT", raising=False)
    monkeypatch.delenv("CYBERGUARD_ZAP_API_KEY", raising=False)
    monkeypatch.setattr(zap_runtime, "enabled", lambda: True)
    monkeypatch.setattr(zap_runtime, "_process", SimpleNamespace(returncode=1))
    reply = client.get("/api/local-zap/status").json()
    assert reply["state"] == "unavailable"
    assert "exited unexpectedly" in reply["limitation"]
