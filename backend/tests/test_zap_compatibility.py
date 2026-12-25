import json
from datetime import datetime, timezone

import h11

from backend.app.zap_exchange import prepare_exchange
from test_app import client
from test_live_config import completed, fixture


def prepare(url, headers, body=b"", status=200):
    request = h11.Request(method="GET", target="/private", headers=[
        ("Host", "localhost:8090"), ("User-Agent", "CyberGuardAI/1.0 (configuration audit)"),
        ("Accept-Encoding", "identity"), ("Connection", "close"),
    ])
    response = h11.Response(status_code=status, reason="OK", headers=headers)
    return prepare_exchange(url, datetime.now(timezone.utc), request, response, body, 2)


def test_metadata_projection_retains_only_selected_observations():
    response = b"<html><body private='body-token'>" + b"x" * 2500 + b"</body></html>"
    exchange, reason = prepare("https://localhost:8090/private-path", [
        ("Content-Type", "text/html; charset=windows-1252"),
        ("Content-Security-Policy", "script-src 'nonce-private-token'"),
        ("X-Content-Type-Options", "nosniff"), ("X-Content-Type-Options", "nosniff"),
        ("X-Unknown", "header-token"),
        ("Set-Cookie", "private-session=cookie-token; HttpOnly; SameSite=Lax"),
        ("Set-Cookie", "private-other=another-token; Secure; HttpOnly; SameSite=Strict"),
    ], response)
    assert reason is None and exchange.representation == "sanitized-metadata"
    assert exchange.rules >= {"zap-passive-10035-1", "zap-passive-10011"}
    assert not exchange.rules.intersection({"zap-passive-10021", "zap-passive-10038-1"})
    assert exchange.har["response"]["content"]["text"] == ""
    payload = json.dumps(exchange.har)
    assert "windows-1252" in payload and payload.count("Set-Cookie") == 2
    assert "HttpOnly; SameSite=Lax" in payload
    assert all(secret not in payload for secret in ("private", "body-token", "cookie-token", "header-token", "another-token"))


def test_media_redirect_and_duplicate_content_type_limits():
    url = "https://localhost:8090/"
    result, _ = prepare(url, [("Content-Type", "application/json")], b'{"private":"json-token"}')
    assert result.har["response"]["content"] == {"size": 0, "mimeType": "application/json", "text": ""}
    assert prepare(url, [("Content-Type", "future/custom")])[0] is None
    assert prepare(url, [("Content-Type", "text/html"), ("Content-Type", "text/plain")])[0] is None
    assert prepare(url, [("Content-Type", "text/html"), ("Location", "/internal")], status=302)[0] is None


def test_first_assessment_saves_redacted_verification_and_report(client, monkeypatch):
    monkeypatch.delenv("CYBERGUARD_ZAP_PORT", raising=False)
    monkeypatch.delenv("CYBERGUARD_ZAP_API_KEY", raising=False)
    assert client.get("/api/jobs").json() == []
    with fixture(headers=[("Content-Type", "application/json; charset=utf-8"),
                          ("Set-Cookie", "private-id=private-secret"), ("X-Unknown", "hidden")]) as (origin, hits):
        monkeypatch.setenv("LOCAL_LAB_SCOPES", json.dumps({origin: "127.0.0.1"}))
        started = client.post("/api/jobs", json={"target": origin, "profile": "private", "unified": True})
        initial = started.json()["verification"]
        assert initial["started_at"] and initial["assessment_id"] == started.json()["id"]
        path, item = completed(client, started, timeout=25)
        check = item["verification"]
        assert check["requests"] == 1 and hits == ["/"]
        assert check["evidence_eligibility"] == "eligible" and check["zap_status"] == "unavailable"
        assert check["zap_findings"] == 0 and check["processed_observations"] is None
        assert check["manual_status"] == "No manual browsing required"
        assert check["native_status"] == "reviewed" and check["content_type"] == "application/json"
        assert check["completed_at"] and check["pdf_generated_at"] and check["pdf_status"] == "ready"
        assert check["report_location"] == path + "/prepared-pdf"
        assert client.get(check["report_location"]).content.startswith(b"%PDF-")
        assert "private" not in json.dumps(check)


def test_redirect_verification_saves_only_classification(client, monkeypatch):
    with fixture(status=302, headers=[("Content-Type", "text/html"),
                                      ("Location", "/next?secret=redirect-secret")]) as (origin, hits):
        monkeypatch.setenv("LOCAL_LAB_SCOPES", json.dumps({origin: "127.0.0.1"}))
        _, item = completed(client, client.post("/api/jobs", json={
            "target": origin, "profile": "private", "unified": True,
        }))
        check = item["verification"]
        assert hits == ["/"] and check["redirects"] == ["same-origin"]
        assert check["evidence_eligibility"] == "unsupported"
        assert "redirect-secret" not in json.dumps(check)
