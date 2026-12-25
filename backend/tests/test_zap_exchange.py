from datetime import datetime, timezone

import h11
import pytest

from backend.app.zap_exchange import eligible_exchange
from backend.app.passive_zap import safe_finding


URL = "http://localhost:51977/"


def record(headers, body, url=URL):
    request = h11.Request(method="GET", target="/", headers=[
        ("Host", "localhost:51977"), ("User-Agent", "CyberGuardAI/1.0 (configuration audit)"),
        ("Accept-Encoding", "identity"), ("Connection", "close"),
    ])
    response = h11.Response(status_code=200, reason="OK", headers=[
        ("Content-Type", "text/html"), ("Content-Length", str(len(body))), *headers,
    ])
    return eligible_exchange(url, datetime.now(timezone.utc), request, response, body, 3)


def test_preserves_complete_eligible_response():
    body = b"<html><body></body></html>"
    exchange = record([("X-Content-Type-Options", "nosniff")], body)
    assert exchange["request"]["url"] == URL
    assert exchange["response"]["content"]["text"].encode() == body
    assert {"name": "X-Content-Type-Options", "value": "nosniff"} in exchange["response"]["headers"]


@pytest.mark.parametrize("headers,body,url", [
    ([("Set-Cookie", "fixture=secret")], b"", URL),
    ([("Authorization", "Bearer secret")], b"", URL),
    ([("Content-Security-Policy", "script-src 'nonce-secret'")], b"", URL),
    ([("X-Content-Type-Options", "nosniff"), ("X-Content-Type-Options", "nosniff")], b"", URL),
    ([], b"<html><body>private text</body></html>", URL),
    ([], b'<html><body data-value="private"></body></html>', URL),
    ([], b"", URL + "private-path"),
    ([], b"", URL + "?session=secret"),
])
def test_refuses_sensitive_or_incompatible_exchange(headers, body, url):
    assert record(headers, body, url) is None


def test_isolated_alert_must_match_the_exact_captured_exchange():
    alert = {"sourceid": "3", "id": "0", "pluginId": "10021", "url": URL}
    assert safe_finding(alert, None, URL, exact_exchange=True)["resource"] == URL
    assert safe_finding({**alert, "url": URL + "?token=old"}, None, URL, exact_exchange=True) is None
    assert safe_finding({**alert, "sourceid": "1"}, None, URL, exact_exchange=True) is None



def test_missing_zap_analysis_leaves_previous_passive_result_out_of_scope():
    from backend.app.coverage import compare

    shared = {"status": "Complete", "project": "Default workspace", "profile": "private", "target": URL}
    baseline = {**shared, "id": "baseline", "findings": [{
        "id": "zap-observation", "method": "Read-only passive alert synchronization",
        "resource": URL, "source_kind": "current-passive-exchange",
    }], "responses": [{"url": URL, "method": "GET"}]}
    current = {**shared, "id": "current", "findings": [], "responses": baseline["responses"],
               "zap_sync": {"state": "unsupported"}}
    result = compare(baseline, current)
    assert result["absent"] == []
    assert result["out_of_scope"] == baseline["findings"]



def test_offline_import_stays_on_the_fixed_loopback_api_without_replay():
    import asyncio
    from urllib.parse import parse_qs

    import httpx
    from backend.app.zap_exchange import submit

    def handler(request):
        assert str(request.url) == "http://127.0.0.1:8094/JSON/exim/action/importHar/"
        assert request.method == "POST"
        assert parse_qs(request.content.decode()) == {
            "data": ["synthetic-har"], "sendRequests": ["false"], "maxMessages": ["1"],
        }
        return httpx.Response(200, json={"Result": "OK"})

    async def request():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler), trust_env=False) as client:
            await submit((8094, "synthetic-key"), "synthetic-har", client)

    asyncio.run(request())
