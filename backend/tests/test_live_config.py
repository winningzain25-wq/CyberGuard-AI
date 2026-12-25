"""Verify scoped live review with real loopback HTTP and mocked public authorization."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from threading import Thread

import pytest

from backend.app import live_approval, passive_zap, store
from test_app import client


@contextmanager
def fixture(status=200, headers=()):
    hits = []
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://localhost:{server.server_address[1]}", hits
        finally:
            server.shutdown()
            thread.join()


def configure(monkeypatch, origin, *, paths=("/",), expires="2099-01-01T00:00:00+00:00"):
    monkeypatch.setenv(live_approval.ENV, json.dumps([{"project": "Default workspace", "mode": "public",
        "origin": origin, "paths": list(paths), "expires": expires, "token": "a" * 32}]))


def completed(client, response, *, timeout=8):
    from time import monotonic, sleep
    assert response.status_code == 201, response.text
    url = "/api/jobs/" + response.json()["id"]
    stop = monotonic() + timeout
    while monotonic() < stop:
        item = client.get(url).json()
        if item["status"] not in {"Running", "Paused"}:
            return url, item
        sleep(.03)
    pytest.fail("Assessment did not reach a terminal status")


def test_real_registered_request_to_observations_and_exports(client, monkeypatch):
    headers = [("Content-Type", "text/html"), ("Set-Cookie", "SECRET_NAME=private-value; SameSite=Lax"),
               ("Referrer-Policy", "unsafe-url"), ("Permissions-Policy", "camera=()")]
    with fixture(headers=headers) as (origin, hits):
        monkeypatch.setenv("LOCAL_LAB_SCOPES", json.dumps({origin: "127.0.0.1"}))
        monkeypatch.setenv("CYBERGUARD_EXPERIMENTAL_ML", "1")
        request = {"profile": "private", "target": origin, "project": "Default workspace"}
        assert client.post("/api/website-approval", json=request).json()["status"] == "Registered localhost"
        path, item = completed(client, client.post("/api/jobs", json=request))
        assert hits == ["/"] and item["requests"] == 1 and item["status"] == "Complete"
        policy = item["responses"][0]["live_policy_checks"]
        assert policy["referrer-policy"]["state"] == "fail"
        assert policy["permissions-policy"]["state"] == "inconclusive"
        assert "camera" in policy["permissions-policy"]["observed"]
        assert {"csp", "mime", "cookie-httponly", "referrer-policy"} <= {row["rule"] for row in item["findings"]}
        assert "SECRET_NAME" not in json.dumps(item) and "private-value" not in json.dumps(item)
        for suffix in ("json?include_impact=true", "html", "pdf"):
            report = client.get(path + "/reports/" + suffix)
            assert report.status_code == 200
            if suffix.startswith("json"):
                assert report.json()["ai_impact"]["findings"]
            if suffix == "html":
                assert "referrer-policy" in report.text
            if suffix == "pdf":
                assert report.content.startswith(b"%PDF")


def test_cannot_resolve_expired_wrong_project_or_unproved_origin(client, monkeypatch):
    async def reject(*_):
        return False
    async def no_network(*_):
        pytest.fail("A rejected approval reached the network review transport")
    monkeypatch.setattr(live_approval, "confirm_ownership", reject)
    monkeypatch.setattr("backend.app.jobs.resolve", no_network)
    configure(monkeypatch, "https://approval.example")
    body = {"profile": "quick", "target": "https://approval.example/"}
    for value in (body, {**body, "project": "another"}, {**body, "target": body["target"] + "elsewhere"},
                  {**body, "target": "https://unapproved.example/"}):
        assert client.post("/api/jobs", json=value).status_code == 403
    configure(monkeypatch, "https://approval.example", expires="2020-01-01T00:00:00+00:00")
    assert "expired" in client.post("/api/jobs", json=body).json()["detail"]
    assert store.list_jobs() == []


def test_comprehensive_uses_entered_https_and_blocks_unapproved_redirect(client, monkeypatch):
    seen = []
    async def owned(*_):
        return True
    async def resolve(host, port):
        seen.append((host, port))
        return ()
    async def receive(url, _, sent):
        seen.append(url)
        sent()
        return 301, [("Location", "/not-approved")], b"", None, 3
    monkeypatch.setattr(live_approval, "confirm_ownership", owned)
    monkeypatch.setattr("backend.app.jobs.resolve", resolve)
    monkeypatch.setattr("backend.app.jobs.receive", receive)
    configure(monkeypatch, "https://approval.example")
    _, item = completed(client, client.post("/api/jobs", json={
        "profile": "comprehensive", "target": "https://approval.example/"}))
    assert seen == [("approval.example", 443), "https://approval.example/"]
    assert item["requests"] == 1 and "outside the approved" in item["errors"][0]


def test_failed_transport_has_no_synthetic_response_or_findings(client, monkeypatch):
    with fixture() as (origin, _):
        pass
    monkeypatch.setenv("LOCAL_LAB_SCOPES", json.dumps({origin: "127.0.0.1"}))
    _, result = completed(client, client.post("/api/jobs", json={"target": origin, "profile": "private"}))
    assert result["status"] == "Failed" and result["requests"] == 0
    assert result["responses"] == result["findings"] == []


@pytest.mark.parametrize("valid", [True, False])
def test_dns_proof_requires_exact_token(monkeypatch, valid):
    import asyncio
    from types import SimpleNamespace

    class Resolver:
        async def resolve(self, name, record, **kwargs):
            assert name == "_cyberguard-verification.approval.example." and record == "TXT"
            assert not kwargs["search"]
            return [SimpleNamespace(strings=[b"cyberguard-verification=", (b"a" if valid else b"b") * 32])]
    monkeypatch.setattr(live_approval.dns.asyncresolver, "Resolver", Resolver)
    assert asyncio.run(live_approval.confirm_ownership("approval.example", "a" * 32)) is valid


def test_passive_sync_filters_scope_and_source_and_discards_raw_fields(monkeypatch):
    import asyncio
    configure(monkeypatch, "https://approval.example")
    grant = live_approval.read_approvals()[("Default workspace", "https://approval.example", "public")]
    row = {"sourceid": "3", "pluginId": "10001", "id": "40", "risk": "Medium", "confidence": "Low",
           "url": "https://approval.example/?token=private", "description": "private",
           "evidence": "private", "cweid": "16"}
    calls = []
    async def fetch(settings, path, params=None):
        calls.append(path)
        if path == passive_zap.VERSION_PATH:
            return {"version": "2.17.0"}
        assert params == {"baseurl": "https://approval.example/", "start": 0, "count": 100}
        return {"alerts": [row, {**row, "id": "41"}, {**row, "sourceid": "1"}, {**row, "url": "https://elsewhere.example/"}]}
    monkeypatch.setattr(passive_zap, "fetch", fetch)
    records, status = asyncio.run(passive_zap.existing_alerts((8080, "synthetic-key"), grant, "https://approval.example/"))
    assert calls == [passive_zap.VERSION_PATH, passive_zap.ALERT_PATH]
    assert len(records) == 1 and status["unique"] == 1 and status["received"] == 4
    assert records[0]["source_confidence"] == "Low" and records[0]["confidence"] == "Unverified"
    assert "private" not in json.dumps(records)


def test_tls_metadata_and_mismatched_hostname_on_real_loopback(client, monkeypatch, tmp_path):
    import ssl
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from backend.app import main

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=50))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256()))
    pem = tmp_path / "test-cert.pem"
    pem.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    private = tmp_path / "test-key.pem"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(pem, private)
    client_context = ssl.create_default_context(cafile=str(pem))
    monkeypatch.setattr("backend.app.assessment.ssl.create_default_context", lambda: client_context)

    hits = []
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            for name, value in (("Content-Type", "text/html"), ("Content-Length", "0"),
                                ("Strict-Transport-Security", "max-age=31536000"),
                                ("Content-Security-Policy", "object-src 'none'; base-uri 'none'"),
                                ("Referrer-Policy", "strict-origin-when-cross-origin"),
                                ("Permissions-Policy", "camera=()"), ("X-Content-Type-Options", "nosniff"),
                                ("Set-Cookie", "synthetic=discarded; Secure; HttpOnly; SameSite=Lax")):
                self.send_header(name, value)
            self.end_headers()

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = server_context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            trusted, mismatch = f"https://localhost:{port}", f"https://127.0.0.1:{port}"
            monkeypatch.setenv("LOCAL_LAB_SCOPES", json.dumps({trusted: "127.0.0.1", mismatch: "127.0.0.1"}))
            _, good = completed(client, client.post("/api/jobs", json={"profile": "private", "target": trusted}))
            assert good["status"] == "Complete" and good["findings"] == []
            assert good["responses"][0]["certificate"]["hostname_verified"] is True
            assert good["responses"][0]["live_policy_checks"]["csp-directives"]["state"] == "pass"
            monkeypatch.setattr(main, "LAST_NETWORK", float("-inf"))
            _, bad = completed(client, client.post("/api/jobs", json={"profile": "private", "target": mismatch}))
            assert bad["status"] == "Failed" and not bad["responses"] and bad["requests"] == 0
            assert [row["rule"] for row in bad["findings"]] == ["tls-verification"]
            assert hits == ["/"]
        finally:
            server.shutdown()
            thread.join()


def test_equivalent_real_responses_distinguish_positive_retest_from_untested(client, monkeypatch):
    from backend.app import main

    headers = [("Content-Type", "text/html"), ("Referrer-Policy", "unsafe-url")]
    with fixture(headers=headers) as (origin, hits):
        monkeypatch.setenv("LOCAL_LAB_SCOPES", json.dumps({origin: "127.0.0.1"}))
        body = {"profile": "private", "target": origin}
        _, baseline = completed(client, client.post("/api/jobs", json=body))
        headers[1] = ("Referrer-Policy", "no-referrer")
        monkeypatch.setattr(main, "LAST_NETWORK", float("-inf"))
        path, _ = completed(client, client.post("/api/jobs", json=body))
        result = client.get(path + "/regression/" + baseline["id"]).json()
        by_rule = {entry["rule"]: result["verification"][entry["id"]]["status"] for entry in baseline["findings"]}
        assert by_rule["referrer-policy"] == "Verified in retest"
        assert by_rule["csp"] == by_rule["mime"] == "Observation persists"
        assert client.get("/api/jobs/" + baseline["id"]).json()["findings"] == baseline["findings"]
        headers.pop()
        monkeypatch.setattr(main, "LAST_NETWORK", float("-inf"))
        path, _ = completed(client, client.post("/api/jobs", json=body))
        result = client.get(path + "/regression/" + baseline["id"]).json()
        referrer_id = next(entry["id"] for entry in baseline["findings"] if entry["rule"] == "referrer-policy")
        assert result["verification"][referrer_id]["status"] == "Insufficient retest evidence"
        assert hits == ["/", "/", "/"]
