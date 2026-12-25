import time
import asyncio
import json
import socket

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from backend.app import analyst, store
from backend.app.assessment import authorize_private_target, normalize, public_address, receive, redirect, registered_private_address, resolve
from backend.app.main import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.app.main.LAST_NETWORK", float("-inf"))
    with_engine = create_engine(f"sqlite:///{(tmp_path / 'test.sqlite').as_posix()}")
    monkeypatch.setattr(store, "engine", with_engine)
    with TestClient(app, base_url="http://localhost:8765") as client:
        yield client
    with_engine.dispose()


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://[::1]", "https://user@example.org", "file:///a",
                                  "https://example.org:8080/", "https://example.org/?token=abcd",
                                  "https://example.org\\@other.org", "https://example.org/\n"])
def test_invalid_scope(url):
    with pytest.raises(ValueError):
        normalize(url)


def test_public_and_redirect_scope():
    base = normalize("example.org")
    assert redirect(base, "/about", "example.org") == "https://example.org/about"
    for location in ("//other.org/", "http://example.org/", "http://169.254.169.254/"):
        with pytest.raises(ValueError):
            redirect(base, location, "example.org")
    for ip in ("::ffff:127.0.0.1", "169.254.169.254", "::1", "100.64.0.1", "224.0.0.1", "192.0.2.1"):
        assert not public_address(ip)
    assert public_address("1.1.1.1")


def demo(client):
    response = client.post("/api/jobs", json={"profile": "demo"})
    assert response.status_code == 201
    return response.json()["id"]


def wait_completed(client, job_id):
    for _ in range(35):
        result = client.get(f"/api/jobs/{job_id}").json()
        if result["status"] == "Complete":
            return result
        time.sleep(0.06)
    pytest.fail("Demonstration did not finish")


def test_free_text_scope_language_redaction_and_history(client, monkeypatch):
    from backend.app import analyst_chat

    record = wait_completed(client, demo(client))
    path = f"/api/jobs/{record['id']}/analyst"
    finding = record["findings"][0]["id"]
    second = record["findings"][1]["id"]
    seen = []
    async def fake_plan(model, question, history, context):
        seen.append((model, question, history, context["count"]))
        return analyst_chat.Plan(language="en", topics=["evidence"])
    monkeypatch.setattr(analyst_chat, "provider_plan", fake_plan)
    payload = {"scope": "finding", "finding": finding, "model": "local-test"}
    first = client.post(path + "/question", json={**payload, "question": "Unique evidence question; token=fictional-secret"})
    assert first.status_code == 200 and "fictional-secret" not in first.text
    assert seen[0][1] == "Unique evidence question; [redacted]"
    follow = client.post(path + "/question", json={**payload, "question": "isko aur simple karo"})
    assert "Saved record ki observations" in follow.text
    assert seen[1][2] == [seen[0][1]]
    client.post(path + "/question", json={**payload, "finding": second, "question": "Explain this observation"})
    assert seen[2][2] == []
    whole = client.post(path + "/question", json={"scope": "assessment", "question": "Explain all four observations"})
    for item in record["findings"]:
        assert item["title"] in whole.text
    assert "Saved observations: 4" in whole.text
    missing = client.post(path + "/question", json={"scope": "assessment", "question": "What was the cookie value?"})
    assert "insufficient evidence" in missing.text
    for invalid in ({**payload, "finding": "wrong-ref", "question": "Explain"},
                    {**payload, "question": " "}, {**payload, "question": "a" * 1201}):
        assert client.post(path + "/question", json=invalid).status_code in (404, 422)
    turns = store.get(record["id"])["conversation"]
    assert turns[0]["redacted"] and turns[0]["model"] == "local-test"
    assert turns[0]["evidence_refs"][0]["finding_id"] == finding
    assert client.delete(path + "/chat", params={"scope": "finding", "finding": finding}).status_code == 204
    assert len(store.get(record["id"])["conversation"]) == 3


def test_free_text_provider_failure_and_retry(client, monkeypatch):
    from backend.app import analyst_chat

    record = wait_completed(client, demo(client))
    path = f"/api/jobs/{record['id']}/analyst/question"
    async def timeout(*arguments):
        raise TimeoutError
    monkeypatch.setattr(analyst_chat, "provider_plan", timeout)
    question = {"scope": "assessment", "question": "Summarize the evidence"}
    failed = client.post(path, json={**question, "model": "local-test"})
    assert '"state": "failed"' in failed.text
    failed_turn = store.get(record["id"])["conversation"][-1]
    assert failed_turn["answer"] == "" and failed_turn["model"] == "local-test"
    retry = client.post(path, json=question)
    assert '"state": "complete"' in retry.text and "Rule-based guidance" in retry.text


def test_free_text_cancellation_releases_assessment_and_saves_incomplete_reply(client, monkeypatch):
    from fastapi import HTTPException
    from backend.app import analyst_chat
    from backend.app.main import ask_question

    record = wait_completed(client, demo(client))
    question = analyst_chat.Question(scope="assessment", question="Explain the saved evidence", model="test:local")

    async def check():
        waiting = asyncio.Event()
        async def slow_provider(*args):
            waiting.set()
            await asyncio.Future()
        monkeypatch.setattr(analyst_chat, "provider_plan", slow_provider)
        response = await ask_question(record["id"], question)
        stream = response.body_iterator
        assert '"kind": "start"' in await anext(stream)
        reading = asyncio.create_task(anext(stream))
        await waiting.wait()
        with pytest.raises(HTTPException) as blocked:
            await ask_question(record["id"], question)
        assert blocked.value.status_code == 409
        reading.cancel()
        with pytest.raises(asyncio.CancelledError):
            await reading
        saved = store.get(record["id"])["conversation"][-1]
        assert saved["state"] == "incomplete" and saved["answer"] == ""

    asyncio.run(check())
    retry = client.post(f"/api/jobs/{record['id']}/analyst/question",
                        json={"scope": "assessment", "question": "Explain the saved evidence"})
    assert '"state": "complete"' in retry.text


@pytest.mark.parametrize("malformed", [False, True])
def test_free_text_model_adapter_validates_wire_output(monkeypatch, malformed):
    from backend.app import analyst_chat

    client_factory = httpx.AsyncClient
    question = "Unique exact question about this record"
    def respond(request):
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "test:local"}]})
        payload = json.loads(request.content)
        assert question not in payload["messages"][0]["content"]
        assert json.loads(payload["messages"][1]["content"])["question"] == question
        if malformed:
            return httpx.Response(200, content="malformed\n")
        parts = [{"language": "en", "topics": ["evidence"]}]
        content = json.dumps(parts[0])
        packets = [
            {"model": "test:local", "message": {"content": content[:10]}, "done": False},
            {"model": "test:local", "message": {"content": content[10:]}, "done": True},
        ]
        return httpx.Response(200, content="\n".join(json.dumps(item) for item in packets))

    monkeypatch.setattr(analyst, "OLLAMA", "http://127.0.0.1:11434")
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: client_factory(
        transport=httpx.MockTransport(respond), **kwargs))
    if malformed:
        with pytest.raises(ValueError):
            asyncio.run(analyst_chat.provider_plan("test:local", question, [], {"count": 1}))
    else:
        assert asyncio.run(analyst_chat.provider_plan("test:local", question, [], {"count": 1})).topics == ["evidence"]


def test_controls_and_websocket(client):
    job = demo(client)
    path = f"/api/jobs/{job}"
    with client.websocket_connect(f"ws://localhost:8765/ws/jobs/{job}", headers={"Origin": "http://localhost:8765"}) as websocket:
        assert websocket.receive_json()["status"] == "Running"
        assert client.post(path + "/pause", json={}).json()["status"] == "Paused"
        assert websocket.receive_json()["status"] == "Paused"
        assert client.post(path + "/resume", json={}).json()["status"] == "Running"
        assert client.post(path + "/stop", json={}).json()["status"] == "Stopped"
    time.sleep(0.25)
    assert client.get(path).json()["status"] == "Stopped"
    assert client.delete(path).status_code == 204
    assert client.get(path).status_code == 404


def test_end_to_end_fixture(client, monkeypatch):
    async def model_list():
        return []

    monkeypatch.setattr(analyst, "models", model_list)
    job = demo(client)
    path = f"/api/jobs/{job}"
    item = wait_completed(client, job)
    assert item["requests"] == 0
    assert item["responses"][0]["cookies"] == 1
    assert "synthetic-marker" not in str(item)
    finding = item["findings"][0]["id"]
    reviewed = client.post(path + "/findings/review", json={"finding": finding, "status": "Under review"})
    assert reviewed.json()["findings"][0]["status"] == "Under review"
    answer = client.post(path + "/analyst/chat", json={"finding": finding, "intent": "fix"})
    assert "Rule-based guidance" in answer.text
    assert len(client.get(path).json()["conversation"]) == 1
    draft = client.post(path + "/disclosure/draft", json={"finding": finding, "contact": "Researcher"})
    assert draft.json()["draft"].startswith("DEMONSTRATION DRAFT")
    for format, marker in {"pdf": b"%PDF", "json": b"\"profile\": \"demo\"", "csv": b"profile,target", "html": b"DEMONSTRATION FIXTURE"}.items():
        report = client.get(path + "/reports/" + format)
        assert report.status_code == 200
        assert marker in report.content
        assert "attachment" in report.headers["Content-Disposition"]


def test_external_origin_rejected(client):
    response = client.post("/api/jobs", json={"profile": "demo"}, headers={"Origin": "https://external.example"})
    assert response.status_code == 403
    assert client.post("/api/jobs", json={"profile": "lab", "target": "http://localhost"}).status_code == 422


def test_mixed_dns_answers_block_connection(monkeypatch):
    async def review():
        async def addresses(*args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (host, 443))
                    for host in ("1.1.1.1", "127.0.0.1")]
        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", addresses)
        with pytest.raises(ValueError, match="outside public assessment scope"):
            await resolve("example.org", 443)
    asyncio.run(review())


def test_missing_dns_name_reports_hostname(monkeypatch):
    async def review():
        async def no_address(*args, **kwargs):
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", no_address)
        with pytest.raises(ValueError, match=r"DNS could not find missing\.example"):
            await resolve("missing.example", 443)

    asyncio.run(review())


def test_excluded_path_skips_network(client, monkeypatch):
    async def unexpected_resolution(*args):
        pytest.fail("An excluded path reached DNS resolution")

    monkeypatch.setattr("backend.app.jobs.resolve", unexpected_resolution)
    monkeypatch.setenv("CYBERGUARD_LIVE_APPROVALS", json.dumps([{"project": "Default workspace",
        "origin": "https://example.org", "paths": ["/private/account"],
        "expires": "2099-01-01T00:00:00+00:00", "token": "a" * 32}]))
    async def owned(*_):
        return True
    monkeypatch.setattr("backend.app.live_approval.confirm_ownership", owned)
    started = client.post("/api/jobs", json={
        "profile": "quick", "target": "https://example.org/private/account", "exclusions": ["/private"],
    })
    assert started.status_code == 201
    item = wait_completed(client, started.json()["id"])
    assert item["requests"] == 0
    assert item["attempts"] == 0
    assert "excluded" in item["errors"][0]


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "1.1.1.1", "::1", "fe80::1"])
def test_private_registration_excludes_special_and_public_ips(address):
    url = "https://intranet.example/"
    with pytest.raises(ValueError, match="allowlist is invalid"):
        registered_private_address(url, json.dumps({url: address}))


def test_private_review_requires_exact_registration_and_never_follows_redirect(client, monkeypatch):
    url = "https://intranet.example/approved"
    monkeypatch.setenv("PRIVATE_ASSESSMENT_SCOPES", json.dumps({url: "10.20.30.40"}))
    monkeypatch.setenv("CYBERGUARD_LIVE_APPROVALS", json.dumps([{"project": "Default workspace",
        "origin": "https://intranet.example", "paths": ["/approved"], "mode": "private",
        "expires": "2099-01-01T00:00:00+00:00"}]))
    requests = []

    async def receive_fixture(target, address, sent):
        requests.append((target, address[4]))
        sent()
        return 302, [("Location", "https://another.example/"), ("Content-Type", "text/html")], b"", None, 20

    async def unexpected_resolution(*args):
        pytest.fail("The private review attempted DNS resolution")

    monkeypatch.setattr("backend.app.jobs.receive", receive_fixture)
    monkeypatch.setattr("backend.app.jobs.resolve", unexpected_resolution)
    for target in ("https://intranet.example/other", "http://intranet.example/approved", "https://another.example/"):
        assert client.post("/api/jobs", json={"profile": "private", "target": target}).status_code == 403
    started = client.post("/api/jobs", json={"profile": "private", "target": url})
    assert started.status_code == 201
    item = wait_completed(client, started.json()["id"])
    assert requests == [(url, ("10.20.30.40", 443))]
    assert item["requests"] == item["attempts"] == 1
    assert item["responses"][0]["status"] == 302
    assert any("Only the registered URL was requested" in error for error in item["errors"])
    assert "10.20.30.40" not in json.dumps(item)
    report = client.get("/api/jobs/" + item["id"] + "/reports/html")
    assert "PRIVATE CONFIGURATION REVIEW" in report.text


def test_imported_responses_review_multiple_paths_without_network(client, monkeypatch):
    async def unexpected_network(*args):
        pytest.fail("Captured evidence made a target request")

    monkeypatch.setattr("backend.app.jobs.resolve", unexpected_network)
    monkeypatch.setattr("backend.app.jobs.receive", unexpected_network)
    base = "https://10.20.30.40:8443"
    response = {"url": base + "/login", "method": "GET", "status": 200, "html": True, "headers": [], "cookies": [["secure"]]}
    second = {**response, "url": base + "/account", "method": "POST", "headers": ["content-security-policy"], "cookies": []}
    created = client.post("/api/captures", json={"responses": [response, second]})
    assert created.status_code == 201
    job = created.json()
    assert job["profile"] == "capture" and job["status"] == "Complete"
    assert job["requests"] == job["attempts"] == 0
    assert [(item["url"], item["method"]) for item in job["responses"]] == [(response["url"], "GET"), (second["url"], "POST")]
    assert {item["resource"] for item in job["findings"]} == {response["url"], second["url"]}
    assert client.get("/api/jobs/" + job["id"] + "/reports/html").text.count("IMPORTED RESPONSE REVIEW") == 1
    assert client.post("/api/captures", json={"responses": [response, {**second, "url": "https://elsewhere.example/account"}]}).status_code == 422
    assert client.post("/api/captures", json={"responses": [{**response, "url": response["url"] + "?session=value"}]}).status_code == 422
    assert client.post("/api/captures", json={"responses": [{**response, "headers": ["authorization"]}]}).status_code == 422


def test_http_transport_finishes_and_cancels():
    async def review():
        finished = asyncio.Event()
        received = asyncio.Event()

        async def fixture(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                received.set()
                await reader.read()
            finally:
                writer.close()
                finished.set()

        server = await asyncio.start_server(fixture, "127.0.0.1", 0)
        async with server:
            addr = server.sockets[0].getsockname()
            sent = asyncio.Event()
            request = asyncio.create_task(receive(
                "http://test.example/", (socket.AF_INET, socket.SOCK_STREAM, 6, "", addr), sent.set
            ))
            await asyncio.wait_for(sent.wait(), 2)
            await asyncio.wait_for(received.wait(), 2)
            request.cancel()
            with pytest.raises(asyncio.CancelledError):
                await request
            await asyncio.wait_for(finished.wait(), 2)

    asyncio.run(review())


def test_ollama_stream_and_context_isolation(client, monkeypatch):
    real_client = httpx.AsyncClient

    def provider(request):
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "local-test"}]})
        prompt = json.loads(request.content)
        assert prompt["model"] == "local-test"
        assert "training.example" not in str(prompt)
        assert "Set-Cookie" not in str(prompt)
        events = [{"message": {"content": "Review the "}}, {"message": {"content": "header policy."}, "done": True}]
        return httpx.Response(200, text="\n".join(json.dumps(event) for event in events))

    monkeypatch.setattr(analyst.httpx, "AsyncClient", lambda **options: real_client(
        transport=httpx.MockTransport(provider), **options
    ))
    job = demo(client)
    item = wait_completed(client, job)
    path = f"/api/jobs/{job}"
    response = client.post(path + "/analyst/chat", json={
        "finding": item["findings"][0]["id"], "intent": "fix", "model": "local-test",
    })
    chunks = [json.loads(line) for line in response.text.splitlines()]
    assert [chunk["source"] for chunk in chunks] == ["Ollama", "Ollama"]
    assert client.get(path).json()["conversation"][0]["answer"] == "Review the header policy."



def test_workspace_security_policy_and_cross_site_mutation(client):
    response = client.get("/api/knowledge")
    assert "script-src 'self';" in response.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["Cache-Control"] == "no-store"
    assert client.delete("/api/jobs/missing", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403


def test_api_rejects_oversize_encoded_and_streamed_bodies(client):
    from backend.app.ingress import MAX_API_BODY

    path = "/api/jobs"
    header = {"Content-Type": "application/json"}
    oversized = b"x" * (MAX_API_BODY + 1)
    assert client.post(path, content=oversized, headers=header).status_code == 413
    assert client.post(path, content=iter([oversized[:200], oversized[200:]]), headers=header).status_code == 413
    assert client.post(path, json={"profile": "demo"}, headers={"Content-Encoding": "gzip"}).status_code == 415


def test_schema_errors_do_not_echo_input(client):
    marker = "synthetic-sensitive-marker"
    response = client.post("/api/jobs", json={"profile": marker})
    assert response.status_code == 422
    assert marker not in response.text


def submit_artifact(client, mode, data, asset="University fixture", project="Evidence project"):
    content = data if isinstance(data, str) else json.dumps(data)
    response = client.post("/api/artifacts", json={
        "mode": mode, "asset": asset, "project": project, "content": content, "authorized": True,
    })
    assert response.status_code == 201, response.text
    return response.json()


def test_openapi_offline_inventory_and_sarif_export(client, monkeypatch):
    async def forbidden(*args, **kwargs):
        raise AssertionError("Offline engines must not make an HTTP request.")

    monkeypatch.setattr("backend.app.jobs.receive", forbidden)
    data = {"openapi": "3.1.0", "components": {"securitySchemes": {"bearer": {"type": "http"}}},
            "security": [{"bearer": []}], "paths": {
                "/widgets": {"get": {"responses": {"200": {}}}, "post": {"security": []}},
                "/widgets/{id}": {"get": {"security": [{"missing": []}]}},
                "/reference": {"$ref": "https://example.invalid/openapi.json"},
            }}
    item = submit_artifact(client, "api", data)
    assert item["requests"] == 0
    assert item["artifact"]["inventory"]["skipped_paths"] == 1
    assert [entry["authentication"] for entry in item["artifact"]["inventory"]["operations"]] == ["Declared", "Undeclared", "Unresolved scheme"]
    assert len(item["findings"]) == 2
    assert "example.invalid" not in str(item)
    path = f'/api/jobs/{item["id"]}'
    saved = client.get(path).json()
    assert saved["artifact"]["sha256"] == item["artifact"]["sha256"]
    result = client.get(path + "/reports/sarif").json()
    assert result["version"] == "2.1.0"
    assert len(result["runs"][0]["results"]) == 2
    assert client.get(path + "/reports/cyclonedx").status_code == 404


def test_artifact_authorization_and_parser_validation(client):
    data = {"mode": "api", "asset": "Test", "content": '{"openapi":"3.1.0","paths":{},"paths":{}}'}
    assert client.post("/api/artifacts", json={**data, "authorized": False}).status_code == 422
    assert client.post("/api/artifacts", json={**data, "authorized": True}).status_code == 422
    assert not client.get("/api/jobs").json()


def test_source_and_external_evidence_do_not_retain_sensitive_text(client):
    source = submit_artifact(client, "source", 'password = "sensitive-literal-marker"\nvalue = eval(expression)\n')
    assert {item["rule"] for item in source["findings"]} == {"python-credential-literal", "python-dynamic-evaluation"}
    assert "sensitive-literal-marker" not in str(source)
    raw = {"ruleId": "CWE-000", "level": "warning", "message": {"text": "external-secret-marker"},
           "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///private/person.py"},
                                               "region": {"startLine": 4}}}]}
    artifact = submit_artifact(client, "artifact", {"version": "2.1.0", "runs": [{"results": [raw, raw]}]})
    assert artifact["artifact"]["inventory"]["deduplicated"] == 1
    assert artifact["findings"][0]["confidence"] == "Unverified"
    assert artifact["findings"][0]["resource"] == "Imported result:4"
    assert "external-secret-marker" not in str(artifact)
    assert "private/person.py" not in str(artifact)


def test_dependency_inventory_and_cyclonedx_exclude_registry_credentials(client):
    item = submit_artifact(client, "dependency", {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"example-widget": "1.2.3"}},
        "node_modules/example-widget": {"version": "1.2.3", "license": "MIT", "resolved": "https://secret@example.invalid/pkg"},
        "node_modules/example-widget/node_modules/transitive-widget": {"version": "2.0.0"},
    }})
    components = item["artifact"]["inventory"]["components"]
    assert [entry["direct"] for entry in components] == [True, False]
    assert "secret@example.invalid" not in str(item)
    export = client.get(f'/api/jobs/{item["id"]}/reports/cyclonedx')
    assert export.status_code == 200
    assert export.json()["bomFormat"] == "CycloneDX"
    assert len(export.json()["components"]) == 2


def test_container_review_and_comparable_regression(client):
    baseline = submit_artifact(client, "container", "FROM scratch\nUSER root\n")
    current = submit_artifact(client, "container", "FROM scratch\nUSER 10001\n")
    result = client.get(f'/api/jobs/{current["id"]}/regression/{baseline["id"]}').json()
    assert not result["new"]
    assert len(result["absent"]) == 1 and "verified" in result["limitation"]
    other = submit_artifact(client, "container", "FROM scratch\nUSER 10001\n", project="Other project")
    assert client.get(f'/api/jobs/{other["id"]}/regression/{baseline["id"]}').status_code == 422
    compose = submit_artifact(client, "container", {"services": {"build": {"privileged": True, "network_mode": "host"}}})
    assert len(compose["findings"]) == 2


def test_asvs_fixture_reports_partial_scope(client):
    item = wait_completed(client, demo(client))
    result = client.get(f'/api/jobs/{item["id"]}/coverage').json()
    by_id = {row["id"]: row for row in result["controls"]}
    assert by_id["v5.0.0-3.4.3"]["status"] == "Failed in sample"
    assert by_id["v5.0.0-12.2.2"]["status"] == "Not tested"
    assert "Passed" not in {row["status"] for row in result["controls"]}


@pytest.mark.parametrize(
    ("origin", "pin", "expected"),
    [
        ("http://localhost:3000", "127.0.0.1", ("127.0.0.1", 3000)),
        ("https://localhost:8443", "::1", ("::1", 8443, 0, 0)),
        ("http://[::1]:3000", "::1", ("::1", 3000, 0, 0)),
    ],
)
def test_registered_lab_preserves_exact_origin_and_pinned_port(origin, pin, expected):
    target, address, is_lab = authorize_private_target(origin + "/", "{}", json.dumps({origin: pin}))
    assert target == origin + "/"
    assert is_lab and address[4] == expected


@pytest.mark.parametrize("pin", ["10.0.0.1", "169.254.169.254", "8.8.8.8", "::ffff:127.0.0.1", "::1%25", "localhost"])
def test_lab_configuration_rejects_non_loopback_or_non_numeric_pins(pin):
    origin = "http://localhost:3000"
    with pytest.raises(ValueError, match="laboratory allowlist is invalid"):
        authorize_private_target(origin, "{}", json.dumps({origin: pin}))


@pytest.mark.parametrize("target", [
    "http://localhost:3001/", "https://localhost:3000/", "http://127.0.0.1:3000/", "http://[::1]:3000/",
])
def test_lab_requires_explicit_authorization_for_host_scheme_and_port(client, monkeypatch, target):
    monkeypatch.setenv("LOCAL_LAB_SCOPES", '{"http://localhost:3000":"127.0.0.1"}')
    response = client.post("/api/jobs", json={"profile": "private", "target": target})
    assert response.status_code == 403
    assert not client.get("/api/jobs").json()


@pytest.mark.parametrize("target", [
    "http://localhost:3000/account", "http://localhost:3000/?token=x",
    "http://localhost:3000/account#/route", "http://localhost:3000/?token=x#/route",
    "http://user@localhost:3000/",
    "http://localhost:0/", "http://localhost:65536/", "http://intranet.example:3000/",
])
def test_lab_rejects_out_of_scope_urls(client, monkeypatch, target):
    monkeypatch.setenv("LOCAL_LAB_SCOPES", '{"http://localhost:3000":"127.0.0.1"}')
    response = client.post("/api/jobs", json={"profile": "private", "target": target})
    assert response.status_code == 422
    assert not client.get("/api/jobs").json()


@pytest.mark.parametrize("suffix", ["#", "/#/", "/#/search?q=apple", "/#https://example.invalid/"])
def test_browser_fragments_keep_the_exact_registered_lab_root(suffix):
    origin = "http://localhost:3000"
    target, address, is_lab = authorize_private_target(
        origin + suffix, "{}", json.dumps({origin: "127.0.0.1"}),
    )
    assert target == origin + "/"
    assert address[4] == ("127.0.0.1", 3000)
    assert is_lab


def test_lab_registration_still_requires_an_origin_without_a_fragment():
    origin = "http://localhost:3000"
    with pytest.raises(ValueError, match="laboratory allowlist is invalid"):
        authorize_private_target(origin, "{}", json.dumps({origin + "/#/": "127.0.0.1"}))


@pytest.mark.parametrize("profile", ["quick", "comprehensive"])
def test_laboratory_registration_cannot_widen_public_scope(client, monkeypatch, profile):
    monkeypatch.setenv("LOCAL_LAB_SCOPES", '{"http://localhost:3000":"127.0.0.1"}')
    for target in ("http://localhost:3000", "http://127.0.0.1:3000", "http://localhost", "https://example.org:3000"):
        assert client.post("/api/jobs", json={"profile": profile, "target": target}).status_code == 422
    assert not client.get("/api/jobs").json()


@pytest.mark.parametrize("code", [200, 302])
def test_laboratory_review_uses_one_pinned_request_without_dns_or_redirects(client, monkeypatch, code):
    origin = "http://localhost:3000"
    monkeypatch.setenv("LOCAL_LAB_SCOPES", json.dumps({origin: "127.0.0.1"}))
    calls = []

    async def unexpected_network(*args):
        pytest.fail("Laboratory review attempted DNS resolution or a DNS inventory.")

    async def receive_fixture(target, address, sent):
        calls.append((target, address[4]))
        sent()
        headers = [("Content-Type", "text/html")]
        if code == 302:
            headers.append(("Location", "http://localhost:3001/"))
        return code, headers, b"<p>Local lab</p>", None, 10

    monkeypatch.setattr("backend.app.jobs.resolve", unexpected_network)
    monkeypatch.setattr("backend.app.jobs.dns_summary", unexpected_network)
    monkeypatch.setattr("backend.app.jobs.receive", receive_fixture)
    started = client.post("/api/jobs", json={"profile": "private", "target": origin})
    assert started.status_code == 201
    item = wait_completed(client, started.json()["id"])
    assert calls == [(origin + "/", ("127.0.0.1", 3000))]
    assert item["local_lab"] and item["attempts"] == item["requests"] == 1
    assert item["responses"][0]["status"] == code
    assert not item["dns"]
    if code == 302:
        assert any("Only the registered URL was requested" in error for error in item["errors"])
    else:
        assert "cleartext" not in {finding["rule"] for finding in item["findings"]}


def test_loopback_transport_sends_registered_host_and_nonstandard_port():
    async def audit():
        wire = []
        async def fixture(reader, writer):
            wire.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(fixture, "127.0.0.1", 0)
        async with server:
            port = server.sockets[0].getsockname()[1]
            origin = f"http://localhost:{port}"
            target, address, _ = authorize_private_target(origin, "{}", json.dumps({origin: "127.0.0.1"}))
            status, _, body, _, _ = await receive(target, address, lambda: None)
            assert status == 200 and body == b"OK"
            assert wire[0].startswith(b"GET / HTTP/1.1\r\n")
            assert f"\r\nhost: localhost:{port}\r\n".encode() in wire[0].lower()

    asyncio.run(audit())


def test_guided_roles_are_labelled_and_use_saved_findings(client):
    from backend.app.structured_analyst import ROLES

    item = wait_completed(client, demo(client))
    path = f'/api/jobs/{item["id"]}/analyst/guided'
    for role in ROLES:
        result = client.post(path, json={"finding": item["findings"][0]["id"], "role": role})
        assert result.status_code == 200
        guidance = result.json()
        assert guidance["source"] == "Rule-based guidance" and guidance["model"] is None
        assert guidance["role"] == role and len(guidance["steps"]) == 3
    assert client.post(path, json={"finding": "missing", "role": "analyst"}).status_code == 404
    assert client.post(path, json={"finding": item["findings"][0]["id"], "role": "operator"}).status_code == 422


@pytest.mark.parametrize("model_order, expected", [([3, 1, 2], "Ollama-ranked checklist"), ([1, 1, 3], "Rule-based guidance")])
def test_guided_provider_is_schema_bound_and_excludes_raw_evidence(client, monkeypatch, model_order, expected):
    from backend.app import structured_analyst

    real_client = httpx.AsyncClient
    calls = []

    async def available():
        return ["local-test"]

    def provider(request):
        body = json.loads(request.content)
        calls.append(body)
        assert body["stream"] is False and "order" in body["format"]["properties"]
        assert request.url.path == "/api/chat"
        return httpx.Response(200, json={
            "done": True, "message": {"content": json.dumps({"order": model_order})},
        })

    monkeypatch.setattr(analyst, "models", available)
    monkeypatch.setattr(structured_analyst.httpx, "AsyncClient", lambda **options: real_client(
        transport=httpx.MockTransport(provider), **options,
    ))
    item = wait_completed(client, demo(client))
    finding = item["findings"][0]
    finding.update(evidence="raw-evidence-secret", resource="raw-resource-secret", title="raw-title-secret")
    store.save(item)
    response = client.post(f'/api/jobs/{item["id"]}/analyst/guided', json={
        "finding": finding["id"], "role": "evidence-verifier", "model": "local-test",
    })
    assert response.status_code == 200
    assert response.json()["source"] == expected
    assert len(calls) == 1 and "secret" not in json.dumps(calls)
    first = 2 if expected == "Ollama-ranked checklist" else 0
    assert response.json()["steps"][0] == structured_analyst.ROLES["evidence-verifier"][first]


def test_guided_model_unavailable_falls_back(client, monkeypatch):
    async def unavailable():
        return []

    monkeypatch.setattr(analyst, "models", unavailable)
    item = wait_completed(client, demo(client))
    response = client.post(f'/api/jobs/{item["id"]}/analyst/guided', json={
        "finding": item["findings"][0]["id"], "role": "analyst", "model": "unavailable",
    })
    result = response.json()
    assert response.status_code == 200
    assert result["source"] == "Rule-based guidance" and result["model"] is None and result["fallback"]


def test_local_lab_review_persists_evidence_comparison_without_changing_findings(client):
    from backend.app.jobs import create

    target = "http://localhost:3000/"
    response = {"url": target, "method": "GET", "status": 200}
    baseline = create(target, "private", "Lab", [])
    current = create(target, "private", "Lab", [])
    for index, job in enumerate((baseline, current), 1):
        job.update(status="Complete", requests=1, attempts=1, local_lab=True, responses=[response],
                   created=f"2026-01-0{index}T00:00:00+00:00")
        store.save(job)
    path = f'/api/jobs/{current["id"]}'
    review = {"baseline": baseline["id"], "decision": "needs-follow-up", "note": "Check the same root sample."}
    result = client.post(path + "/lab-reviews", json=review)
    assert result.status_code == 201
    assert result.json()["counts"] == {"new": 0, "persistent": 0, "absent": 0, "out_of_scope": 0}
    assert client.get(path).json()["lab_reviews"] == [result.json()]
    assert client.get(path).json()["findings"] == []
    exported = client.get(path + "/reports/html")
    assert "Check the same root sample." in exported.text
    assert client.post(f'/api/jobs/{baseline["id"]}/lab-reviews',
                       json={**review, "baseline": current["id"]}).status_code == 422
    baseline["responses"] = [{**response, "status": 302}]
    store.save(baseline)
    assert client.post(path + "/lab-reviews", json=review).status_code == 422
    baseline["responses"] = [response]
    baseline["target"] = "http://localhost:3001/"
    store.save(baseline)
    assert client.post(path + "/lab-reviews", json=review).status_code == 422
