
import json

import pytest

from backend.app import analyst, gemini_analyst as gemini
from backend.app.windows_credentials import VaultError
from backend.app.windows_launch import choose_key, frontend_ready, owns_server
from test_gemini_analyst import FAKE_KEY, ask, client, fixture_record, wire


class FakeVault:
    def __init__(self):
        self.value = None
        self.available = True
        self.reads = 0

    def read(self):
        self.reads += 1
        if not self.available:
            raise VaultError("Windows Credential Manager is unavailable.")
        return self.value

    def save(self, key):
        self.value = key

    def forget(self):
        self.value = None


def test_first_setup_and_later_launches_reuse_saved_key():
    vault = FakeVault()

    def should_not_prompt(_):
        pytest.fail("Only explicit first setup may ask for a key")

    assert choose_key(vault, environ={}) == (None, "missing")
    assert choose_key(vault, setup=True, prompt=lambda _: "", environ={"GEMINI_API_KEY": "env-only"}) == (None, "missing")
    assert vault.value is None
    assert choose_key(vault, setup=True, prompt=lambda _: FAKE_KEY, environ={}) == (FAKE_KEY, "configured")
    assert choose_key(vault, environ={"GEMINI_API_KEY": "env-only"}) == (FAKE_KEY, "configured")
    assert choose_key(vault, setup=True, prompt=should_not_prompt, environ={}) == (FAKE_KEY, "configured")
    vault.save("replacement-synthetic")
    assert choose_key(vault, environ={}) == ("replacement-synthetic", "configured")
    vault.forget()
    assert choose_key(vault, environ={}) == (None, "missing")


def test_local_only_and_vault_failure_ignore_both_key_sources():
    vault = FakeVault()
    vault.save(FAKE_KEY)
    environment = {"GEMINI_API_KEY": "env-only"}
    assert choose_key(vault, local_only=True, environ=environment) == (None, "local_only")
    assert vault.reads == 0 and vault.value == FAKE_KEY
    vault.available = False
    messages = []
    assert choose_key(vault, environ=environment, write=messages.append) == (None, "vault_unavailable")
    assert len(messages) == 1 and FAKE_KEY not in messages[0]
    assert vault.value == FAKE_KEY
    vault.available = True
    vault.forget()
    assert choose_key(vault, environ=environment) == ("env-only", "configured")
    assert vault.value is None


def test_authenticated_identity_and_frontend_readiness(monkeypatch):
    module = "backend.app.windows_launch.fetch"
    record = {"token": "test-ownership-token", "pid": 4321}
    seen = []

    def fetch(port, path, token=None, limit=0):
        seen.append((port, path, token))
        if path == "/api/status":
            return json.dumps({"application": "CyberGuard AI local", "pid": 4321}).encode()
        if path == "/":
            return b'<title>CyberGuard AI</title><script src="/assets/test.js"></script>'
        return b"x"

    monkeypatch.setattr(module, fetch)
    assert owns_server(8770, record)
    assert not owns_server(8771, {**record, "pid": 9999})
    assert frontend_ready(8770)
    assert seen[-1] == (8770, "/assets/test.js", None)
    monkeypatch.setattr(module, lambda *_args, **_kwargs: b"<title>CyberGuard AI</title>")
    assert not frontend_ready(8770)


@pytest.mark.parametrize("managed_state", ["configured", "local_only"])
def test_managed_gemini_status_and_explicit_chat(client, wire, monkeypatch, managed_state):
    calls, _ = wire
    monkeypatch.setattr(gemini, "_local_configuration",
                        (FAKE_KEY if managed_state == "configured" else None, managed_state))

    async def offline_models():
        return []

    monkeypatch.setattr(analyst, "models", offline_models)
    for _ in range(3):
        status = client.get("/api/status")
        assert status.json()["gemini"] == managed_state
        assert FAKE_KEY not in status.text
    assert not calls
    record = fixture_record()
    response = ask(client, record)
    assert FAKE_KEY not in response.text and FAKE_KEY not in json.dumps(client.get(f"/api/jobs/{record['id']}").json())
    if managed_state == "configured":
        assert response.status_code == 200 and len(calls) == 1
        assert "Google Gemini" in response.text
    else:
        assert response.status_code == 503 and "local-only session" in response.text and not calls
        local = client.post(f"/api/jobs/{record['id']}/analyst/question", json={
            "question": "Explain the evidence for all four observations", "scope": "assessment",
        })
        assert local.status_code == 200 and "Rule-based guidance" in local.text and not calls
