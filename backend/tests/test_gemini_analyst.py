import asyncio
import json
from types import SimpleNamespace

import httpx2
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from google import genai
from google.genai import errors, types

from backend.app import gemini_analyst as gemini, store
from backend.app import gemini_education, gemini_probe
from backend.app.jobs import ActiveJob, create, demo
from backend.app.main import app, question_stream
from backend.app.analyst_chat import Question
from test_app import client


FAKE_KEY = "cyberguard-mock-never-log-key-123456"
FIRST = "Meri offline demo ki saari observations simple Roman Urdu mein samjhao. Har observation ka saved evidence aur limitation batao."
FOLLOW_UP = "Is sample se kya confirm nahi hota?"
EDUCATION = "Mujhe HSTS simple alfaaz mein kisi daily life example ke sath samjhao."
EDUCATION_FOLLOW_UP = "Iski koi aur misaal batao."
GEMINI_EDUCATION = EDUCATION.replace("HSTS", "TLS")


def fixture_record():
    record = create(gemini.DEMO_TARGET, "demo", "Private project text stays local", [])
    findings, response = demo(ActiveJob(record))
    record.update(status="Complete", findings=findings, responses=[response])
    store.save(record)
    return record


@pytest.fixture
def wire(monkeypatch):
    calls = []
    flags = SimpleNamespace(failure=None, correction_failure=None, correction_succeeds=False, closed=0,
                            education_text=None, education_replies=[], education_finish="STOP")
    monkeypatch.setenv("GEMINI_API_KEY", FAKE_KEY)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)

    def disallow_ollama(*args, **kwargs):
        pytest.fail("Gemini must not invoke Ollama")

    monkeypatch.setattr("backend.app.analyst_chat.provider_plan", disallow_ollama)
    monkeypatch.setattr("backend.app.analyst.answer", disallow_ollama)

    class Session:
        async def __aenter__(self):
            return SimpleNamespace(models=self)

        async def __aexit__(self, *args):
            flags.closed += 1

        async def generate_content(self, *, model, contents, config):
            message = json.loads(contents)
            calls.append(message)
            assert model == gemini.DEFAULT_MODEL
            assert config.tools == []
            assert config.automatic_function_calling.disable
            assert config.automatic_continuation is False
            assert config.thinking_config.thinking_level == types.ThinkingLevel.MINIMAL
            assert config.thinking_config.include_thoughts is False
            assert FAKE_KEY not in contents and FAKE_KEY not in config.system_instruction
            if config.response_mime_type == "text/plain":
                assert config.response_json_schema is None
                assert set(message) <= {"topics", "language", "instruction", "follow_up", "requested_example_settings",
                                        "response_format", "follow_up_action", "reviewed_facts", "format_correction"}
                response = (flags.education_replies.pop(0) if flags.education_replies else flags.education_text) or {
                    "English": "Think of a building with one locked entrance. A browser remembers to use the secure entrance.",
                    "Roman Urdu in Latin script": "Sochiye ghar ka darwaza hamesha band rakhne ka usool hai.",
                    "Urdu in Urdu script": "فرض کریں کہ عمارت کا ایک محفوظ دروازہ ہے۔ براؤزر کو یہی راستہ یاد رہتا ہے۔",
                }[message["language"]]
                return types.GenerateContentResponse(candidates=[{
                    "finish_reason": flags.education_finish, "content": {"role": "model", "parts": [{"text": response}]},
                }])
            aliases = [row["alias"] for row in message["saved"]["observations"]]
            correction = gemini.CORRECTION in config.system_instruction
            failure = flags.correction_failure if correction and flags.correction_succeeds else flags.failure
            if isinstance(failure, BaseException):
                raise failure
            if failure == "blocked":
                return types.GenerateContentResponse(prompt_feedback={"block_reason": "SAFETY"})
            if failure == "empty":
                return types.GenerateContentResponse(candidates=[{"finish_reason": "STOP"}],
                                                     usage_metadata={"candidates_token_count": 0})
            document = json.dumps({
                "language": "ur" if message["question"] in {FIRST, FOLLOW_UP} else "en",
                "topics": ["evidence", "limitations"] if message["question"] != FOLLOW_UP else ["limitations"],
                "aliases": {"incorrect_alias": ["[99]", FAKE_KEY], "duplicate_alias": aliases[:1] * len(aliases),
                            "missing_alias": aliases[:-1]}.get(failure, aliases[::-1]),
            })
            if failure == "malformed":
                document = FAKE_KEY
            if failure == "schema":
                document = json.dumps({"language": "ur", "aliases": aliases})
            reason = {"interrupted": None, "output_limit": "MAX_TOKENS", "candidate_blocked": "SAFETY"}.get(failure, "STOP")
            return types.GenerateContentResponse(candidates=[{
                "finish_reason": reason, "content": {"role": "model", "parts": [{"text": document}]},
            }])

    def sdk_client(*, api_key, vertexai, http_options):
        assert api_key == FAKE_KEY and vertexai is False
        assert http_options.retry_options.attempts == 1
        assert http_options.base_url == "https://generativelanguage.googleapis.com"
        return SimpleNamespace(aio=Session())

    monkeypatch.setattr(genai, "Client", sdk_client)
    return calls, flags


def ask(client, record, question=FIRST, **scope):
    return client.post(f"/api/jobs/{record['id']}/analyst/question",
                       json={"provider": "gemini", "question": question, "scope": "assessment", **scope})


def test_gemini_scopes_presets_and_saved_follow_up(client, wire):
    calls, flags = wire
    record = fixture_record()
    first = ask(client, record)
    assert first.status_code == 200
    assert [json.loads(line)["kind"] for line in first.iter_lines()][0] == "start"
    assert "Saved record ki observations: 4" in first.text
    assert all(row["title"] in first.text for row in record["findings"])
    assert calls[0]["question"] == FIRST
    assert calls[0]["saved"]["observation_count"] == 4
    prompt = json.dumps(calls[0])
    for private in ("synthetic-marker", "training.example", record["id"], "Private project text"):
        assert private not in prompt
    assert set(calls[0]["saved"]["observations"][0]) == {"alias", "severity", "confidence", "label"}
    finding = record["findings"][0]["id"]
    with TestClient(app, base_url="http://localhost:8765") as reopened:
        follow = ask(reopened, record, FOLLOW_UP)
        assert "Sirf saved sample" in follow.text
        assert calls[1]["previous_questions"] == [FIRST]
        for intent in gemini.PRESETS:
            preset = reopened.post(f"/api/jobs/{record['id']}/analyst/chat",
                                   json={"provider": "gemini", "finding": finding, "intent": intent})
            assert preset.status_code == 200 and '"state": "complete"' in preset.text
            assert calls[-1]["question"] == gemini.PRESETS[intent]
            assert len(calls[-1]["saved"]["observations"]) == 1
    assert calls[2]["previous_questions"] == []
    assert flags.closed == 5
    saved = store.get(record["id"])["conversation"]
    assert saved[0]["source"] == gemini.SOURCE and saved[0]["model"] == gemini.DEFAULT_MODEL
    assert len(saved[0]["evidence_refs"]) == 4 and len(saved[-1]["evidence_refs"]) == 1
    assert FAKE_KEY not in json.dumps(saved)
    clear = client.delete(f"/api/jobs/{record['id']}/analyst/chat", params={"scope": "finding", "finding": finding})
    assert clear.status_code == 204 and len(store.get(record["id"])["conversation"]) == 2


def test_gemini_history_does_not_cross_record_revisions(client, wire):
    calls, _ = wire
    record = fixture_record()
    assert '"state": "complete"' in ask(client, record).text
    changed = store.get(record["id"])
    changed["findings"][0]["status"] = "Under review"
    store.save(changed)
    assert '"state": "complete"' in ask(client, record, FOLLOW_UP).text
    assert calls[-1]["previous_questions"] == []
    turns = store.get(record["id"])["conversation"]
    assert turns[0]["revision"] != turns[1]["revision"]


def test_gemini_english_to_roman_urdu_follow_up(client, wire):
    calls, _ = wire
    record = fixture_record()
    question = "Explain the offline demo observations and their evidence."
    assert "Saved observations: 4" in ask(client, record, question).text
    assert "Sirf saved sample" in ask(client, record, FOLLOW_UP).text
    assert calls[-1]["previous_questions"] == [question]


@pytest.mark.parametrize(("question", "language", "style"), [
    (GEMINI_EDUCATION, "Roman Urdu in Latin script", "example"),
    ("Imagine I'm new to this. Could you explain HTTPS with an everyday analogy in plain words?",
     "English", "example"),
    ("روزمرہ کی مثال سے سمجھائیں کہ TLS کیا ہے؟", "Urdu in Urdu script", "example"),
    ("Can you summarize HttpOnly cookies briefly?", "English", "summary"),
])
def test_gemini_accepts_natural_educational_questions(client, wire, question, language, style):
    calls, _ = wire
    record = fixture_record()
    reply = ask(client, record, question)
    assert reply.status_code == 200 and '"state": "complete"' in reply.text
    assert [json.loads(line)["kind"] for line in reply.iter_lines()] == ["start", "chunk", "end"]
    assert "Aam wazahat" not in reply.text and "General explanation" not in reply.text
    turn = store.get(record["id"])["conversation"][-1]
    assert turn["state"] == "complete" and not turn["evidence_refs"]
    assert turn["education"]["style"] == style
    prompt, = calls
    assert prompt["language"] == language and prompt["topics"]
    sent = json.dumps(prompt)
    for forbidden in (question, "training.example", "synthetic-marker", record["id"], record["project"]):
        assert forbidden not in sent


def test_gemini_education_reuses_safe_lesson_context_across_languages_and_keeps_evidence_separate(client, wire):
    calls, flags = wire
    record = fixture_record()
    assert '"state": "complete"' in ask(client, record, GEMINI_EDUCATION).text
    flags.education_text = "Sochiye school ka mehfooz darwaza."
    with TestClient(app, base_url="http://localhost:8765") as reopened:
        assert "school ka mehfooz darwaza" in ask(reopened, record, "Iski koi aur misaal school ki batao.").text
        flags.education_text = None
        summary = ask(reopened, record, "Summarize that in English.")
        assert '"state": "complete"' in summary.text
        evidence = ask(reopened, record, FIRST)
        assert '"state": "complete"' in evidence.text
    sequel, summary, evidence = calls[1:]
    assert sequel["language"] == "Roman Urdu in Latin script"
    assert sequel["requested_example_settings"] == ["school"]
    assert sequel["follow_up"] == {"previous_topics": ["TLS"], "previous_format": "example",
                                   "previous_example_settings": ["home"]}
    assert summary["topics"] == ["TLS"] and summary["language"] == "English"
    assert summary["follow_up"]["previous_example_settings"] == ["school"]
    assert "Sochiye" not in json.dumps(calls)
    assert evidence["previous_questions"] == [] and evidence["saved"]["observation_count"] == 4
    turns = store.get(record["id"])["conversation"]
    assert not any(turn["evidence_refs"] for turn in turns[:3]) and len(turns[-1]["evidence_refs"]) == 4


def test_education_cloud_gate_and_response_guard(client, wire):
    calls, flags = wire
    record = fixture_record()
    for question in (EDUCATION + " cookie=session-secret", EDUCATION + " https://staff.example/hidden",
                     "How do I bypass HSTS?", "Explain HSTS using my source code"):
        assert ask(client, record, question).status_code == 422
    store.save({**record, "profile": "private"})
    assert ask(client, record, EDUCATION).status_code == 403
    assert calls == []
    store.save(record)
    flags.education_text = "Your website is missing HSTS according to the saved evidence."
    reply = ask(client, record, GEMINI_EDUCATION)
    assert '"state": "failed"' in reply.text and '"kind": "chunk"' not in reply.text
    assert flags.education_text not in reply.text
    assert store.get(record["id"])["conversation"][-1]["answer"] == ""
    flags.education_text = None
    assert '"state": "complete"' in ask(client, record, GEMINI_EDUCATION + " NadirLab class").text
    assert "NadirLab" not in json.dumps(calls)


def test_education_history_does_not_cross_assessments_or_scopes(client, wire):
    calls, _ = wire
    record = fixture_record()
    assert '"state": "complete"' in ask(client, record, EDUCATION).text
    assert ask(client, fixture_record(), EDUCATION_FOLLOW_UP).status_code == 422
    assert ask(client, record, EDUCATION_FOLLOW_UP, scope="finding", finding=record["findings"][0]["id"]).status_code == 422
    assert calls == []


def test_reviewed_hsts_conversation_handles_three_short_points_and_translation_without_gemini(client, wire, monkeypatch):
    calls, _ = wire
    monkeypatch.delenv("GEMINI_API_KEY")
    record = fixture_record()
    for question in (
        EDUCATION,
        "Iski doosri misaal do",
        "Ek aur misaal batao",
        "Aur simple karo",
        "Sirf 3 short points mein batao",
        "Urdu mein translate karo",
        "Previous answer summarize karo",
    ):
        reply = ask(client, record, question)
        assert reply.status_code == 200 and '"state": "complete"' in reply.text
        assert "Aam wazahat" not in reply.text
    original, second, third, simpler, points, translated, summary = store.get(record["id"])["conversation"]
    assert len({turn["education"]["facts"][0] for turn in (original, second, third)}) == 3
    assert len(second["education"]["facts"]) == 1
    assert simpler["education"]["formatting"]["length"] == "short"
    assert len(points["answer"].splitlines()) == len(translated["answer"].splitlines()) == 3
    assert all(line.startswith("• ") for line in points["answer"].splitlines())
    assert len(points["answer"].split()) <= 60
    assert points["education"]["facts"] == translated["education"]["facts"]
    assert translated["education"]["language"] == "ur" and summary["education"]["style"] == "summary"
    assert all(turn["source"] == "Reviewed education" and not turn["evidence_refs"]
               for turn in (original, second, third, simpler, points, translated, summary))
    assert calls == []


def test_invalid_gemini_point_count_fails_before_any_lesson_text_is_published(client, wire):
    calls, flags = wire
    record = fixture_record()
    flags.education_text = "1. TLS data ko protect karta hai.\n2. Server ki pehchan check hoti hai."
    reply = ask(client, record, "TLS ke sirf 3 short points batao.")
    assert '"state": "failed"' in reply.text and "exactly 3 points" in reply.text
    assert '"kind": "chunk"' not in reply.text and len(calls) == 2
    assert calls[-1]["format_correction"].startswith("The reply needed exactly 3 points")
    assert store.get(record["id"])["conversation"][-1]["answer"] == ""


@pytest.mark.parametrize("size", [100, 300, 500, 1000, 2000])
def test_gemini_default_lesson_streams_long_output_without_extra_requests(client, wire, size):
    calls, flags = wire
    record = fixture_record()
    flags.education_text = ("Secure transport provides confidentiality and integrity for communication. " * size).split()[:size]
    flags.education_text = " ".join(flags.education_text)
    reply = ask(client, record, "Explain HTTPS in comprehensive detail.")
    assert '"state": "complete"' in reply.text and len(calls) == 1
    assert calls[0]["response_format"] == {"layout": "paragraph", "count": None, "length": "detailed"}
    turn = store.get(record["id"])["conversation"][-1]
    assert len(turn["answer"].split()) == size and turn["answer"] == flags.education_text


def test_gemini_corrects_explicit_word_count_once_without_resending_reply(client, wire):
    calls, flags = wire
    record = fixture_record()
    words = "CSP browser ko batati hai ke kaun se resources load ho sakte hain".split()
    flags.education_replies = ["CSP ka chhota jawab hai.", " ".join((words * 6)[:50])]
    reply = ask(client, record, "CSP ko 50 words mein samjhao.")
    assert '"state": "complete"' in reply.text and len(calls) == 2
    assert calls[0]["response_format"]["words"] == {"mode": "exact", "count": 50}
    assert "5 words" in calls[1]["format_correction"]
    assert "CSP ka chhota jawab" not in json.dumps(calls)
    answer = store.get(record["id"])["conversation"][-1]["answer"]
    assert gemini_education.word_count([answer]) == 50


def test_gemini_token_limit_signals_incomplete_without_format_retry(client, wire):
    calls, flags = wire
    record = fixture_record()
    flags.education_finish = "MAX_TOKENS"
    reply = ask(client, record, "Explain CSP in exactly 300 words.")
    assert '"state": "failed"' in reply.text and "reply is incomplete" in reply.text
    assert '"kind": "chunk"' not in reply.text and len(calls) == 1
    assert not store.get(record["id"])["conversation"][-1]["answer"]


def test_gemini_comparison_table_and_follow_up_length_use_same_safe_context(client, wire):
    calls, flags = wire
    record = fixture_record()
    flags.education_text = "Authentication se pehchan verify hoti hai. Authorization tay karta hai ke aap kya kar sakte hain."
    comparison = ask(client, record, "Authentication aur Authorization ka comparison karo.")
    assert '"state": "complete"' in comparison.text
    assert calls[-1]["topics"] == ["Authentication", "Authorization"]
    table = "| Concept | Role |\n| --- | --- |\n| Encryption | Protects confidentiality |\n| Hashing | Produces a digest |"
    flags.education_text = table
    reply = ask(client, record, "Explain encryption and hashing in a table.")
    assert '"state": "complete"' in reply.text and "| Encryption | Protects confidentiality |" in reply.text
    flags.education_text = " ".join(("Encryption protects confidentiality whereas hashing produces a digest. " * 50).split()[:300])
    assert '"state": "complete"' in ask(client, record, "Explain this topic in exactly 300 words.").text
    assert calls[-1]["topics"] == ["Encryption", "Hashing"]
    assert calls[-1]["response_format"]["words"] == {"mode": "exact", "count": 300}
    flags.education_text = " ".join(("Encryption data ko protect karti hai aur hashing digest banati hai. " * 65).split()[:500])
    assert '"state": "complete"' in ask(client, record, "Mujhe poori detail mein samjhao, koi word limit nahi.").text
    assert calls[-1]["response_format"] == {"layout": "paragraph", "count": None, "length": "detailed"}
    turns = store.get(record["id"])["conversation"]
    assert gemini_education.word_count([turns[-2]["answer"]]) == 300
    assert gemini_education.word_count([turns[-1]["answer"]]) == 500
    assert len(calls) == 4 and table not in json.dumps(calls)


def test_gemini_sdk_educational_request_sends_only_a_public_lesson(client, monkeypatch):
    real_client = genai.Client
    question = "Could you explain TLS with an everyday example for the NadirLab class?"
    record = fixture_record()
    monkeypatch.setenv("GEMINI_API_KEY", FAKE_KEY)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    calls = []

    async def transport(request):
        assert request.url.host == "generativelanguage.googleapis.com"
        assert request.url.path.endswith("/models/gemini-3.5-flash-lite:generateContent")
        assert request.headers["x-goog-api-key"] == FAKE_KEY
        payload = json.loads(request.content)
        config = payload["generationConfig"]
        assert config["responseMimeType"] == "text/plain" and "responseJsonSchema" not in config
        assert not payload.get("tools")
        sent = json.loads(payload["contents"][0]["parts"][0]["text"])
        assert sent["topics"] == ["TLS"] and set(sent) == {"topics", "language", "instruction", "response_format", "reviewed_facts"}
        assert "does not fix application flaws" in sent["reviewed_facts"][0]
        serialized = json.dumps(payload)
        for forbidden in (question, "NadirLab", record["id"], record["project"], "training.example", FAKE_KEY):
            assert forbidden not in serialized
        calls.append(sent)
        return httpx2.Response(200, json={"candidates": [{
            "finishReason": "STOP", "content": {"parts": [{"text": "A secure entrance is like a door with a remembered rule."}]},
        }]})

    def mock_client(*, api_key, vertexai, http_options):
        http_options.httpx_async_client = httpx2.AsyncClient(transport=httpx2.MockTransport(transport))
        return real_client(api_key=api_key, vertexai=vertexai, http_options=http_options)

    monkeypatch.setattr(genai, "Client", mock_client)
    reply = ask(client, record, question)
    assert "a door with a remembered rule" in reply.text and '"state": "complete"' in reply.text
    assert len(calls) == 1


def test_gemini_refuses_private_missing_key_and_ambiguous_questions(client, wire, monkeypatch):
    calls, _ = wire
    record = fixture_record()
    for question in ("Explain https://example.org", "Explain cookie=secret", "Explain John Smith", "Summarize 10.0.0.1",
                     "Show my source code", "How can I exploit this?", FAKE_KEY):
        assert ask(client, record, question).status_code == 422
    for profile in ("quick", "private", "capture", "source"):
        store.save({**record, "profile": profile})
        assert ask(client, record).status_code == 403
    store.save({**record, "responses": [{**record["responses"][0], "duration": 47}]})
    assert ask(client, record).status_code == 403
    finding = record["findings"][0]["id"]
    path = f"/api/jobs/{record['id']}/analyst/chat"
    assert client.post(path, json={"provider": "gemini", "finding": finding, "intent": "explain"}).status_code == 403
    store.save(record)
    monkeypatch.delenv("GEMINI_API_KEY")
    assert ask(client, record).status_code == 503
    assert client.post(path, json={"provider": "gemini", "finding": finding, "intent": "fix"}).status_code == 503
    assert calls == [] and store.get(record["id"])["conversation"] == []
    assert '"state": "complete"' in client.post(
        f"/api/jobs/{record['id']}/analyst/question", json={"question": FIRST, "scope": "assessment"}
    ).text


@pytest.mark.parametrize(("failure", "message"), [
    (errors.ClientError(401, {"error": {"message": FAKE_KEY}}), "denied"),
    (errors.ClientError(429, {"error": {"message": FAKE_KEY}}), "quota"),
    (errors.ClientError(404, {"error": {"message": FAKE_KEY}}), "unavailable"),
    (errors.ServerError(503, {"error": {"message": FAKE_KEY}}), "service error (503)"),
    (TimeoutError(), "timed out"),
    (httpx2.ReadTimeout(FAKE_KEY), "timed out"),
    (OSError(FAKE_KEY), "offline"),
    ("incorrect_alias", "references"),
    ("duplicate_alias", "references"),
    ("missing_alias", "references"),
    ("blocked", "blocked"),
    ("candidate_blocked", "content restriction"),
    ("output_limit", "output limit"),
    ("malformed", "not valid review JSON"),
    ("schema", "review format"),
    ("interrupted", "interrupted"),
    ("empty", "empty"),
])
def test_gemini_failure_counts_are_bounded_and_failed_turns_remain_unpublished(client, wire, caplog, failure, message):
    calls, flags = wire
    record = fixture_record()
    flags.failure = failure
    failed = ask(client, record)
    count = 2 if failure in {"incorrect_alias", "duplicate_alias", "missing_alias", "malformed", "schema"} else 1
    assert message in failed.text and '"state": "failed"' in failed.text and len(calls) == count
    assert '"kind": "chunk"' not in failed.text and FAKE_KEY not in failed.text + caplog.text
    saved = store.get(record["id"])["conversation"][-1]
    assert saved["state"] == "failed" and not saved["answer"] and not saved["evidence_refs"]
    flags.failure = None
    assert '"state": "complete"' in ask(client, record).text and len(calls) == count + 1
    assert calls[-1]["previous_questions"] == []


@pytest.mark.parametrize("limit_on_retry", [False, True])
def test_gemini_corrects_follow_up_once_and_preserves_its_scope(client, wire, caplog, limit_on_retry):
    calls, flags = wire
    record = fixture_record()
    english = "Explain the offline demo observations."
    assert '"state": "complete"' in ask(client, record, english).text
    flags.failure = "incorrect_alias"
    flags.correction_succeeds = True
    if limit_on_retry:
        flags.correction_failure = errors.ClientError(429, {"error": {"message": FAKE_KEY}})
    answer = ask(client, record, FOLLOW_UP)
    assert len(calls) == 3 and calls[-1] == calls[-2]
    assert calls[-1]["previous_questions"] == [english]
    assert FAKE_KEY not in caplog.text + answer.text
    assert "'unexpected': ['[99]']" in caplog.text and "'redacted_unexpected': 1" in caplog.text
    turns = store.get(record["id"])["conversation"]
    assert len(turns) == 2
    if limit_on_retry:
        assert "quota" in answer.text and not turns[-1]["evidence_refs"]
    else:
        assert "Sirf saved sample" in answer.text
        assert turns[0]["evidence_refs"] == turns[1]["evidence_refs"]


def test_gemini_reference_diagnostics_hide_arbitrary_model_strings():
    issues = gemini.reference_issues(["[1]", "[1]", "[9]", FAKE_KEY], ["[1]", "[2]"])
    assert issues == {"expected": ["[1]", "[2]"], "missing": ["[2]"], "duplicates": ["[1]"],
                      "unexpected": ["[9]"], "redacted_duplicates": 0, "redacted_unexpected": 1}


def test_gemini_unknown_topic_never_carries_evidence_references():
    def review(aliases):
        info = gemini.ResponseDiagnostics()
        result = gemini.ResponseReview(info)
        result.read(types.GenerateContentResponse(candidates=[{
            "finish_reason": "STOP", "content": {"parts": [{"text": json.dumps({
                "language": "en", "topics": ["unknown"], "aliases": aliases,
            })}]},
        }]))
        return result, info

    invalid, info = review(["[1]"])
    with pytest.raises(gemini.GenerationError, match="evidence references"):
        invalid.validate(["[1]"])
    assert info.reference_issues["expected"] == [] and info.reference_issues["unexpected"] == ["[1]"]
    valid, _ = review([])
    assert valid.validate(["[1]"]).aliases == []


def test_gemini_cancellation_releases_assessment(client, wire, monkeypatch):
    record = fixture_record()
    request = Question(question=FIRST, scope="assessment", provider="gemini")

    async def scenario():
        entered, released = asyncio.Event(), asyncio.Event()

        async def wait(*args):
            entered.set()
            try:
                await asyncio.Future()
            finally:
                released.set()

        monkeypatch.setattr(gemini, "plan", wait)
        stream = question_stream(record["id"], request).body_iterator
        assert '"kind": "start"' in await anext(stream)
        receiving = asyncio.create_task(anext(stream))
        await entered.wait()
        with pytest.raises(HTTPException) as busy:
            question_stream(record["id"], request)
        assert busy.value.status_code == 409
        receiving.cancel()
        with pytest.raises(asyncio.CancelledError):
            await receiving
        assert released.is_set()
        saved = store.get(record["id"])["conversation"][-1]
        assert saved["state"] == "incomplete" and not saved["answer"] and not saved["evidence_refs"]
        retry = question_stream(record["id"], request).body_iterator
        assert '"kind": "start"' in await anext(retry)
        await retry.aclose()

    asyncio.run(scenario())


def test_gemini_installed_sdk_compares_json_and_stream_without_retries(monkeypatch, caplog):
    real_client = genai.Client
    requests = []
    failure = None

    async def transport(request):
        requests.append(request)
        assert request.url.host == "generativelanguage.googleapis.com"
        method = request.url.path.rsplit(":", 1)[-1]
        assert method in {"streamGenerateContent", "generateContent"}
        assert f"/models/{gemini.DEFAULT_MODEL}:" in request.url.path
        assert request.headers["x-goog-api-key"] == FAKE_KEY
        assert FAKE_KEY not in str(request.url) and FAKE_KEY.encode() not in request.content
        payload = json.loads(request.content)
        correcting = gemini.CORRECTION in payload["systemInstruction"]["parts"][0]["text"]
        assert payload["generationConfig"]["responseMimeType"] == "application/json"
        assert payload["generationConfig"]["thinkingConfig"] == {"include_thoughts": False, "thinking_level": "MINIMAL"}
        assert payload["generationConfig"]["maxOutputTokens"] == 1024
        schema = payload["generationConfig"]["responseJsonSchema"]
        properties = schema["properties"]
        assert schema["type"] == "object" and "anyOf" not in schema and "default" not in properties["brief"]
        assert properties["aliases"] == {"type": "array", "items": {"type": "string"},
                                          "title": "Aliases", "maxItems": 20}
        assert "unknown" in properties["topics"]["items"]["enum"]
        assert not payload.get("tools")
        if failure == 429:
            return httpx2.Response(429, json={"error": {"code": 429, "message": FAKE_KEY}})
        if failure == 503:
            assert method == "streamGenerateContent"
            error = {"error": {"code": 503, "status": "UNAVAILABLE", "message": FAKE_KEY}}
            return httpx2.Response(200, headers={"Content-Type": "text/event-stream"},
                                  text=f"data: {json.dumps(error)}\n\n")
        aliases = ["[1]"] if failure == "missing" and not correcting else ["[2]", "[1]"]
        document = json.dumps({"language": "ur", "topics": ["limitations"], "aliases": aliases})
        usage = {"promptTokenCount": 341, "candidatesTokenCount": 28, "thoughtsTokenCount": 9}
        if method == "generateContent":
            return httpx2.Response(200, json={
                "candidates": [{"finishReason": "STOP", "content": {"role": "model", "parts": [{"text": document}]}}],
                "usageMetadata": usage,
            })
        chunks = [
            {"candidates": [{"content": {"role": "model", "parts": [{"text": FAKE_KEY, "thought": True}]}}]},
            {"candidates": [{"content": {"role": "model", "parts": [{"text": document[:17]}]}}]},
            {"candidates": [{"content": {"role": "model", "parts": [{"text": document[17:]}]}}]},
            {"candidates": [{"finishReason": "STOP"}]},
            {"usageMetadata": usage},
        ]
        return httpx2.Response(200, headers={"Content-Type": "text/event-stream"},
                              text="".join(f"data: {json.dumps(chunk)}\n\n" for chunk in chunks))

    def mock_client(*, api_key, vertexai, http_options):
        http_options.httpx_async_client = httpx2.AsyncClient(transport=httpx2.MockTransport(transport))
        return real_client(api_key=api_key, vertexai=vertexai, http_options=http_options)

    monkeypatch.setattr(genai, "Client", mock_client)
    context = {"observations": [{"alias": "[1]"}, {"alias": "[2]"}]}
    checked = []
    for streaming in (False, True):
        attempts = []
        checked.append(asyncio.run(gemini.plan(FAKE_KEY, gemini.DEFAULT_MODEL, FOLLOW_UP, [], context,
                                              streaming=streaming, diagnostics=attempts)))
        info, = attempts
        assert info.finish_reason == "STOP" and info.usage["prompt_token_count"] == 341
        assert info.usage["candidates_token_count"] == 28 and info.usage["thoughts_token_count"] == 9
        assert info.thought_parts == int(streaming)
    assert checked[0] == checked[1] and checked[0].aliases == ["[1]", "[2]"]
    failure = "missing"
    for streaming in (False, True):
        attempts = []
        repaired = asyncio.run(gemini.plan(FAKE_KEY, gemini.DEFAULT_MODEL, FOLLOW_UP, ["Explain the offline demo."],
                                           context, streaming=streaming, diagnostics=attempts))
        assert repaired == checked[0]
        first, second = attempts
        assert first.error == "evidence_invalid" and first.finish_reason == "STOP"
        assert first.reference_issues["missing"] == ["[2]"] and second.reference_issues is None
        payloads = [json.loads(request.content) for request in requests[-2:]]
        assert payloads[0]["contents"] == payloads[1]["contents"]
    failure = 429
    with pytest.raises(gemini.GeminiError, match="quota"):
        asyncio.run(gemini.plan(FAKE_KEY, gemini.DEFAULT_MODEL, FOLLOW_UP, [], context))
    failure = 503
    attempts = []
    with pytest.raises(gemini.GenerationError, match=r"service error \(503\)") as error:
        asyncio.run(gemini.plan(FAKE_KEY, gemini.DEFAULT_MODEL, FOLLOW_UP, [], context,
                                streaming=True, diagnostics=attempts))
    info, = attempts
    assert error.value.code == "provider_unavailable" and info.provider_code == 503
    assert FAKE_KEY not in caplog.text and len(requests) == 8


def test_gemini_serialized_schema_ladder_reports_previous_rejection_without_raw_payloads(monkeypatch, capsys):
    real_client = genai.Client
    seen = []
    path = "generation_config.response_json_schema.any_of[1].properties.aliases.max_items"
    message_path = f"GenerateContentRequest.{path}"

    async def transport(request):
        payload = json.loads(request.content)
        assert FAKE_KEY not in str(request.url) and FAKE_KEY.encode() not in request.content
        assert request.headers["x-goog-api-key"] == FAKE_KEY
        method = request.url.path.rsplit(":", 1)[-1]
        config = payload.get("generationConfig", {})
        schema = config.get("responseJsonSchema")
        seen.append((method, payload, schema))
        if schema and "anyOf" in schema and "maxItems" in schema["anyOf"][1]["properties"]["aliases"]:
            raw = {"error": {
                "code": 400, "status": "INVALID_ARGUMENT", "message": f"{message_path}: {FAKE_KEY}",
                "details": [
                    {"@type": "type.googleapis.com/google.rpc.ErrorInfo",
                     "reason": "INVALID_JSON_SCHEMA", "metadata": {"secret": FAKE_KEY}},
                    {"@type": "type.googleapis.com/google.rpc.BadRequest",
                     "fieldViolations": [{"field": message_path, "description": FAKE_KEY}]},
                ],
            }}
            return httpx2.Response(400, json=raw)
        if "systemInstruction" in payload:
            reply = json.dumps({"language": "en", "topics": ["evidence"], "aliases": ["[1]", "[2]", "[3]", "[4]"]})
        else:
            reply = json.dumps({"answer": "demo"}) if config.get("responseMimeType") else "demo"
        response = {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": reply}]}}]}
        if method == "streamGenerateContent":
            return httpx2.Response(200, headers={"Content-Type": "text/event-stream"},
                                   text=f"data: {json.dumps(response)}\n\n")
        return httpx2.Response(200, json=response)

    def mock_client(*, api_key, vertexai, http_options):
        options = http_options
        assert options.retry_options.attempts == 1
        options.httpx_async_client = httpx2.AsyncClient(transport=httpx2.MockTransport(transport))
        return real_client(api_key=api_key, vertexai=vertexai, http_options=options)

    monkeypatch.setattr(genai, "Client", mock_client)
    assert asyncio.run(gemini_probe.schema_check(FAKE_KEY)) == 0
    output = capsys.readouterr().out
    assert FAKE_KEY not in output
    results = [json.loads(line) for line in output.splitlines()]
    stages = [row for row in results if "stage" in row]
    assert [row["stage"] for row in stages] == [
        "minimal_text", "basic_json", "minimal_structured", "full_schema", "full_schema", "previous_union",
        "previous_union_without_zero_max",
    ]
    assert [row["state"] for row in stages] == ["complete"] * 5 + ["request_rejected", "complete"]
    rejected = stages[-2]
    assert rejected["provider_status"] == "INVALID_ARGUMENT"
    assert rejected["provider_reason"] == "INVALID_JSON_SCHEMA"
    assert rejected["parameter_paths"] == [path]
    assert rejected["frames"] == 0 and rejected["usage"] == {}
    assert results[-3] == {"schema_comparison": "previous_union_rejected"}
    assert results[-1] == {"schema_comparison": "zero_max_items_isolated"}
    assert len(seen) == 7
    assert seen[0][2] is None and seen[1][2] is None and "answer" in seen[2][2]["properties"]
    assert seen[3][1] == seen[4][1]
    old_payload = seen[5][1]
    seen[5][2]["anyOf"][1]["properties"]["aliases"].pop("maxItems")
    assert old_payload == seen[6][1]
    old_payload["generationConfig"]["responseJsonSchema"] = seen[3][2]
    assert seen[3][1] == old_payload


def test_gemini_400_extracts_only_safe_message_fields_and_distinguishes_key_errors():
    diag = gemini.ResponseDiagnostics()
    error = gemini.provider_failure(errors.ClientError(400, {"error": {
        "status": "INVALID_ARGUMENT",
        "message": f'Invalid schema at generationConfig.responseJsonSchema.anyOf[0].properties["aliases"].maxItems {FAKE_KEY}',
    }}), diag)
    assert error.code == "request_rejected" and "API key" not in str(error)
    assert diag.provider_reason == "INVALID_SCHEMA"
    assert diag.parameter_paths == ["generation_config.response_json_schema.any_of[0].properties.aliases.max_items"]
    assert FAKE_KEY not in str(error)
    access = gemini.provider_failure(errors.ClientError(400, {"error": {
        "status": "INVALID_ARGUMENT", "message": "API key not valid. Please pass a valid API key.",
    }}), gemini.ResponseDiagnostics())
    assert access.code == "access"


def test_gemini_probe_compares_the_same_allowlisted_sample_and_follow_up(monkeypatch, capsys):
    calls = []

    async def plan(key, model, question, history, context, *, streaming, diagnostics):
        calls.append((streaming, question, list(history), context))
        diagnostics.append(gemini.ResponseDiagnostics())
        assert gemini.approved_question(question)
        assert key == FAKE_KEY and model == gemini.DEFAULT_MODEL
        assert "training.example" not in json.dumps(context) and "synthetic-marker" not in json.dumps(context)
        return gemini.GeminiPlan(language="ur" if history else "en", topics=["limitations"],
                                 aliases=[row["alias"] for row in context["observations"]])

    monkeypatch.setattr(gemini, "plan", plan)
    assert asyncio.run(gemini_probe.compare(FAKE_KEY, "both", follow_up=True)) == 0
    lines = capsys.readouterr().out
    assert FAKE_KEY not in lines
    assert [json.loads(line)["state"] for line in lines.splitlines()] == ["complete"] * 4
    assert [json.loads(line)["request_count"] for line in lines.splitlines()] == [1] * 4
    assert [stream for stream, *_ in calls] == [False, False, True, True]
    assert calls[0][1] == calls[2][1] and calls[1][2] == calls[3][2] == [calls[0][1]]
