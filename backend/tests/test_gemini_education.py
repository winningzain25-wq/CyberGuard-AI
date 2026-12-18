"""Measure educational routing, output constraints and reviewed HSTS answers."""
import pytest

from backend.app import education_knowledge as knowledge
from backend.app import gemini_education as education


@pytest.fixture
def previous():
    plan = education.classify("Mujhe HSTS ki ghar wali misaal samjhao.")
    answer = knowledge.lesson(plan)
    return {"education": {**plan.metadata(), "facts": list(answer.fact_ids)}, "answer": answer.text}


@pytest.mark.parametrize(("question", "language", "style", "layout", "count", "length"), [
    ("Explain HSTS.", "en", "explanation", "paragraph", None, "normal"),
    ("Summarize HSTS in one line.", "en", "summary", "paragraph", None, "short"),
    ("Give three short points about HSTS.", "en", "explanation", "bullets", 3, "short"),
    ("Explain HSTS in 4 numbered points.", "en", "explanation", "numbered", 4, "normal"),
    ("Describe HSTS in detail.", "en", "explanation", "paragraph", None, "detailed"),
    ("Compare HSTS and HTTPS.", "en", "comparison", "paragraph", None, "normal"),
    ("Explain HSTS with a school analogy.", "en", "example", "paragraph", None, "normal"),
    ("Explain the limitations of HSTS.", "en", "limits", "paragraph", None, "normal"),
    ("HSTS ki sirf 3 short points mein wazahat karo.", "ur-latn", "explanation", "bullets", 3, "short"),
    ("HSTS ko teen points mein samjhao.", "ur-latn", "explanation", "bullets", 3, "normal"),
    ("HSTS ke do numbered points batao.", "ur-latn", "explanation", "numbered", 2, "normal"),
    ("HSTS aur HTTPS ka farq kya hai?", "ur-latn", "comparison", "paragraph", None, "normal"),
    ("HSTS ka mukhtasar khulasa do.", "ur-latn", "summary", "paragraph", None, "short"),
    ("Mujhe HSTS rozmarra ki misaal se samjhao.", "ur-latn", "example", "paragraph", None, "normal"),
    ("HSTS tafseel se batao.", "ur-latn", "explanation", "paragraph", None, "detailed"),
    ("HSTS کو آسان الفاظ میں سمجھائیں۔", "ur", "explanation", "paragraph", None, "normal"),
    ("HSTS کو ۳ مختصر نکات میں سمجھائیں۔", "ur", "explanation", "bullets", 3, "short"),
    ("HSTS کے تین نکات نمبر وار بتائیں۔", "ur", "explanation", "numbered", 3, "normal"),
    ("HSTS اور HTTPS کا فرق کیا ہے؟", "ur", "comparison", "paragraph", None, "normal"),
    ("HSTS کی روزمرہ مثال دیں۔", "ur", "example", "paragraph", None, "normal"),
    ("HSTS کی حدود کیا ہیں؟", "ur", "limits", "paragraph", None, "normal"),
    ("HSTS کا خلاصہ دیں۔", "ur", "summary", "paragraph", None, "short"),
    ("HSTS کو تفصیل سے سمجھائیں۔", "ur", "explanation", "paragraph", None, "detailed"),
])
def test_education_understands_format_instruction_and_language(question, language, style, layout, count, length):
    route = education.classify(question)
    assert route is not None
    assert (route.language, route.style) == (language, style)
    assert route.formatting == education.AnswerFormat(layout, count, length)
    answer = knowledge.lesson(route)
    chunks = education.format_explanation(answer.text, route)
    assert route.formatting.words is None
    if count:
        assert len(chunks) == count
        prefix = ("1. " if layout == "numbered" else "• ")
        assert chunks[0].startswith(prefix)


@pytest.mark.parametrize(("question", "language", "action", "count"), [
    ("Iski doosri misaal do", "ur-latn", "answer", None),
    ("Aur simple karo", "ur-latn", "simplify", None),
    ("Sirf 3 points mein batao", "ur-latn", "reformat", 3),
    ("Urdu mein translate karo", "ur", "translate", None),
    ("Previous answer summarize karo", "ur-latn", "summarize", None),
    ("ایک اور مثال دیں۔", "ur", "answer", None),
    ("Give another example in English.", "en", "answer", None),
    ("Summarize that in English.", "en", "summarize", None),
])
def test_education_resolves_follow_ups_from_local_context(previous, question, language, action, count):
    route = education.classify(question, previous)
    assert (route.topics, route.language, route.action, route.formatting.count) == (("HSTS",), language, action, count)
    answer = knowledge.lesson(route)
    text = education.format_explanation(answer.text, route)
    if route.style == "example" and action == "answer":
        assert len(text) == 1 and answer.fact_ids[0] != previous["education"]["facts"][0]
        assert "upgrade" not in answer.fact_ids
    elif action == "translate":
        assert list(answer.fact_ids) == previous["education"]["facts"]
    if count:
        assert len(text) == count
    # The probe markers and literal previous answer remain local.
    assert previous["answer"] not in str(route.prompt())


@pytest.mark.parametrize(("question", "expected"), [
    ("Explain HSTS max-age.", ("seconds", "expiry")),
    ("What does HSTS max-age=0 do?", ("valid HTTPS", "removes the learned entry", "parent policy")),
    ("Can HSTS be delivered over HTTP?", ("valid HTTPS response", "ignore the header over plain HTTP")),
    ("What happens on an HSTS first visit?", ("initial HTTP request can be insecure", "preload")),
    ("What does HSTS preload do?", ("before the first visit", "does not enroll", "browser updates")),
    ("Explain HSTS certificate errors.", ("stops at TLS certificate errors", "instead of offering a click-through")),
    ("Does HSTS include subdomains?", ("includeSubDomains", "does not include sibling domains")),
    ("How is an HSTS redirect different?", ("request to reach the server", "upgrades it locally first")),
    ("What are the limitations of HSTS?", ("reduces HTTP downgrade risk", "does not make a site safe from phishing")),
    ("HSTS mein max-age kya hota hai?", ("seconds", "purana timer")),
    ("HSTS کا preload کیا ہے؟", ("پہلی بار", "فہرست میں شامل نہیں ہوتا")),
])
def test_reviewed_hsts_answers_keep_the_protocol_qualifications(question, expected):
    route = education.classify(question)
    answer = knowledge.lesson(route)
    displayed = " ".join(education.format_explanation(answer.text, route))
    assert all(phrase in displayed for phrase in expected)


@pytest.mark.parametrize(("text", "message"), [
    ("1. The browser keeps a rule.\n2. HTTPS protects the connection.", "exactly 3 points"),
    ("1. The browser keeps a rule.\n2. The browser keeps a rule.\n3. The device sends a request.", "distinct points"),
    ("Here you go.\n1. TLS protects traffic.\n2. The endpoints still matter.", "mixed list items"),
    ("1. The browser uses HTTPS.\n2. Your website is missing HSTS.\n3. Check the rule.", "general educational"),
    ("1. TLS makes a site 100% secure.\n2. A certificate identifies the server.\n3. TLS protects traffic.", "security guarantee"),
    ("1. یہی جواب ہے۔\n2. براؤزر کا اصول۔\n3. محفوظ رابطہ۔", "requested language"),
    ("1. Yeh TLS hai.\n2. Data ko protect karta hai.\n3. Server verify hota hai.", "requested language"),
])
def test_generated_answer_is_rejected_before_any_invalid_format_can_be_streamed(text, message):
    route = education.classify("Give three short points about TLS.")
    with pytest.raises(education.EducationFormatError, match=message):
        education.format_explanation(text, route)


def test_formatter_removes_legacy_heading_and_normalizes_requested_numbering():
    route = education.classify("TLS ke teen numbered points batao.")
    chunks = education.format_explanation(
        "Aam wazahat: \n- TLS data ko protect karta hai.\n- Server ki pehchan check hoti hai.\n- Certificate bhi zaroori hai.",
        route,
    )
    assert [chunk[:3] for chunk in chunks] == ["1. ", "2. ", "3. "]


def test_hsts_directive_exception_does_not_remove_secret_filtering():
    assert not education.private_text("Explain max-age=0 for HSTS.")
    assert education.private_text("Explain max-age=0 for HSTS. cookie=abc123")
    assert education.classify("Explain HSTS for https://private.invalid/path") is None


def test_formatter_keeps_a_qualified_security_limit():
    route = education.classify("Can you explain TLS?")
    cautious = "TLS protects the connection. It does not make a site 100% secure."
    assert education.format_explanation(cautious, route) == (cautious,)


def test_requested_education_questions_route_without_default_word_budgets():
    csp = education.classify("Content Security Policy kya hoti hai? Daily life example do.")
    assert (csp.topics, csp.style, csp.language) == (("Content Security Policy",), "example", "ur-latn")
    previous = {"education": csp.metadata(), "answer": "Sochiye school ka darwaza."}
    exact = education.classify("CSP ko 50 words mein samjhao.", previous)
    assert exact.formatting.words == education.WordRequest("exact", 50)
    detail = education.classify("Explain HTTPS in comprehensive detail.")
    assert detail.formatting.length == "detailed" and detail.formatting.words is None
    points = education.classify("Sirf 3 short points mein batao.", previous)
    assert (points.formatting.count, points.formatting.length, points.formatting.words) == (3, "short", None)
    example = education.classify("Iski koi aur misaal do.", previous)
    assert example.previous_examples == ("school",) and example.topics == csp.topics
    translation = education.classify("Previous answer Urdu mein translate karo.", previous)
    assert translation.action == "translate" and translation.language == "ur"
    comparison = education.classify("Authentication aur Authorization ka comparison karo.")
    assert comparison.style == "comparison" and comparison.topics == ("Authentication", "Authorization")
    table = education.classify("Explain encryption and hashing in a table.")
    assert table.formatting.layout == "table" and table.topics == ("Encryption", "Hashing")
    referential = education.classify("Explain this topic in exactly 300 words.", previous)
    assert referential.topics == csp.topics and referential.formatting.words == education.WordRequest("exact", 300)
    complete = education.classify("Mujhe poori detail mein samjhao, koi word limit nahi.", previous)
    assert complete.topics == csp.topics and complete.formatting.length == "detailed" and complete.formatting.words is None
    assert "words" not in complete.prompt()["response_format"]


@pytest.mark.parametrize(("question", "mode", "count"), [
    ("Explain CSP in exactly 50 words.", "exact", 50),
    ("Explain CSP within 50 words.", "at_most", 50),
    ("Explain CSP in under 100 words.", "under", 100),
    ("CSP ko 100 se kam alfaaz mein samjhao.", "under", 100),
    ("CSP ko 100 alfaaz se zyada nahi likhna.", "at_most", 100),
    ("CSP کو ۵۰ الفاظ میں سمجھائیں۔", "exact", 50),
    ("CSP کو ۱۰۰ سے کم الفاظ میں سمجھائیں۔", "under", 100),
    ("CSP کو زیادہ سے زیادہ ۵۰ الفاظ میں سمجھائیں۔", "at_most", 50),
    ("Describe CSP in about 50 words.", "about", 50),
])
def test_word_request_parsing_across_languages(question, mode, count):
    selected = education.classify(question)
    assert selected.formatting.words == education.WordRequest(mode, count)


def test_explicit_word_boundaries_do_not_truncate_or_count_format_markers():
    text = "1. Policy limits resources.\n2. Browsers apply restrictions.\n3. Reporting records events."
    route = education.classify("Explain CSP in 3 numbered points and exactly 9 words.")
    assert education.format_explanation(text, route) == tuple(text.splitlines())
    under = education.classify("Explain CSP in under 9 words.")
    with pytest.raises(education.EducationConstraintError, match="under 9 words"):
        education.format_explanation(text, under)
    within = education.classify("Explain CSP within 9 words.")
    assert education.format_explanation(text, within) == (text,)
    approximate = education.classify("Explain CSP in about 50 words.")
    assert education.format_explanation(text, approximate) == (text,)


def test_table_format_is_checked_without_counting_pipe_markers_as_words():
    route = education.classify("Explain encryption and hashing in a table.")
    text = "| Concept | Function |\n| --- | --- |\n| Encryption | Protects confidentiality |\n| Hashing | Creates digests |"
    assert education.format_explanation(text, route) == (text,)
    assert education.word_count((text,)) == 8
    with pytest.raises(education.EducationConstraintError, match="matching columns"):
        education.format_explanation(text + "\n| Extra | Too | Many |", route)
    with pytest.raises(education.EducationConstraintError, match="with a header"):
        education.format_explanation("Encryption can be reversed using a key.", route)


def test_word_constraint_is_not_inherited_by_later_plain_follow_up():
    first = education.classify("Explain CSP in exactly 50 words.")
    further = education.classify("Now explain this in detail, with no word limit.",
                                 {"education": first.metadata(), "answer": "The public concept only."})
    assert further.formatting.words is None and further.formatting.length == "detailed"


def test_long_public_header_name_is_allowed_without_relaxing_secret_detection():
    route = education.classify("Explain CSP.")
    text = "Content-Security-Policy-Report-Only records policy violations without blocking resources."
    assert education.format_explanation(text, route) == (text,)
    assert education.private_text(text + " Authorization: Bearer redactthisvalue")
