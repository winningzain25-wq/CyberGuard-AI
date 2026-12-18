"""Verify the production Analyst UI with a disposable database and no cloud traffic."""
import json
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageChops
from playwright.sync_api import expect, sync_playwright

from analyst_chat_browser import open_analyst
from browser_check import downloaded_bytes
from evidence_visual_check import ROOT, VIEWPORTS, server

sys.path.insert(0, str(ROOT))
from test_gemini_analyst import EDUCATION, EDUCATION_FOLLOW_UP, FAKE_KEY, FIRST, FOLLOW_UP

MOCK_PROVIDER = f"""
import asyncio
import os
from backend.app import analyst_chat, gemini_analyst
os.environ["GEMINI_API_KEY"] = {FAKE_KEY!r}
os.environ.pop("GEMINI_MODEL", None)
stopped_question = "Summarize the demo evidence"
waited = False

async def plan(key, model, question, history, context):
    global waited
    assert key == {FAKE_KEY!r}
    if question == stopped_question and not waited:
        waited = True
        await asyncio.sleep(30)
    if question == {FOLLOW_UP!r}:
        assert history == [{FIRST!r}]
    return gemini_analyst.GeminiPlan(
        language="ur" if question in ({FIRST!r}, {FOLLOW_UP!r}) else "en",
        topics=["evidence", "limitations"] if question != {FOLLOW_UP!r} else ["limitations"],
        aliases=[row["alias"] for row in context["observations"]],
    )

async def no_ollama(*args, **kwargs):
    raise AssertionError("Gemini must not invoke Ollama inference")

async def explain(key, model, education):
    assert key == {FAKE_KEY!r} and education.topics == ("Content Security Policy",)
    assert education.formatting.words is None
    answer = " ".join(("CSP controls which resources the browser can load. " * 40).split()[:300])
    return gemini_analyst.gemini_education.format_explanation(answer, education)

gemini_analyst.plan = plan
gemini_analyst.explain = explain
analyst_chat.provider_plan = no_ollama
"""


def choose_gemini(page):
    provider = page.get_by_role("combobox", name="Provider", exact=True)
    expect(provider.locator("option")).to_have_text(["Rule-based guidance", "Google Gemini"])
    provider.select_option(label="Google Gemini")
    expect(page.get_by_text("Cloud AI: send only non-sensitive questions and approved demo data.")).to_be_visible()
    expect(page.get_by_text("Google Gemini selected", exact=True)).to_be_visible()
    return provider


def screenshots(browser, origin, folder, candidate):
    folder.mkdir(parents=True, exist_ok=True)
    for width, height in VIEWPORTS:
        page = browser.new_page(viewport={"width": width, "height": height}, reduced_motion="reduce",
                                locale="en-US", timezone_id="UTC")
        page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(origin + "/") else route.abort())
        page.add_init_script("let s=42; Math.random=()=>((s=(1664525*s+1013904223)>>>0)/4294967296)")
        page.clock.set_fixed_time(1796119202000)
        for view in ("dashboard", "analyst"):
            if view == "dashboard":
                page.goto(origin + "/#dashboard")
                expect(page.get_by_role("heading", name="Dashboard", exact=True)).to_be_visible()
            else:
                open_analyst(page, origin)
            page.evaluate("document.fonts.ready")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.screenshot(path=folder / f"{width}x{height}-{view}.png", full_page=True, animations="disabled")
        if candidate:
            provider = choose_gemini(page)
            provider.focus()
            page.screenshot(path=folder / f"{width}x{height}-gemini.png", full_page=True, animations="disabled")
        page.close()


def workflow(page, origin):
    posted = []
    page.on("request", lambda request: posted.append(request.url) if request.method == "POST" else None)
    open_analyst(page, origin)
    choose_gemini(page)
    assert not posted
    question = page.get_by_role("textbox", name="Ask CyberGuard")
    scope = page.get_by_role("combobox", name="Question scope")
    scope.select_option("assessment")
    question.fill(FIRST)
    with page.expect_response(lambda response: response.url.endswith("/analyst/question")) as sent:
        question.press("Enter")
    assert sent.value.status == 200
    expect(page.get_by_text("Saved record ki observations: 4", exact=False)).to_be_visible()
    expect(question).to_have_value("")
    question.fill(FOLLOW_UP)
    page.get_by_role("button", name="Send", exact=True).click()
    follow = page.get_by_role("heading", name="Is sample se kya confirm nahi hota? Google Gemini", exact=False)
    expect(question).to_have_value("")
    expect(follow).to_be_visible()
    with page.expect_download() as exported:
        page.get_by_role("button", name="Export conversation").click()
    raw = downloaded_bytes(exported.value, "cyberguard-conversation.json")
    assert FAKE_KEY.encode() not in raw
    rows = json.loads(raw)
    assert len(rows) == 2 and all(len(row["evidence_refs"]) == 4 and row["source"] == "Google Gemini" for row in rows)
    page.get_by_role("button", name="Copy", exact=True).first.click()
    expect(page.get_by_role("button", name="Copied", exact=True)).to_be_visible()
    for prompt, reply in (
        (EDUCATION, "Sochiye ghar mein"),
        (EDUCATION_FOLLOW_UP, "School ka rule yaad ho"),
    ):
        question.fill(prompt)
        question.press("Enter")
        expect(question).to_have_value("")
        reply_article = page.locator(".conversation article").filter(
            has=page.get_by_role("heading", name=prompt + " Reviewed education", exact=True)
        )
        expect(reply_article.locator("pre")).to_contain_text(reply)
    points = "Sirf 3 short points mein batao"
    question.fill(points)
    question.press("Enter")
    article = page.get_by_role("article").filter(has=page.get_by_role("heading", name=f"{points} Reviewed education"))
    expect(question).to_have_value("")
    expect(article.locator("pre")).to_be_visible()
    lines = article.locator("pre").inner_text().splitlines()
    assert len(lines) == 3 and all(line.startswith("• ") for line in lines)
    with page.expect_download() as exported:
        page.get_by_role("button", name="Export conversation").click()
    education_turns = json.loads(downloaded_bytes(exported.value, "cyberguard-conversation.json"))[-3:]
    assert all(turn["education"]["topics"] == ["HSTS"] and turn["source"] == "Reviewed education"
               and not turn["evidence_refs"] for turn in education_turns)
    prompt = "Explain CSP in comprehensive detail."
    question.fill(prompt)
    question.press("Enter")
    long_reply = page.get_by_role("article").filter(
        has=page.get_by_role("heading", name=f"{prompt} Google Gemini", exact=False)
    ).locator("pre")
    expect(question).to_have_value("")
    expect(long_reply).to_be_visible()
    assert len(long_reply.inner_text().split()) == 300

    scope.select_option("finding")
    question.fill("Summarize the demo evidence")
    with page.expect_response(lambda response: response.url.endswith("/analyst/question")) as started:
        page.get_by_role("button", name="Send", exact=True).click()
    assert started.value.status == 200
    page.get_by_role("button", name="Stop", exact=True).click()
    expect(page.get_by_role("alert")).to_have_text("Reply stopped. Any partial reply is incomplete.")
    expect(question).to_have_value("Summarize the demo evidence")
    page.get_by_role("button", name="Retry", exact=True).click()
    expect(question).to_have_value("")
    for preset in ("Explain this finding", "Draft a remediation checklist", "How can I validate the fix?"):
        with page.expect_response(lambda response: response.url.endswith("/analyst/chat")) as result:
            page.get_by_role("button", name=preset, exact=True).click()
        assert result.value.status == 200
        expect(page.get_by_role("button", name=preset, exact=True)).to_be_enabled()
    page.get_by_role("button", name="Review finding", exact=True).click()
    expect(page.get_by_text("Confirm what was observed", exact=False)).to_be_visible()
    assert all(url.startswith(origin + "/api/") for url in posted)


def compare(before, after):
    for original in sorted(before.glob("*.png")):
        with Image.open(original) as first, Image.open(after / original.name) as second:
            delta = ImageChops.difference(first.convert("RGB"), second.convert("RGB"))
            pixels = sum(value != (0, 0, 0) for value in delta.get_flattened_data())
            print(f"{original.name}: {pixels} of {first.width * first.height} pixels differ")


if __name__ == "__main__":
    baseline = ROOT / "runtime/gemini-baseline"
    candidate = ROOT / "runtime/gemini-after"
    assert (baseline / "dist/index.html").exists()
    assert not any(FAKE_KEY.encode() in item.read_bytes() for item in (ROOT / "frontend/dist").rglob("*.js"))
    with sync_playwright() as playwright, tempfile.TemporaryDirectory(prefix="cyberguard-gemini-") as directory:
        browser = playwright.chromium.launch(channel="msedge")
        with server(assets=baseline / "dist") as origin:
            screenshots(browser, origin, baseline / "screens", False)
        with server(database_directory=directory, setup=MOCK_PROVIDER) as origin:
            screenshots(browser, origin, candidate, True)
            page = browser.new_page(accept_downloads=True, permissions=["clipboard-read", "clipboard-write"])
            workflow(page, origin)
            page.close()
        with server(database_directory=directory, setup=MOCK_PROVIDER) as origin:
            page = browser.new_page()
            open_analyst(page, origin)
            scope = page.get_by_role("combobox", name="Question scope")
            scope.select_option("assessment")
            expect(page.get_by_role("heading", name="Is sample se kya confirm nahi hota? Google Gemini", exact=False)).to_be_visible()
            page.once("dialog", lambda dialog: dialog.accept())
            page.get_by_role("button", name="Clear conversation").click()
            expect(page.get_by_text("Ask about the saved assessment.", exact=True)).to_be_visible()
            scope.select_option("finding")
            expect(page.get_by_text("Compare the configuration and a new authorized response", exact=False)).to_be_visible()
        browser.close()
    compare(baseline / "screens", candidate)
    print("Gemini preview verified at three sizes, with both scopes, presets, Stop/Retry, export, backend restart and scoped clear.")
