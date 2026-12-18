"""Reproduce the Phase 7 demo against localhost and fresh synthetic stores."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
from contextlib import closing
import sys

from playwright.sync_api import expect, sync_playwright

from analyst_chat_browser import open_analyst
from evidence_visual_check import ROOT, capture, compare, server
from gemini_browser_check import MOCK_PROVIDER, workflow

sys.path.insert(0, str(ROOT))
from backend.app.db_backup import backup

LOCAL = """
from backend.app import gemini_analyst, analyst
gemini_analyst.configure_local(None, 'local_only')
async def no_local_models():
    return []
analyst.models = no_local_models
"""
MOCK = MOCK_PROVIDER + """
from backend.app import analyst
async def no_models():
    return []
analyst.models = no_models
baseline_plan = gemini_analyst.plan
async def fail_saved_evidence(key, model, question, history, context):
    if question == "Summarize all four observations":
        raise TimeoutError("synthetic provider failure")
    return await baseline_plan(key, model, question, history, context)
gemini_analyst.plan = fail_saved_evidence
"""


def json_file(path, value):
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")


def page_for(browser, origin):
    page = browser.new_page(accept_downloads=True, permissions=["clipboard-read", "clipboard-write"],
                            reduced_motion="reduce", viewport={"width": 1440, "height": 900})
    page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(origin + "/") else route.abort())
    return page


def record_demo(page, origin):
    page.goto(origin + "/#dashboard")
    page.get_by_role("button", name="Run offline demo", exact=True).click()
    expect(page.get_by_text("Assessment complete", exact=True).first).to_be_visible()
    page.get_by_role("link", name="Reports", exact=True).click()
    href = page.get_by_role("link", name="JSON Structured evidence").get_attribute("href")
    result = page.request.get(origin + href)
    assert result.ok
    report = result.json()
    assert report["requests"] == 0 and len(report["responses"]) == 1
    assert len(report["findings"]) == 4 and all(f["severity"] == "Low" for f in report["findings"])
    page.get_by_role("link", name="Findings", exact=True).click()
    rows = page.locator(".finding-list button")
    expect(rows).to_have_count(4)
    for index, finding in enumerate(report["findings"]):
        rows.nth(index).click()
        expect(page.get_by_role("heading", name=finding["title"], exact=True)).to_be_visible()
        page.get_by_role("button", name="Evidence", exact=True).click()
        expect(page.locator(".inspector pre")).to_have_text(finding["evidence"])
        if finding.get("evidence_id"):
            expect(page.get_by_text("Evidence ID " + finding["evidence_id"], exact=True)).to_be_visible()
    page.get_by_role("button", name="Finding History", exact=True).click()
    page.get_by_label("Review status").select_option("Under review")
    expect(page.locator(".inspector .checks").first).to_contain_text("Under review")
    return report


def exported_pdf(page, origin, link, destination):
    href = link.get_attribute("href")
    response = page.request.get(origin + href)
    assert response.ok and response.headers["content-type"].startswith("application/pdf")
    assert response.body().startswith(b"%PDF")
    assert "attachment" in response.headers["content-disposition"]
    destination.with_suffix(".http.pdf").write_bytes(response.body())
    status = {"content_type": response.headers["content-type"], "disposition": response.headers["content-disposition"]}
    with page.expect_download(timeout=12000) as event:
        link.click()
    received = event.value
    failure = received.failure()
    if failure is None:
        received.save_as(destination)
        assert destination.is_file() and destination.read_bytes() == response.body()
        status.update(native="PASS", bytes=destination.stat().st_size)
    elif failure.lower() in {"canceled", "cancelled", "net::err_aborted"}:
        status.update(native="BLOCKED", browser_message=failure)
    else:
        raise AssertionError(f"Unexpected browser PDF failure: {failure}")
    return status


def frozen_report(page, origin, destination):
    page.get_by_role("link", name="Reports", exact=True).click()
    page.get_by_text("Saved evidence review", exact=True).click()
    page.get_by_role("button", name="Open evidence revision").click()
    page.get_by_text("Recorded response entries", exact=False).click()
    page.get_by_role("button", name="Accept as self-reviewed").click()
    expect(page.get_by_text("Self-reviewed · Accepted")).to_be_visible()
    page.get_by_role("button", name="Save reviewed report").click()
    links = page.locator("details[open]")
    json_link = links.get_by_role("link", name="JSON", exact=True)
    json_url = origin + json_link.get_attribute("href")
    result = page.request.get(json_url).json()
    assert len(result["conclusions"]) == 1 and result["conclusions"][0]["locator"] == "/responses"
    with page.expect_download() as event:
        json_link.click()
    event.value.save_as(destination / "review.json")
    assert json.loads((destination / "review.json").read_bytes()) == result
    exported = exported_pdf(page, origin, links.get_by_role("link", name="PDF", exact=True), destination / "review.pdf")
    html = page.request.get(origin + links.get_by_role("link", name="HTML", exact=True).get_attribute("href"))
    assert html.ok and result["id"] in html.text()
    (destination / "review.html").write_text(html.text(), encoding="utf-8")
    return exported


def inspect_reports(page, origin, recorded, destination):
    page.get_by_role("link", name="Reports", exact=True).click()
    checkbox = page.get_by_label("Include AI impact suggestions in PDF, HTML and JSON")
    link = page.get_by_role("link", name="JSON Structured evidence")
    for enabled in (False, True):
        checkbox.set_checked(enabled)
        path = link.get_attribute("href")
        payload = page.request.get(origin + path).json()
        assert payload["id"] == recorded["id"]
        assert [row["id"] for row in payload["findings"]] == [row["id"] for row in recorded["findings"]]
        assert ("include_impact=true" in path) == enabled
        assert ("ai_impact" in payload) == enabled
    checkbox.set_checked(False)
    for view, locator in (("technical", page.get_by_role("link", name="PDF Printable report")),
                          ("executive", page.get_by_role("link", name="Executive summary PDF"))):
        response = page.request.get(origin + locator.get_attribute("href"))
        assert response.ok and response.body().startswith(b"%PDF")
        (destination / f"{view}.pdf").write_bytes(response.body())


def semantic(run, default_assets, flag_assets, channel):
    folder = run / "synthetic-stores"
    folder.mkdir()
    with sync_playwright() as p:
        browser = p.chromium.launch(channel=channel, args=["--disable-background-networking"])
        with server(default_assets, database_directory=folder, setup=LOCAL) as origin:
            page = page_for(browser, origin)
            page.goto(origin + "/#dashboard")
            report = record_demo(page, origin)
            page.get_by_role("link", name="Reports", exact=True).click()
            expect(page.get_by_text("Saved evidence review", exact=True)).to_have_count(0)
            assert len({f["id"] for f in report["findings"]}) == 4
            page.context.close()
            page = page_for(browser, origin)
            page.goto(origin + "/#dashboard")
            expect(page.get_by_role("heading", name="Dashboard", exact=True)).to_be_visible()
            page.keyboard.press("Tab")
            expect(page.get_by_role("link", name="Skip to workspace")).to_be_focused()
            page.keyboard.press("Enter")
            expect(page.locator("#main")).to_be_focused()
            summary = page.locator(".workspace-menu summary")
            summary.click()
            page.keyboard.press("Escape")
            expect(summary).to_be_focused()
            assert page.locator(".workspace-menu").get_attribute("open") is None
            page.goto(origin + "/#settings")
            expect(page.get_by_role("heading", name="Workspace Settings")).to_be_visible()
            page.goto(origin + "/#system-logs")
            expect(page.locator(".page-heading h1")).to_have_text("System Logs")
            page.context.close()
        with server(flag_assets, database_directory=folder, setup=LOCAL) as origin:
            page = page_for(browser, origin)
            page.goto(origin + "/#assessment-history")
            rows = page.get_by_role("button", name="Reopen", exact=True)
            expect(rows).to_have_count(2)
            rows.first.click()
            page.get_by_role("link", name="Findings", exact=True).click()
            page.locator(".finding-list button").last.click()
            page.get_by_role("button", name="Finding History", exact=True).click()
            expect(page.locator(".inspector .checks").first).to_contain_text("Under review")
            inspect_reports(page, origin, report, run)
            pdf = frozen_report(page, origin, run)
            page.get_by_role("link", name="AI Analyst", exact=True).click()
            page.get_by_role("button", name="Explain this finding", exact=True).click()
            expect(page.locator(".conversation article").get_by_text("Rule-based guidance", exact=True)).to_be_visible()
            page.context.close()
        mock = run / "mock-stores"
        mock.mkdir()
        with server(default_assets, database_directory=mock, setup=MOCK) as origin:
            page = page_for(browser, origin)
            workflow(page, origin)
            page.context.close()
        with server(default_assets, database_directory=mock, setup=MOCK) as origin:
            page = page_for(browser, origin)
            open_analyst(page, origin)
            scope = page.get_by_role("combobox", name="Question scope")
            scope.select_option("assessment")
            expect(page.get_by_role("heading", name="Is sample se kya confirm nahi hota? Google Gemini", exact=False)).to_be_visible()
            page.once("dialog", lambda dialog: dialog.accept())
            page.get_by_role("button", name="Clear conversation").click()
            expect(page.get_by_text("Ask about the saved assessment.", exact=True)).to_be_visible()
            scope.select_option("finding")
            expect(page.get_by_text("Compare the configuration and a new authorized response", exact=False)).to_be_visible()
            provider = page.get_by_role("combobox", name="Provider", exact=True)
            provider.select_option(label="Google Gemini")
            scope.select_option("assessment")
            question = page.get_by_role("textbox", name="Ask CyberGuard")
            prompt = "Summarize all four observations"
            question.fill(prompt)
            question.press("Enter")
            expect(page.get_by_role("alert")).to_contain_text("choose Rule-based guidance")
            provider.select_option(label="Rule-based guidance")
            question.fill(prompt)
            question.press("Enter")
            expect(page.locator(".conversation article").last.get_by_text("Rule-based guidance", exact=True)).to_be_visible()
            expect(page.locator(".conversation article").last.locator("pre")).to_contain_text("Saved observations: 4")

        browser.close()
    restored = run / "restored"
    backup(restored, folder / "saved.sqlite3", folder / "review.sqlite3")
    for name, source in (("assessments.sqlite3", "saved.sqlite3"), ("evidence.sqlite3", "review.sqlite3")):
        with closing(sqlite3.connect(restored / name)) as copy, closing(sqlite3.connect(folder / source)) as original:
            assert copy.execute("PRAGMA quick_check").fetchall() == [("ok",)]
            assert not copy.execute("PRAGMA foreign_key_check").fetchall()
            assert list(copy.iterdump()) == list(original.iterdump())
    return {"requests": 0, "responses": 1, "severities": ["Low"] * 4, "decision_persisted": True,
            "source_labels": ["Rule-based guidance", "Reviewed education", "Google Gemini (mock)"],
            "stop_retry_copy_export_scope_clear": "PASS", "manual_provider_fallback": "PASS", "backup_restore": "PASS",
            "review_pdf": pdf["native"], "review_pdf_evidence": pdf}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--default", dest="default_assets", type=Path, required=True)
    parser.add_argument("--flag", dest="flag_assets", type=Path)
    parser.add_argument("--screens", action="store_true")
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--channel", default="msedge")
    parser.add_argument("--repeat", type=int, default=2, choices=(1, 2))
    args = parser.parse_args()
    for key in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GEMINI_MODEL"):
        os.environ.pop(key, None)
    os.environ["CYBERGUARD_EXPERIMENTAL_ML"] = "1"
    if args.screens:
        with server(args.default_assets, setup=LOCAL) as origin:
            result = capture(origin, args.channel, args.output)
        print("Captured", len(result["captures"]), "screens", flush=True)
        if args.baseline:
            compare(args.baseline, args.output)
        return
    if args.flag_assets is None:
        parser.error("--flag is required for workflow checks")
    args.output.mkdir(parents=True, exist_ok=False)
    outcomes = []
    for run in range(1, args.repeat + 1):
        destination = args.output / f"run-{run}"
        destination.mkdir()
        outcome = semantic(destination, args.default_assets, args.flag_assets, args.channel)
        json_file(destination / "outcome.json", outcome)
        outcomes.append({key: value for key, value in outcome.items() if key != "review_pdf_evidence"})
        print(f"Run {run}: {outcomes[-1]}", flush=True)
    assert all(item == outcomes[0] for item in outcomes)
    json_file(args.output / "semantic-comparison.json", {"runs": len(outcomes), "matched": len(outcomes) == 2,
                                                        "summary": outcomes[0]})
    if outcomes[0]["review_pdf"] != "PASS":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
