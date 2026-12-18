
"""Run with the project Python and disposable fixture server."""
import argparse
import os
from pathlib import Path
import sys

from playwright.sync_api import expect, sync_playwright

root = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(root), str(root / "backend/tests")]
os.environ.pop("GEMINI_API_KEY", None)
os.environ.pop("GOOGLE_API_KEY", None)
from evidence_visual_check import server

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("flagged_dist", type=Path)
flagged = parser.parse_args().flagged_dist
flags = ["--disable-background-networking", "--proxy-server=http://127.0.0.1:1",
         "--proxy-bypass-list=127.0.0.1;localhost"]

with sync_playwright() as pw:
    browser = pw.chromium.launch(channel="msedge", args=flags)
    for width, height in [(1440, 900), (768, 1024), (390, 844)]:
        with server(flagged) as origin:
            page = browser.new_page(viewport={"width": width, "height": height}, accept_downloads=True)
            page.goto(origin + "/#assessment-history")
            recorded_posts = []
            page.on("request", lambda req: recorded_posts.append(req.url) if req.method == "POST" else None)
            assessment_profile = page.get_by_label("Assessment profile")
            for environment in ("Public", "Private", "Localhost", "Undeployed"):
                assessment_profile.select_option("environment:" + environment)
                expect(page.get_by_role("button", name="Run Audit")).to_be_disabled()
            assert not recorded_posts
            assessment_profile.select_option("quick")
            page.get_by_role("button", name="Reopen", exact=True).first.click()
            page.get_by_role("link", name="Reports", exact=True).click()
            expect(page.get_by_text("Saved evidence review", exact=True)).to_be_visible()
            page.get_by_text("Saved evidence review", exact=True).click()
            page.get_by_role("button", name="Open evidence revision").click()
            claim = page.locator("details").filter(has=page.locator("summary", has_text="Recorded response entries")).last
            claim.locator("summary").click()
            claim.get_by_role("button", name="Accept as self-reviewed", exact=True).click()
            expect(claim.get_by_label("Owner alias")).to_be_visible()
            claim.get_by_label("Owner alias").fill("Owner 1")
            claim.get_by_label("Follow-up due").fill("2027-01-10")
            with page.expect_response(lambda res: res.url.endswith("/followups") and res.request.method == "POST") as assigned:
                claim.get_by_role("button", name="Assign follow-up").click()
            assert assigned.value.ok, assigned.value.status
            expect(claim.get_by_text("Open follow-up", exact=False)).to_be_visible()
            page.get_by_role("button", name="Save reviewed report").click()
            pdf = page.locator("details[open]").get_by_role("link", name="PDF", exact=True)
            expect(pdf).to_be_visible()
            for format in ("JSON", "HTML", "PDF"):
                link = page.locator("details[open]").get_by_role("link", name=format, exact=True)
                attachment = page.request.get(origin + link.get_attribute("href"))
                assert attachment.ok and "attachment;" in attachment.headers["content-disposition"]
                if format == "JSON":
                    snapshot = attachment.json()
                    assert snapshot["evidence"]["environment"] == "Demo"
                    assert snapshot["followups"][0]["owner"] == "Owner 1"
                elif format == "PDF":
                    assert attachment.body().startswith(b"%PDF")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            print(f"{width}x{height}: four environment selectors, flag-on review, assignment, report attachments and no overflow.", flush=True)
            page.close()
    with server() as origin:
        page = browser.new_page(viewport={"width": 390, "height": 844})
        page.goto(origin + "/#assessment-history")
        page.get_by_role("button", name="Reopen", exact=True).first.click()
        page.get_by_role("link", name="Reports", exact=True).click()
        expect(page.get_by_text("Saved evidence review", exact=True)).to_have_count(0)
        executive = page.get_by_role("link", name="Executive summary PDF")
        expect(executive).to_be_visible()
        report = page.request.get(origin + executive.get_attribute("href"))
        assert report.ok and report.body().startswith(b"%PDF")
        print("Default build hides the flagged panel and exposes the executive PDF.", flush=True)
    browser.close()
