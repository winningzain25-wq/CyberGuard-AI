"""Use a fixed local fixture to verify environment changes and personal review exports."""
import argparse
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from browser_check import downloaded_bytes
from evidence_visual_check import server


def run(origin, channel):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=channel)
        page = browser.new_page(viewport={"width": 390, "height": 844}, reduced_motion="reduce", accept_downloads=True)
        target_audits = []
        page.on("request", lambda event: target_audits.append(event.url)
                if event.method == "POST" and event.url.endswith("/api/jobs") else None)
        page.goto(origin + "/#assessment-history")
        profile = page.get_by_label("Assessment profile")
        for environment in ("Private", "Public", "Localhost", "Undeployed"):
            page.get_by_label("Website URL").fill("https://synthetic.internal/")
            profile.select_option("environment:" + environment)
            expect(page.get_by_label("Website URL")).to_have_value("")
            expect(page.get_by_role("button", name="Run Audit")).to_be_disabled()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        profile.select_option("quick")
        expect(profile).to_have_value("quick")
        page.get_by_role("button", name="Reopen", exact=True).click()
        page.get_by_role("link", name="Reports", exact=True).click()
        page.get_by_text("Saved evidence review", exact=True).click()
        page.get_by_role("button", name="Open evidence revision").click()
        page.get_by_text("Recorded response entries", exact=False).click()
        page.get_by_role("button", name="Accept as self-reviewed").click()
        expect(page.get_by_text("Self-reviewed · Accepted")).to_be_visible()
        page.get_by_role("button", name="Save reviewed report").click()
        with page.expect_download() as json_file:
            page.locator("details[open]").get_by_role("link", name="JSON", exact=True).click()
        with page.expect_download() as pdf_file:
            page.locator("details[open]").get_by_role("link", name="PDF", exact=True).click()
        snapshot = json.loads(downloaded_bytes(json_file.value, json_file.value.suggested_filename))
        assert snapshot["evidence"]["environment"] == "Demo"
        assert len(snapshot["conclusions"]) == 1 and snapshot["conclusions"][0]["locator"] == "/responses"
        assert downloaded_bytes(pdf_file.value, f"cyberguard-review-{snapshot['id']}.pdf").startswith(b"%PDF")
        for format in ("json", "pdf"):
            (Path.cwd() / f"cyberguard-review-{snapshot['id']}.{format}").unlink(missing_ok=True)
        assert not target_audits
        browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dist", type=Path)
    parser.add_argument("--channel", default="msedge")
    args = parser.parse_args()
    with server(args.dist) as url:
        run(url, args.channel)
    print("Edge verified four selections, zero audit starts, and matching personal review downloads.")

