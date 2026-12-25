"""Check the local passive synchronization UI at three viewport widths."""
import argparse
from pathlib import Path
import sys

from playwright.sync_api import expect, sync_playwright

from evidence_visual_check import ROOT, server

sys.path.insert(0, str(ROOT))
from test_passive_sync import KEY, TARGET, zap_service


def verify(assets, output):
    output.mkdir(parents=True, exist_ok=False)
    with zap_service() as (port, wire):
        setup = f"""
import os
from backend.app import analyst, gemini_analyst, live_approval, passive_zap
gemini_analyst.configure_local(None, "local_only")
async def no_models():
    return []
async def approved(*_):
    return True
analyst.models = no_models
live_approval.confirm_ownership = approved
passive_zap.POLL_INTERVAL = .3
os.environ["CYBERGUARD_ZAP_PORT"] = "{port}"
os.environ["CYBERGUARD_ZAP_API_KEY"] = {KEY!r}
os.environ["CYBERGUARD_LIVE_APPROVALS"] = '[{{"project":"Default workspace","origin":"https://approval.example","paths":["/"],"expires":"2099-01-01T00:00:00+00:00","token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}]'
os.environ["CYBERGUARD_EXPERIMENTAL_ML"] = "1"
"""
        with server(assets, setup=setup) as origin, sync_playwright() as playwright:
            browser = playwright.chromium.launch(channel="msedge", args=["--disable-background-networking"])
            for width, height in ((1440, 900), (1024, 768), (390, 844)):
                page = browser.new_page(viewport={"width": width, "height": height}, reduced_motion="reduce")
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(origin + "/") else r.abort())
                page.goto(origin + "/#dashboard")
                page.get_by_label("Website URL").fill(TARGET)
                page.get_by_role("button", name="Start Passive Assessment").click()
                expect(page.get_by_role("link", name="Download Report")).to_be_visible(timeout=45000)
                expect(page.get_by_text("ZAP subtree messages", exact=False)).to_be_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
                page.screenshot(path=output / f"passive-{width}.png", full_page=True)
                page.get_by_role("link", name="View Evidence", exact=True).click()
                page.locator(".finding-list button").filter(has_text="Strict transport security").click()
                expect(page.get_by_role("heading", name="AI Predicted Impact")).to_be_visible()
                page.get_by_role("button", name="Evidence", exact=True).click()
                expect(page.get_by_text("Source-reported confidence:", exact=False)).to_be_visible()
                page.context.close()
            browser.close()
    assert wire and all(row[0].startswith("/JSON/") for row in wire)
    print("Edge passed three viewport checks for passive start, automatic update, reports, and saved evidence.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assets", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    verify(args.assets, args.output)
