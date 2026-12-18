"""Verify the Analyst composer on disposable saved evidence at three sizes."""
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from browser_check import downloaded_bytes
from evidence_visual_check import VIEWPORTS, server


def open_analyst(page, origin):
    page.goto(origin + "/#assessment-history")
    page.get_by_role("button", name="Reopen", exact=True).click()
    page.get_by_role("link", name="AI Analyst", exact=True).click()
    expect(page.get_by_role("combobox", name="Provider", exact=True)).to_be_visible()


if __name__ == "__main__":
    output = Path("runtime/chat-after")
    output.mkdir(parents=True, exist_ok=True)
    with server() as origin, sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="msedge")
        for width, height in VIEWPORTS:
            page = browser.new_page(viewport={"width": width, "height": height}, reduced_motion="reduce",
                                    locale="en-US", timezone_id="UTC", accept_downloads=True)
            page.clock.set_fixed_time(1796119202000)
            open_analyst(page, origin)
            composer = page.get_by_role("textbox", name="Ask CyberGuard")
            expect(composer).to_be_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.evaluate("document.fonts.ready")
            page.screenshot(path=output / f"{width}x{height}.png", full_page=True, animations="disabled")
            page.close()
        page = browser.new_page(accept_downloads=True)
        open_analyst(page, origin)
        composer = page.get_by_role("textbox", name="Ask CyberGuard")
        composer.fill("Explain this finding")
        composer.press("Shift+Enter")
        expect(composer).to_have_value("Explain this finding\n")
        composer.press("Enter")
        expect(page.get_by_text("Saved assessment ID:", exact=False)).to_be_visible()
        composer.fill("Isko aur simple karo")
        page.get_by_role("button", name="Send", exact=True).click()
        expect(page.get_by_text("Saved record ki observations:", exact=False)).to_be_visible()
        scope = page.get_by_role("combobox", name="Question scope")
        scope.select_option("assessment")
        composer.fill("Explain all four observations and the evidence")
        page.get_by_role("button", name="Send", exact=True).click()
        expect(page.get_by_text("Saved observations: 4", exact=False)).to_be_visible()
        expect(page.get_by_text("Cookie issued without Secure [4]", exact=False)).to_be_visible()
        with page.expect_download() as exported:
            page.get_by_role("button", name="Export conversation").click()
        turns = json.loads(downloaded_bytes(exported.value, "cyberguard-conversation.json"))
        assert len(turns) == 1 and turns[0]["scope"] == "assessment"
        assert len(turns[0]["evidence_refs"]) == 4 and turns[0]["source"] == "Rule-based guidance"
        open_analyst(page, origin)
        follow_up = page.get_by_role("heading", name="Isko aur simple karo Rule-based guidance")
        expect(follow_up).to_be_visible()
        page.get_by_role("button", name="Explain this finding", exact=True).click()
        expect(page.get_by_text("Evidence: HTTP 200 response", exact=False)).to_be_visible()
        page.get_by_role("button", name="Review finding", exact=True).click()
        expect(page.get_by_text("Confirm what was observed", exact=False)).to_be_visible()
        page.once("dialog", lambda dialog: dialog.accept())
        page.get_by_role("button", name="Clear conversation").click()
        expect(follow_up).to_have_count(0)
        scope.select_option("assessment")
        expect(page.get_by_text("Saved observations: 4", exact=False)).to_be_visible()
        browser.close()
    print("Verified three sizes, keyboard send, Roman Urdu follow-up, whole-assessment evidence, reopen, presets, Guided review and scoped clear.")
