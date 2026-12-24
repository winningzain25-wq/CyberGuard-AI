"""Browser QA for the existing ASVS panel and offline imports."""
import argparse
import json
from pathlib import Path

from playwright.sync_api import TimeoutError as BrowserTimeout, expect, sync_playwright

from evidence_visual_check import server

SETUP = """
from backend.app import analyst, gemini_analyst
gemini_analyst.configure_local(None, 'local_only')
async def no_models():
    return []
analyst.models = no_models
"""


def check(assets, output, channel):
    output.mkdir(parents=True, exist_ok=False)
    result = {}
    with server(assets, setup=SETUP) as origin, sync_playwright() as p:
        browser = p.chromium.launch(channel=channel, args=["--disable-background-networking"])
        for width, height in ((390, 844), (1024, 768), (1440, 900)):
            page = browser.new_page(viewport={"width": width, "height": height}, reduced_motion="reduce")
            page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(origin + "/") else route.abort())
            page.goto(origin + "/#assessment-history")
            page.get_by_role("button", name="Reopen", exact=True).click()
            page.goto(origin + "/#asvs-coverage")
            panel = page.get_by_role("region", name="ASVS verification table")
            expect(panel).to_be_visible()
            row = panel.get_by_role("row").filter(has_text="v5.0.0-3.4.4")
            expect(row.get_by_text("fail", exact=True)).to_be_visible()
            row.locator("summary").focus()
            page.keyboard.press("Enter")
            expect(row.get_by_text("Expected:", exact=False)).to_be_visible()
            panel.focus()
            expect(panel).to_be_focused()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
            page.screenshot(path=output / f"asvs-{width}.png", full_page=True)
            result[str(width)] = {"no_page_overflow": True, "keyboard_focus": True, "saved_result": "fail"}
            page.context.close()
        page = browser.new_page(accept_downloads=True)
        page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(origin + "/") else route.abort())
        page.goto(origin + "/#assessment-history")
        page.get_by_role("button", name="Reopen", exact=True).click()
        page.get_by_role("link", name="Reports", exact=True).click()
        pdf = page.get_by_role("link", name="PDF Printable report")
        expect(pdf).to_be_visible()
        response = page.request.get(origin + pdf.get_attribute("href"))
        assert response.ok and response.body().startswith(b"%PDF")
        assert "attachment" in response.headers["content-disposition"]
        result["technical_pdf"] = {"http": "PASS", "native": "BLOCKED"}
        try:
            with page.expect_download(timeout=10000) as recorded:
                pdf.click()
            downloaded = recorded.value
            failure = downloaded.failure()
            if failure is None:
                downloaded.save_as(output / "native-technical.pdf")
                assert (output / "native-technical.pdf").read_bytes().startswith(b"%PDF")
                result["technical_pdf"]["native"] = "PASS"
            else:
                result["technical_pdf"]["browser_message"] = failure
        except BrowserTimeout:
            result["technical_pdf"]["browser_message"] = "No native download event."
        page.goto(origin + "/#imported-security-evidence")
        page.get_by_label("Source report format").select_option("zap-json")
        page.get_by_label("Asset name").fill("Synthetic Browser ZAP")
        sample = {"site": [{"@name": "https://synthetic.example/", "alerts": [{"pluginid": "10001", "riskcode": "1"}]}]}
        page.locator('input[type="file"]').set_input_files({"name": "fixture.json", "mimeType": "application/json",
                                                          "buffer": json.dumps(sample).encode()})
        page.get_by_label("I am authorized to review this artifact.").check()
        page.get_by_role("button", name="Review artifact", exact=True).click()
        expect(page.get_by_text("1 observations", exact=False)).to_be_visible()
        expect(page.get_by_text("OWASP ZAP Report Import", exact=True).last).to_be_visible()
        result["zap_import"] = "PASS"
        browser.close()
    (output / "browser.json").write_text(json.dumps(result, indent=2), encoding="utf8")
    print(f"{channel}: three viewport checks passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assets", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--channel", default="msedge")
    args = parser.parse_args()
    check(args.assets, args.output, args.channel)
