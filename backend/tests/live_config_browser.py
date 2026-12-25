"""Run the actual UI through a registered loopback response and its exports."""
import argparse
from pathlib import Path
import json
import sys

from playwright.sync_api import expect, sync_playwright

from evidence_visual_check import ROOT, server

sys.path.insert(0, str(ROOT))
from test_live_config import fixture

SETUP = """
import os
from backend.app import analyst, gemini_analyst
gemini_analyst.configure_local(None, 'local_only')
async def no_models():
    return []
analyst.models = no_models
os.environ["CYBERGUARD_EXPERIMENTAL_ML"] = "1"
os.environ.pop("CYBERGUARD_ZAP_PORT", None)
os.environ.pop("CYBERGUARD_ZAP_API_KEY", None)
"""


def run(dist, output):
    output.mkdir(parents=True, exist_ok=False)
    headers = [("Content-Type", "text/html"), ("Referrer-Policy", "unsafe-url"),
               ("Permissions-Policy", "camera=()"), ("Set-Cookie", "synthetic=redacted; SameSite=Lax")]
    with fixture(headers=headers) as (target, hits):
        setup = SETUP + f"os.environ['LOCAL_LAB_SCOPES'] = {json.dumps({target: '127.0.0.1'})!r}\n"
        with server(dist, setup=setup) as origin, sync_playwright() as p:
            browser = p.chromium.launch(channel="msedge", args=["--disable-background-networking"])
            page = browser.new_page(viewport={"width": 1440, "height": 900}, accept_downloads=True)
            page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(origin + "/") else route.abort())
            page.goto(origin + "/#dashboard")
            page.get_by_label("Assessment profile").select_option("private")
            page.get_by_label("Website URL").fill(target)
            page.get_by_role("button", name="Check website approval").click()
            expect(page.get_by_text("Registered localhost", exact=True)).to_be_visible()
            page.get_by_role("button", name="Run Audit", exact=True).click()
            expect(page.get_by_text("Assessment complete", exact=True).first).to_be_visible(timeout=12000)
            expect(page.get_by_text("Scope authorization: operator-approved local fixture")).to_be_visible()
            page.screenshot(path=output / "completed-dashboard.png", full_page=True)
            page.get_by_role("link", name="Findings", exact=True).first.click()
            row = page.locator(".finding-list button").filter(has_text="Referrer policy permits broader metadata sharing")
            row.click()
            expect(page.get_by_role("heading", name="AI Predicted Impact")).to_be_visible()
            expect(page.get_by_text("Checking saved finding", exact=True)).to_have_count(0)
            page.get_by_role("button", name="Evidence", exact=True).click()
            expect(page.get_by_text("Effective recognized token: unsafe-url.", exact=True)).to_be_visible()
            expect(page.get_by_text("Expected configuration:", exact=False)).to_be_visible()
            page.screenshot(path=output / "observed-evidence.png", full_page=True)
            page.get_by_role("link", name="Reports", exact=True).click()
            page.get_by_label("Include AI impact suggestions in PDF, HTML and JSON").check()
            page.get_by_label("Include verification evidence in JSON").check()
            report_link = page.get_by_role("link", name="JSON Structured evidence")
            with page.expect_download() as recorded:
                report_link.click()
            recorded.value.save_as(output / "live-config.json")
            result = json.loads((output / "live-config.json").read_bytes())
            assert result["requests"] == 1 and len(result["responses"]) == 1 and hits == ["/"]
            assert result["responses"][0]["live_policy_checks"]["referrer-policy"]["state"] == "fail"
            assert result["ai_impact"]["findings"] and result["control_verification"]
            for label, name in (("PDF Printable report", "live-config.pdf"), ("Standalone report", "live-config.html")):
                href = page.get_by_role("link", name=label, exact=False).get_attribute("href")
                served = page.request.get(origin + href)
                assert served.ok
                body = served.body()
                if name.endswith(".pdf"):
                    assert body.startswith(b"%PDF")
                else:
                    assert "Referrer policy" in served.text()
                (output / name).write_bytes(body)
            browser.close()
    print("Edge verified registered URL, one real request, saved evidence, offline ML, JSON download, PDF and HTML responses.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    run(args.dist, args.output)
