"""Run the local-browser acceptance check and capture the six requested views."""
import argparse
import json
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[2]


def downloaded_bytes(download, expected_name):
    if download.failure() is None:
        return Path(download.path()).read_bytes()
    # Some managed browser hosts save the real attachment in the worker's
    # directory while canceling Playwright's intercepted copy.
    path = Path.cwd() / expected_name
    for _ in range(200):
        if path.is_file() and path.stat().st_size:
            content = path.read_bytes()
            path.unlink()
            return content
        time.sleep(0.1)
    raise AssertionError(f"No saved copy of {expected_name}: {download.failure()}")


def run(base_url, channel):
    screenshots = ROOT / "screenshots"
    screenshots.mkdir(exist_ok=True)
    errors = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=channel, headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 1080}, accept_downloads=True)
        page = context.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on("console", lambda event: errors.append(event.text) if event.type == "error" else None)
        page.goto(base_url, wait_until="networkidle")
        expect(page.get_by_role("heading", name="Dashboard")).to_be_visible()
        expect(page.get_by_role("navigation", name="Workspace")).to_be_visible()
        expect(page.get_by_role("img", name="Illustrative world map with simulated trajectories")).to_be_visible()
        assert page.locator(".hud-first-row").evaluate("row => row.children.length === 5")
        assert page.locator(".hud-diagnostics").evaluate("row => row.children.length === 8")
        page.get_by_label("Assessment profile").select_option("private")
        page.get_by_label("Website URL").fill("https://unregistered.example/private")
        with page.expect_response(lambda response: response.url.endswith("/api/jobs") and response.request.method == "POST") as rejected:
            page.get_by_role("button", name="Run Audit").click()
        assert rejected.value.status == 403
        expect(page.get_by_role("alert")).to_contain_text("registered by the CyberGuard administrator")
        expect(page.get_by_text("Start blocked", exact=True)).to_be_visible()
        expect(page.get_by_text("No new assessment started", exact=True)).to_be_visible()
        expected_console = "Failed to load resource: the server responded with a status of 403 (Forbidden)"
        if expected_console in errors:
            errors.remove(expected_console)
        page.get_by_role("button", name="Reset workspace").click()
        with page.expect_response(lambda response: response.url.endswith("/api/jobs") and response.request.method == "POST") as started:
            page.get_by_role("button", name="Run offline demo").click()
        job_id = started.value.json()["id"]
        try:
            expect(page.get_by_text("Assessment complete").first).to_be_visible()
            expect(page.get_by_text("Demonstration data", exact=True)).to_be_visible()
            page.get_by_role("button", name="System Console").click()
            expect(page.get_by_text("Assessment complete", exact=True).last).to_be_visible()
            page.get_by_role("button", name="System Console").click()
            page.screenshot(path=screenshots / "dashboard.png", full_page=True)

            page.get_by_role("link", name="Findings", exact=True).click()
            page.get_by_role("button", name="Evidence", exact=True).click()
            expect(page.get_by_text("HTTP 200 response was missing", exact=False)).to_be_visible()
            page.screenshot(path=screenshots / "vulnerability-inspector.png", full_page=True)

            page.get_by_role("link", name="AI Analyst", exact=True).click()
            page.get_by_role("button", name="Draft a remediation checklist").click()
            expect(page.get_by_text("Document scope and rollout decisions", exact=False)).to_be_visible()
            page.screenshot(path=screenshots / "ai-security-analyst.png", full_page=True)

            page.locator(".workspace-menu summary").click()
            page.get_by_role("link", name="Site Map & Scope", exact=True).click()
            expect(page.get_by_role("heading", name="Observed Endpoints")).to_be_visible()
            expect(page.get_by_text("GET /", exact=True)).to_be_visible()
            page.screenshot(path=screenshots / "site-map.png", full_page=True)

            page.locator(".workspace-menu summary").click()
            page.get_by_role("link", name="HTTP Workbench", exact=True).click()
            page.get_by_role("button", name="Load captured evidence").click()
            expect(page.get_by_label("Request editor", exact=False)).to_be_attached()
            expect(page.get_by_text("HTTP 200 · ", exact=False)).to_be_visible()
            page.get_by_label("Operation").select_option("SHA-256")
            page.get_by_label("Input", exact=True).fill("abc")
            page.get_by_role("button", name="Run utility").click()
            expect(page.get_by_text("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exact=True)).to_be_visible()
            page.screenshot(path=screenshots / "http-workbench.png", full_page=True)

            page.get_by_role("link", name="Reports", exact=True).click()
            with page.expect_download() as report:
                page.get_by_role("link", name="PDF Printable report").click()
            assert downloaded_bytes(report.value, f"cyberguard-{job_id}.pdf").startswith(b"%PDF")
            page.screenshot(path=screenshots / "reports.png", full_page=True)

            for title in ("New Assessment", "Technology Detection", "AI Remediation",
                          "Risk Classification", "False-Positive Review", "Security Knowledge Base",
                          "Assessment History", "Responsible Disclosure", "Settings", "System Logs"):
                page.locator(".workspace-menu summary").click()
                page.get_by_role("link", name=title, exact=True).click()
                expect(page.get_by_role("heading", name=title, exact=True, level=1)).to_be_visible()

            page.set_viewport_size({"width": 390, "height": 844})
            page.get_by_role("link", name="Dashboard", exact=True).click()
            expect(page.get_by_role("heading", name="Dashboard")).to_be_visible()
            assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
            assert page.locator(".hud-dashboard .scroll-x").evaluate("box => box.scrollWidth > box.clientWidth")
            page.screenshot(path=screenshots / "dashboard-mobile.png", full_page=True)
            page.set_viewport_size({"width": 768, "height": 1024})
            assert page.evaluate("document.documentElement.scrollWidth === innerWidth")

            page.locator(".workspace-menu summary").click()
            page.get_by_role("link", name="HTTP Workbench", exact=True).click()
            capture_file = {"log": {"entries": [{
                "request": {"url": f"https://10.20.30.40/{path}?token=discard-query", "method": "GET",
                            "headers": [{"name": "Authorization", "value": "discard-request-header"}]},
                "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "text/html"},
                             {"name": "Set-Cookie", "value": "session=discard-cookie; Secure"}],
                             "content": {"text": "discard-body"}},
            } for path in ("login", "account")]}}
            page.get_by_label("HAR file").set_input_files({
                "name": "fixture.har", "mimeType": "application/json", "buffer": json.dumps(capture_file).encode(),
            })
            with page.expect_response(lambda response: response.url.endswith("/api/captures")) as imported:
                page.get_by_role("button", name="Review captured responses").click()
            capture = imported.value.json()
            try:
                assert imported.value.status == 201
                assert "discard-" not in imported.value.request.post_data
                assert capture["requests"] == 0 and len(capture["responses"]) == 2
                expect(page.get_by_text("Imported evidence", exact=True)).to_be_visible()
            finally:
                if capture.get("id"):
                    context.request.delete(base_url + "/api/jobs/" + capture["id"])
            assert errors == [], errors
        finally:
            context.request.delete(base_url + "/api/jobs/" + job_id)
            browser.close()
    print("Browser workflows passed. Captured six desktop views and the mobile dashboard.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8765")
    parser.add_argument("--channel", default="msedge")
    args = parser.parse_args()
    run(args.url, args.channel)

