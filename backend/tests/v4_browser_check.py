"""Verify the installed V4 build through Edge against an isolated preview database."""

import argparse
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from browser_check import downloaded_bytes

SCREENS = (
    "Dashboard", "New Assessment", "Vulnerabilities", "Site Map & Scope", "HTTP Workbench",
    "Technology Detection", "AI Security Analyst", "AI Remediation", "Risk Classification",
    "False-Positive Review", "Security Knowledge Base", "Assessment History", "Reports",
    "Responsible Disclosure", "Settings", "System Logs", "Engine Manager", "Source Code Security",
    "Dependency Intelligence", "API Security", "Container Security", "Imported Security Evidence",
    "ASVS Coverage", "Regression Testing",
)


def slug(screen):
    return screen.lower().replace(" & ", " ").replace(" ", "-")


def visit(page, base, screen):
    page.goto(base + "/#" + slug(screen))
    expect(page.locator(".page-heading h1")).to_have_text(screen)


def import_artifact(page, filename, content, asset):
    page.get_by_label("Asset name").fill(asset)
    page.get_by_label("Artifact file").set_input_files(
        {"name": filename, "mimeType": "text/plain", "buffer": content.encode("utf-8")}
    )
    page.get_by_role("checkbox", name="I am authorized to review this artifact.").check()
    with page.expect_response(lambda response: response.url.endswith("/api/artifacts")) as pending:
        page.get_by_role("button", name="Review artifact", exact=True).click()
    response = pending.value
    assert response.status == 201, response.text()
    record = response.json()
    assert record["requests"] == 0
    expect(page.get_by_text("SHA-256 " + record["artifact"]["sha256"])).to_be_visible()
    return record


def run(base, channel, folder):
    folder.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=channel)
        context = browser.new_context(viewport={"width": 1440, "height": 1080}, reduced_motion="reduce", accept_downloads=True)
        page = context.new_page()
        failures = []
        page.on("pageerror", lambda failure: failures.append(str(failure)))
        page.on("console", lambda message: failures.append(message.text) if message.type == "error" else None)
        ids = []
        try:
            visit(page, base, "Dashboard")
            with page.expect_response(lambda response: response.url.endswith("/api/jobs") and response.request.method == "POST") as pending:
                page.get_by_role("button", name="Run offline demo").click()
            demo = pending.value.json()
            ids.append(demo["id"])
            expect(page.get_by_text("Assessment complete").first).to_be_visible(timeout=10_000)
            for screen in SCREENS:
                visit(page, base, screen)
                if screen == "Engine Manager":
                    expect(page.get_by_text("Python Source Review", exact=True)).to_be_visible()
                if screen == "ASVS Coverage":
                    expect(page.get_by_text("v5.0.0-3.4.3", exact=False)).to_be_visible()
                page.screenshot(path=folder / (slug(screen) + ".png"), full_page=True, animations="disabled")

            visit(page, base, "API Security")
            spec = {"openapi": "3.1.0", "paths": {"/widgets": {"get": {"responses": {"200": {}}}}}}
            api = import_artifact(page, "openapi.json", json.dumps(spec), "Synthetic API")
            ids.append(api["id"])
            visit(page, base, "Site Map & Scope")
            expect(page.get_by_text("Synthetic API", exact=True)).to_be_visible()
            visit(page, base, "Vulnerabilities")
            expect(page.get_by_text("Review the operation authentication declaration").first).to_be_visible()
            visit(page, base, "Reports")
            with page.expect_download() as pending:
                page.get_by_role("link", name="SARIF", exact=False).click()
            report = downloaded_bytes(pending.value, f"cyberguard-{api['id']}.sarif")
            assert json.loads(report)["version"] == "2.1.0"

            visit(page, base, "Dependency Intelligence")
            lockfile = {"lockfileVersion": 3, "packages": {"": {"dependencies": {"widget": "1.0.0"}},
                                                           "node_modules/widget": {"version": "1.0.0", "license": "MIT"}}}
            deps = import_artifact(page, "package-lock.json", json.dumps(lockfile), "Synthetic packages")
            ids.append(deps["id"])
            visit(page, base, "Reports")
            expect(page.get_by_role("link", name="CycloneDX", exact=False)).to_be_visible()

            visit(page, base, "Container Security")
            original = import_artifact(page, "Dockerfile", "FROM scratch\nUSER root\n", "Synthetic container")
            ids.append(original["id"])
            fixed = import_artifact(page, "Dockerfile", "FROM scratch\nUSER 10001\n", "Synthetic container")
            ids.append(fixed["id"])
            visit(page, base, "Regression Testing")
            page.get_by_label("Baseline assessment").select_option(original["id"])
            page.get_by_role("button", name="Compare evidence").click()
            expect(page.get_by_text("Absent in the latest record (1)")).to_be_visible()
            page.screenshot(path=folder / "regression-with-evidence.png", full_page=True, animations="disabled")

            page.set_viewport_size({"width": 390, "height": 844})
            for screen in ("Dashboard", "Engine Manager", "API Security"):
                visit(page, base, screen)
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), screen
                page.screenshot(path=folder / ("mobile-" + slug(screen) + ".png"), full_page=True, animations="disabled")
            assert not failures, failures
        finally:
            for job_id in ids:
                context.request.delete(base + "/api/jobs/" + job_id)
            browser.close()
    print(f"Edge passed {len(SCREENS)} screens, artifact import, reports, regression and mobile checks.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8767")
    parser.add_argument("--channel", default="msedge")
    parser.add_argument("--screenshots", type=Path, default=Path("screenshots/v4"))
    args = parser.parse_args()
    run(args.url, args.channel, args.screenshots)
