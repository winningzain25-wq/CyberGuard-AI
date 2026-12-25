
"""Exercise the existing UI against a static submission build or a public HTTPS URL."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright


def check(origin, local):
    failed = []
    calls = []
    with sync_playwright() as playwright:
        flags = ["--disable-background-networking"]
        if local:
            flags.extend(["--proxy-server=http://127.0.0.1:1", "--proxy-bypass-list=127.0.0.1;localhost"])
        browser = playwright.chromium.launch(channel="msedge", args=flags)
        for width, height in [(1440, 900), (390, 844)]:
            page = browser.new_page(viewport={"width": width, "height": height}, accept_downloads=True)
            page.on("pageerror", lambda error: failed.append(str(error)))
            page.on("request", lambda request: calls.append(request.url))
            page.goto(origin + "/#dashboard")
            expect(page).to_have_title("CyberGuard AI")
            expect(page.get_by_role("heading", name="Dashboard", exact=True)).to_be_visible()
            page.get_by_role("button", name="Run offline demo", exact=True).click()
            expect(page.get_by_text("Demonstration data", exact=True)).to_be_visible()
            page.get_by_role("link", name="Findings", exact=True).click()
            expect(page.locator(".finding-list button")).to_have_count(4)
            page.locator(".finding-list button").first.click()
            page.get_by_role("button", name="Evidence", exact=True).click()
            expect(page.get_by_text("HTTP 200 response", exact=False).first).to_be_visible()
            page.get_by_role("link", name="Reports", exact=True).click()
            link = page.get_by_role("link", name="JSON Structured evidence")
            with page.expect_download() as downloaded:
                link.click()
            report = json.loads(Path(downloaded.value.path()).read_bytes())
            assert report["requests"] == 0 and len(report["responses"]) == 1
            assert len(report["findings"]) == 4 and all(item["severity"] == "Low" for item in report["findings"])
            pdf = page.request.get(origin + "/submission/report.pdf")
            assert pdf.ok and pdf.body().startswith(b"%PDF")
            for label, path in (("Standalone report", "report.html"), ("Findings spreadsheet", "report.csv"),
                                ("SARIF observations", "report.sarif"), ("Executive summary PDF", "executive.pdf")):
                item = page.get_by_role("link", name=label, exact=False)
                assert item.get_attribute("href") == "/submission/" + path
                assert page.request.get(origin + "/submission/" + path).ok, path
            sarif = page.request.get(origin + "/submission/report.sarif").json()
            assert len(sarif["runs"][0]["results"]) == 4
            page.reload()
            expect(page.get_by_role("heading", name="Reports", exact=True)).to_be_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.close()

        draft = browser.new_page(viewport={"width": 390, "height": 844})
        draft.route("http://127.0.0.1:8770/**", lambda route: route.fulfill(body="Local app test destination"))
        draft.goto(origin + "/#dashboard")
        target = draft.get_by_label("Website URL")
        project = draft.get_by_label("Project", exact=True)
        profile = draft.get_by_label("Assessment profile")
        expect(profile.locator("option")).to_have_count(8)
        project.fill("Release smoke test")
        target.fill("https://example.test/?token=fixture")
        draft.get_by_role("button", name="Open local assessment").click()
        expect(draft.get_by_role("alert")).to_contain_text("without credentials or query parameters")
        target.fill("https://example.test/config#client-route")
        profile.select_option("private")
        draft.get_by_role("button", name="Open local assessment").click()
        draft.wait_for_url("http://127.0.0.1:8770/#assessment-draft?*")
        destination = urlsplit(draft.url)
        assert not destination.query
        assert parse_qs(destination.fragment.partition("?")[2]) == {
            "project": ["Release smoke test"], "profile": ["private"], "target": ["https://example.test/config"],
        }
        draft.close()
        browser.close()
    assert not failed, failed
    assert all(urlsplit(link).netloc == urlsplit(origin).netloc and not urlsplit(link).path.startswith(("/api/", "/ws/"))
               for link in calls)
    print("Desktop and mobile passed: synthetic reports, profile selection, and safe local assessment handoff.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url")
    parser.add_argument("--dist", type=Path, default=Path("frontend/dist"))
    args = parser.parse_args()
    if args.url:
        check(args.url.rstrip("/"), False)
    else:
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=args.dist)) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                check(f"http://127.0.0.1:{server.server_port}", True)
            finally:
                server.shutdown()
