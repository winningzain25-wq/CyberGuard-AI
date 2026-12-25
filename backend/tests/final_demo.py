from contextlib import contextmanager
import argparse
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import httpx
from playwright.sync_api import expect, sync_playwright
from pypdf import PdfReader

from backend.app.ml import impact, train_impact

PORT = 8788
ORIGIN = f"http://127.0.0.1:{PORT}"
BAD = {"Content-Type": "text/html; charset=windows-1252", "X-Unrecognized": "header-secret",
       "Referrer-Policy": "no-referrer"}
GOOD = {**BAD, "Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff",
        "Strict-Transport-Security": "max-age=31536000"}
BAD_COOKIE = ("Set-Cookie", "fixture-session=cookie-secret; Path=/")
GOOD_COOKIE = ("Set-Cookie", "fixture-extra=another-secret; Secure; HttpOnly; SameSite=Lax")
COMPLEX = b"<!doctype html><html><body>controlled configuration fixture</body></html>"
EXPECTED = {"csp", "mime", "hsts", "cookie-httponly", "cookie-secure", "cookie-samesite"}


def tls_files(work):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    label = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(label).issuer_name(label).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=50)).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False).sign(key, hashes.SHA256()))
    pem = work / "fixture-trust.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private = work / "fixture-key.pem"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(pem, private)
    return pem, server


@contextmanager
def fixture(context=None):
    hits = []
    state = {"status": 200, "headers": list(BAD.items()), "body": COMPLEX}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(state["status"])
            for name, value in state["headers"]:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(state["body"])))
            self.end_headers()
            self.wfile.write(state["body"])

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        if context:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http{'s' if context else ''}://localhost:{server.server_port}/", hits, state
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def launcher(work, target, cert, name):
    env = dict(os.environ, LOCALAPPDATA=str(work / "launcher-data"), DATABASE_URL="sqlite:///" + (work / "demo.sqlite3").as_posix(),
               CYBERGUARD_EVIDENCE_DB=str(work / "evidence.sqlite3"), LOCAL_LAB_SCOPES=json.dumps({target: "127.0.0.1"}),
               SSL_CERT_FILE=str(cert), CYBERGUARD_EXPERIMENTAL_ML="1", OLLAMA_URL="http://127.0.0.1:1")
    for key in ("CYBERGUARD_ZAP_PORT", "CYBERGUARD_ZAP_API_KEY", "CYBERGUARD_ZAP_AUTO_TARGET",
                "GEMINI_API_KEY", "GOOGLE_API_KEY"):
        env.pop(key, None)
    with (work / f"{name}.log").open("wb") as log:
        process = subprocess.Popen([sys.executable, "-B", "-m", "backend.app.windows_launch",
                                    "--port", str(PORT), "--local-only"], env=env, stdout=log, stderr=log,
                                   stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
        started = time.perf_counter()
        try:
            with httpx.Client(base_url=ORIGIN, timeout=20, trust_env=False) as client:
                http_time = None
                while time.perf_counter() - started < 160:
                    if process.poll() is not None:
                        raise RuntimeError(f"Windows launcher ended during {name}.")
                    try:
                        get(client, "/api/status")
                        http_time = http_time or time.perf_counter() - started
                        if get(client, "/api/local-zap/status").json().get("version") == "2.17.1":
                            print(f"{name} ready", flush=True)
                            break
                    except httpx.TransportError:
                        pass
                    time.sleep(.4)
                else:
                    raise RuntimeError(f"ZAP did not become ready during {name}.")
                yield client, {"http_seconds": round(http_time, 3), "zap_seconds": round(time.perf_counter() - started, 3)}
        finally:
            if process.poll() is None:
                subprocess.run([sys.executable, "-B", "-c",
                                f"from backend.app.windows_launch import stop_server; stop_server({PORT})"],
                               check=True, env=env, timeout=26, creationflags=subprocess.CREATE_NO_WINDOW)
                process.wait(timeout=15)


def get(client, path):
    reply = client.get(path)
    reply.raise_for_status()
    return reply


def post(client, path, **payload):
    reply = client.post(path, json=payload)
    if not reply.is_success:
        raise RuntimeError(path + " " + str(reply.status_code) + " " + reply.text[:320])
    return reply


def open_page(browser, width=1920, height=1080):
    page = browser.new_page(viewport={"width": width, "height": height}, device_scale_factor=1,
                            reduced_motion="reduce", accept_downloads=True)
    page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(ORIGIN + "/") else route.abort())
    page.goto(ORIGIN + "/#dashboard")
    expect(page.get_by_text("Connected", exact=True).first).to_be_visible(timeout=18000)
    return page


def start_review(page, client, url, hits, corrected):
    before = len(hits)
    page.goto(ORIGIN + "/#dashboard")
    page.get_by_label("Assessment profile").select_option("private")
    page.get_by_label("Website URL").fill(url)
    with page.expect_response(lambda r: r.url == ORIGIN + "/api/jobs" and r.request.method == "POST") as started:
        page.get_by_role("button", name="Start Assessment", exact=True).click()
    assert started.value.status == 201
    ident = started.value.json()["id"]
    path = "/api/jobs/" + ident
    expect(page.get_by_role("button", name="Download PDF", exact=True)).to_be_visible(timeout=270000)
    item = get(client, path).json()
    verification = item["verification"]
    assert len(hits) == before + 1 and item["requests"] == 1, verification
    assert verification["zap_status"] == "analyzed" and verification["processed_observations"] == 1, verification
    assert verification["manual_status"] == "No manual browsing required" and verification["pdf_status"] == "ready"
    assert verification["native_findings"] == (0 if corrected else 6), verification
    assert verification["zap_findings"] == (0 if corrected else 5), verification
    assert verification["ai_status"], verification
    if not corrected:
        expected = item["impact_snapshot"]["findings"]
        assert len(expected) == 6 and all(v["status"] == "insufficient_vocabulary" for v in expected.values())
    return item


def read_pdf(path, ident, corrected=False):
    reader = PdfReader(path, strict=True)
    text = " ".join(" ".join(page.extract_text() for page in reader.pages).split())
    assert ident in text and "CyberGuard AI" in text and "Page 1" in text, path
    assert not any(marker in text for marker in ("header-secret", "cookie-secret", "another-secret")), path
    if not corrected:
        assert "Source: OWASP ZAP" in text and "Current exchange SHA-256:" in text, path
    return len(reader.pages), text


def screenshots(page, client, item, screenshot_dir, browser):
    def take(page, slug, heading, name):
        page.evaluate("(slug) => location.hash=slug", slug)
        expect(page.get_by_role("heading", name=heading, exact=True).first).to_be_visible()
        expect(page.get_by_text("Loading assessment trends.", exact=True)).to_have_count(0, timeout=12000)
        page.evaluate("document.fonts.ready.then(() => scrollTo(0,0))")
        assert page.evaluate("document.documentElement.scrollWidth === innerWidth"), name
        if name.startswith("390_") and slug == "dashboard":
            table = page.get_by_role("table", name="Recorded findings")
            expect(table.get_by_text("Recommended action", exact=True).last).to_be_visible()
            assert table.evaluate("(el) => el.scrollWidth <= el.clientWidth + 1"), name
        if name.startswith("390_") and slug == "asvs-coverage":
            region = page.get_by_role("region", name="ASVS verification table")
            expect(region).to_be_visible()
            assert region.evaluate("(el) => el.scrollWidth <= el.clientWidth + 1"), name
        page.screenshot(path=screenshot_dir / (name + ".png"), full_page=True, animations="disabled")

    screens = [
        ("dashboard", "Dashboard", "Dashboard"), ("new-assessment", "URL Assessment Profiles", "Assessment_Configuration"),
        ("engine-manager", "OWASP ZAP", "ZAP_Engine_Manager"), ("vulnerabilities", "Assessment Verification", "Assessment_Verification"),
        ("vulnerabilities", "Findings", "Findings"), ("ai-security-analyst", "AI Security Analyst", "Analyst"),
        ("ai-remediation", "AI Remediation", "Remediation"), ("assessment-history", "Assessment History", "History"),
        ("reports", "Assessment Reports", "Reports"), ("settings", "Workspace Settings", "Settings"),
        ("asvs-coverage", "ASVS Coverage", "ASVS"),
    ]

    def reopen(context):
        context.evaluate("location.hash='assessment-history'")
        expect(context.get_by_role("heading", name="Assessment History", exact=True).first).to_be_visible()
        index = next(i for i, row in enumerate(get(client, "/api/jobs").json()) if row["id"] == item["id"])
        context.get_by_role("button", name="Reopen").nth(index).click()
        expect(context.get_by_text("Assessment complete", exact=True).first).to_be_visible()

    def details(context, prefix):
        context.evaluate("location.hash='vulnerabilities'")
        expect(context.get_by_role("heading", name="Assessment Verification")).to_be_visible()
        context.locator(".finding-list button").filter(has_text="HSTS policy absent").click()
        take(context, "vulnerabilities", "AI Predicted Impact", prefix + "_AI_Prediction")
        context.get_by_role("button", name="Evidence", exact=True).click()
        expect(context.get_by_text("OWASP ZAP", exact=True)).to_be_visible()
        take(context, "vulnerabilities", "HSTS policy absent", prefix + "_Evidence_Inspector")

    reopen(page)
    for slug, heading, name in screens:
        take(page, slug, heading, "Desktop_" + name)
    details(page, "Desktop")
    for width, height in ((1366, 768), (768, 1024), (390, 844)):
        context = open_page(browser, width, height)
        reopen(context)
        for slug, heading, name in screens:
            if width == 390 or name in {"Dashboard", "Findings", "Assessment_Verification", "Reports", "ASVS"}:
                take(context, slug, heading, f"{width}_{name}")
        if width == 390:
            details(context, str(width))
        context.context.close()


def demo(work, output, catalog_archive, browser, first_run=1, last_run=3):
    report_dir, screenshot_dir, proof = (output / name for name in ("02_Reports", "01_Screenshots", "07_Demo_Evidence"))
    for directory in (report_dir, screenshot_dir, proof):
        directory.mkdir(parents=True, exist_ok=True)
    catalog, _ = train_impact.read_catalog(catalog_archive)
    frozen = json.loads(impact.ASSET.with_name("splits.json").read_bytes())
    test_ids = {row["cwe_id"] for row in frozen["test"]}
    examples = {label: next(row for row in catalog if row.id in test_ids and row.label == label) for label in impact.LABELS}
    pem, server = tls_files(work)
    evidence_file = proof / "demo-runs.json"
    records = [row for row in json.loads(evidence_file.read_bytes()) if row["run"] < first_run] if first_run > 1 else []
    with fixture(server) as (url, hits, state):
        for run in range(first_run, last_run + 1):
            state["headers"] = [*BAD.items(), BAD_COOKIE]
            with launcher(work, url, pem, f"run-{run}") as (client, startup):
                page = open_page(browser)
                first = start_review(page, client, url, hits, False)
                job = "/api/jobs/" + first["id"]
                hsts = next(finding for finding in first["findings"] if finding["rule"] == "hsts")
                holder = job + "/findings/" + hsts["id"] + "/remediation"
                with page.expect_download(timeout=20000) as download:
                    page.get_by_role("button", name="Download PDF", exact=True).click()
                auto = report_dir / f"run-{run}-automatic.pdf"
                download.value.save_as(auto)
                pages, _ = read_pdf(auto, first["id"])
                model = {label: {"cwe_id": example.id,
                                 "observed": post(client, "/api/ml/impact", description=example.description).json()["category"]}
                         for label, example in examples.items()}
                messages = post(client, job + "/analyst/chat", finding=hsts["id"], intent="explain")
                frames = [json.loads(line) for line in messages.text.splitlines() if line]
                assert frames and all(row["source"] == "Rule-based guidance" for row in frames)
                assert "HSTS" in "".join(row["content"] for row in frames)
                post(client, holder, version=0, owner="Owner 1", due=(date.today() + timedelta(days=7)).isoformat())
                post(client, holder + "/state", version=1, state="In progress")
                post(client, holder + "/state", version=2, state="Ready for verification")
                state["headers"] = [*GOOD.items(), GOOD_COOKIE]
                second = start_review(page, client, url, hits, True)
                after = post(client, holder + "/retest", version=3, assessment_id=second["id"]).json()
                task = next(finding["remediation_task"] for finding in after["findings"] if finding["id"] == hsts["id"])
                assert task["state"] == "Verified" and task["history"][-1]["result"] == "Verified in retest"
                report = report_dir / f"run-{run}-technical.pdf"
                started_pdf = time.perf_counter()
                report.write_bytes(get(client, job + "/reports/pdf?include_impact=true").content)
                report_ms = (time.perf_counter() - started_pdf) * 1000
                _, text = read_pdf(report, first["id"])
                assert "Retest evidence" in text and "Verified in retest" in text and "AI Predicted Impact" in text
                if run == last_run:
                    exported = {"executive.pdf": "pdf?view=executive&include_impact=true", "report.html": "html?include_impact=true",
                                "report.json": "json?include_impact=true&include_verification=true", "findings.csv": "csv",
                                "report.sarif": "sarif"}
                    for name, path in exported.items():
                        (report_dir / name).write_bytes(get(client, job + "/reports/" + path).content)
                    inventory = post(client, "/api/artifacts", mode="dependency", asset="Controlled npm fixture",
                                     authorized=True, content=json.dumps({"lockfileVersion": 3, "packages": {
                                         "": {"dependencies": {"example-widget": "1.2.3"}},
                                         "node_modules/example-widget": {"version": "1.2.3", "license": "MIT"},
                                     }})).json()
                    bom = get(client, "/api/jobs/" + inventory["id"] + "/reports/cyclonedx")
                    assert bom.json()["bomFormat"] == "CycloneDX" and len(bom.json()["components"]) == 1
                    (report_dir / "inventory.cdx.json").write_bytes(bom.content)
                page.context.close()
            with launcher(work, url, pem, f"restart-{run}") as (client, restart):
                started = time.perf_counter()
                saved = get(client, "/api/jobs").json()
                history_ms = (time.perf_counter() - started) * 1000
                assert {first["id"], second["id"]} <= {row["id"] for row in saved}
                rerun = get(client, job).json()
                persisted = next(row for row in rerun["findings"] if row["id"] == hsts["id"])
                assert len(rerun["conversation"]) == 1 and persisted["remediation_task"]["state"] == "Verified"
                assert get(client, first["verification"]["report_location"]).content == auto.read_bytes()
                result = {"run": run, "baseline": first["verification"], "corrected": second["verification"],
                          "model_examples_by_catalog_label": model, "analyst": "Rule-based guidance",
                          "remediation": task["state"], "pdf_pages": pages, "pdf_sha256": sha256(auto.read_bytes()).hexdigest(),
                          "start": startup, "restart": restart, "history_ms": round(history_ms, 2),
                          "report_pdf_ms": round(report_ms, 2)}
                records.append(result)
                evidence_file.write_text(json.dumps(records, indent=2), encoding="utf-8")
                print(f"Completed demo run {run} with verified history after restart.", flush=True)
                if run == last_run:
                    screenshot_page = open_page(browser)
                    try:
                        screenshots(screenshot_page, client, first, screenshot_dir, browser)
                    finally:
                        screenshot_page.context.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Repeat the university demonstration on controlled local fixtures.")
    parser.add_argument("output", type=Path)
    parser.add_argument("catalog", type=Path)
    parser.add_argument("--single", action="store_true")
    parser.add_argument("--from-run", type=int, choices=(1, 2, 3), default=1)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="cyberguard-student-") as directory, sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="msedge", args=["--disable-background-networking"])
        try:
            demo(Path(directory), args.output, args.catalog, browser, args.from_run,
                 args.from_run if args.single else 3)
        finally:
            browser.close()
