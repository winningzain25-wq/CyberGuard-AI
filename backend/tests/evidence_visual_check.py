"""Capture the existing HUD on a fixed saved demo, without contacting any target."""
import argparse
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
from urllib.request import urlopen

from PIL import Image, ImageChops
from playwright.sync_api import expect, sync_playwright

from v4_browser_check import SCREENS, slug

ROOT = Path(__file__).resolve().parents[2]
VIEWPORTS = ((1440, 900), (1024, 768), (390, 844))
FIXTURE = """
from backend.app import store
from backend.app.jobs import ActiveJob, create, demo
store.initialize()
item = create("https://training.example/", "demo", "Synthetic visual fixture", [])
item.update(id="601c6634-9907-4e1b-ac24-f1e8960f937d", created="2026-12-01T10:00:00+00:00",
            finished="2026-12-01T10:00:01+00:00", status="Complete", stage="Assessment complete", progress=100)
findings, response = demo(ActiveJob(item))
item["findings"] = findings
item["responses"] = [response]
store.save(item)
"""


@contextmanager
def server(assets=None, *, database_directory=None, setup=""):
    directory_context = (nullcontext(database_directory) if database_directory is not None
                         else tempfile.TemporaryDirectory(prefix="cyberguard-ui-"))
    with directory_context as directory:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        env = {
            **os.environ, "DATABASE_URL": "sqlite:///" + (Path(directory) / "saved.sqlite3").as_posix(),
            "CYBERGUARD_EVIDENCE_DB": str(Path(directory) / "review.sqlite3"),
            "ALLOWED_ORIGINS": origin, "OLLAMA_URL": "http://127.0.0.1:1",
        }
        if not (Path(directory) / "saved.sqlite3").exists():
            subprocess.run([sys.executable, "-c", FIXTURE], env=env, cwd=ROOT, check=True)
        command = [sys.executable, "-c", """
import sys
import threading
import uvicorn
from fastapi.staticfiles import StaticFiles
from backend.app.main import app
from backend.app import store
if sys.argv[1]:
    app.router.routes[:] = [router for router in app.routes if getattr(router, 'name', None) != 'frontend']
    app.mount('/', StaticFiles(directory=sys.argv[1], html=True), name='frontend')
if sys.argv[3]:
    exec(sys.argv[3])
server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=int(sys.argv[2])))
def wait_for_parent():
    sys.stdin.read()
    server.should_exit = True
threading.Thread(target=wait_for_parent, daemon=True).start()
server.run()
store.engine.dispose()
""", str(assets.resolve()) if assets else "", str(port), setup]
        process = subprocess.Popen(
            command,
            cwd=ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        try:
            for _ in range(80):
                try:
                    with urlopen(origin + "/api/openapi.json", timeout=1):
                        break
                except URLError:
                    if process.poll() is not None:
                        raise RuntimeError("The isolated preview stopped during startup.")
                    time.sleep(.15)
            else:
                raise RuntimeError("The isolated preview did not start.")
            yield origin
        finally:
            process.stdin.close()
            try:
                process.wait(7)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def capture(origin, channel, destination):
    results = []
    destination.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=channel)
        metadata = {"browser": browser.version, "viewports": VIEWPORTS, "locale": "en-US", "timezone": "UTC",
                    "scale": 1, "fixed_time": "2026-12-01T10:00:02Z", "random_seed": 42, "masks": []}
        for width, height in VIEWPORTS:
            context = browser.new_context(viewport={"width": width, "height": height}, device_scale_factor=1,
                                          locale="en-US", timezone_id="UTC", reduced_motion="reduce")
            context.route("**/*", lambda route: route.continue_() if route.request.url.startswith(origin + "/") else route.abort())
            context.add_init_script("let s=42; Math.random=()=>((s=(1664525*s+1013904223)>>>0)/4294967296)")
            page = context.new_page()
            page.clock.set_fixed_time(1796119202000)
            page.goto(origin + "/#assessment-history")
            expect(page.get_by_role("button", name="Reopen", exact=True)).to_be_visible()
            page.get_by_role("button", name="Reopen", exact=True).click()
            for screen in SCREENS:
                page.evaluate("hash => { location.hash = hash }", slug(screen))
                expect(page.locator(".page-heading h1")).to_have_text(screen)
                page.evaluate("document.fonts.ready")
                name = f"{width}x{height}-{slug(screen)}.png"
                page.screenshot(path=destination / name, full_page=True, animations="disabled")
                results.append({"file": name, "overflow": page.evaluate("document.documentElement.scrollWidth > innerWidth")})
            page.locator(".workspace-menu summary").click()
            name = f"{width}x{height}-workspace-open.png"
            page.screenshot(path=destination / name, full_page=True, animations="disabled")
            results.append({"file": name})
            context.close()
        browser.close()
    metadata["captures"] = results
    (destination / "manifest.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def compare(baseline, actual):
    before = json.loads((baseline / "manifest.json").read_text(encoding="utf-8"))
    after = json.loads((actual / "manifest.json").read_text(encoding="utf-8"))
    names = {item["file"] for item in before["captures"]} | {item["file"] for item in after["captures"]}
    mismatches = []
    for name in sorted(names):
        first, second = baseline / name, actual / name
        if not first.is_file() or not second.is_file():
            mismatches.append(name)
            continue
        if hashlib.sha256(first.read_bytes()).digest() == hashlib.sha256(second.read_bytes()).digest():
            continue
        with Image.open(first) as a, Image.open(second) as b:
            if a.size != b.size:
                mismatches.append(name)
                continue
            diff = ImageChops.difference(a.convert("RGB"), b.convert("RGB"))
            if diff.getbbox():
                diff.save(actual / ("diff-" + name))
                mismatches.append(name)
    result = {"compared": len(names), "mismatches": mismatches,
              "overflow": [entry["file"] for entry in after["captures"] if entry.get("overflow")]}
    (actual / "comparison.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result))
    if mismatches:
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--channel", default="msedge")
    args = parser.parse_args()
    if (args.output / "manifest.json").exists():
        raise SystemExit("Choose a new output directory to preserve the original capture.")
    with server() as origin:
        metadata = capture(origin, args.channel, args.output)
    print(f"Captured {len(metadata['captures'])} screenshots in Edge.")
    if args.baseline:
        compare(args.baseline, args.output)

