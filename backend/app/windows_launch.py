
"""Shared startup and ownership logic for the Windows CLI and desktop."""
import argparse
import asyncio
from contextlib import contextmanager
import getpass
from hashlib import sha256
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import warnings

from .windows_credentials import VaultError, WindowsVault

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PORT = 8770
PYTHONW = ROOT / ".venv" / "Scripts" / "pythonw.exe"
ENTRY = ROOT / "CyberGuard Desktop.pyw"
CHECKOUT = sha256(os.path.normcase(str(ROOT)).encode("utf-8")).hexdigest()[:20]
START_TIMEOUT = 30
REQUIRED_ASSET = re.compile(r'''(?:src|href)=["'](/assets/[a-zA-Z0-9_.-]+\.(?:js|css))["']''')


class LaunchError(RuntimeError):
    pass


def data_dir():
    folder = Path(os.environ["LOCALAPPDATA"]) / "CyberGuardAI" / CHECKOUT
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def log_path():
    return data_dir() / "launcher.log"


def note(message):
    """Record predefined milestones only, never process output or exception text."""
    logger = logging.Logger("cyberguard.desktop.local")
    handler = RotatingFileHandler(log_path(), maxBytes=64 * 1024, backupCount=1, encoding="utf-8")
    try:
        handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
        logger.addHandler(handler)
        logger.warning(message)
    finally:
        handler.close()


@contextmanager
def locked(path):
    import msvcrt

    with path.open("a+b") as stream:
        stream.seek(0)
        try:
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)


def origin(port):
    return f"http://127.0.0.1:{port}"


def state_path(port):
    return data_dir() / f"instance-{port}.json"


def load_owner(port):
    try:
        record = json.loads(state_path(port).read_text(encoding="utf-8"))
        if (record["checkout"] == CHECKOUT and record["port"] == port
                and isinstance(record["pid"], int) and record["pid"] > 0
                and re.fullmatch(r"[0-9a-f]{64}", record["token"])):
            return record
    except (FileNotFoundError, ValueError, TypeError, KeyError, OSError):
        pass
    return None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


LOCAL_HTTP = build_opener(ProxyHandler({}), NoRedirect())


def fetch(port, path, token=None, limit=256 * 1024):
    headers = {"X-CyberGuard-Launch": token} if token else {}
    with LOCAL_HTTP.open(Request(origin(port) + path, headers=headers), timeout=0.7) as response:
        return response.read(limit)


def owns_server(port, record):
    if record is None:
        return False
    try:
        info = json.loads(fetch(port, "/api/status", record["token"], 4096))
        return info == {"application": "CyberGuard AI local", "pid": record["pid"]}
    except (OSError, URLError, ValueError):
        return False


def frontend_ready(port):
    try:
        html = fetch(port, "/").decode("utf-8")
        assets = REQUIRED_ASSET.findall(html)
        return ("<title>CyberGuard AI</title>" in html and any(p.endswith(".js") for p in assets)
                and all(fetch(port, path, limit=1) for path in assets))
    except (OSError, URLError, ValueError):
        return False


def in_use(port):
    with socket.socket() as client:
        client.settimeout(0.3)
        return client.connect_ex(("127.0.0.1", port)) == 0


def prerequisites():
    if not PYTHONW.is_file():
        raise LaunchError("Restore the project virtual environment before starting CyberGuard.")
    if not (ROOT / "frontend" / "dist" / "index.html").is_file():
        raise LaunchError("Restore the CyberGuard production frontend before starting it.")


def choose_key(vault, *, local_only=False, setup=False, prompt=None, write=print, environ=None):
    if local_only:
        return None, "local_only"
    env = os.environ if environ is None else environ
    try:
        saved = vault.read()
        if saved:
            return saved, "configured"
        if setup:
            key = prompt("Save Gemini API key for this Windows user on this PC (Enter skips): ").strip()
            if not key:
                return None, "missing"
            vault.save(key)
            return key, "configured"
    except VaultError as error:
        write(str(error) + " Continuing in local mode.")
        return None, "vault_unavailable"
    key = env.get("GEMINI_API_KEY", "").strip()
    return (key, "configured") if key else (None, "missing")


def terminal_prompt(label):
    if not sys.stdin or not sys.stdin.isatty():
        raise LaunchError("Open Configure Gemini or use an interactive PowerShell window.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(label)
        except getpass.GetPassWarning:
            raise LaunchError("A private key prompt is unavailable. Open Configure Gemini instead.") from None


def stop_file(port, token):
    return data_dir() / f"stop-{port}-{token}.request"


async def serve_until_stopped(server, sock, stop_path):
    async def watch():
        while not server.should_exit:
            if stop_path.is_file():
                server.should_exit = True
                return
            await asyncio.sleep(0.25)

    watcher = asyncio.create_task(watch())
    try:
        await server.serve(sockets=[sock])
    finally:
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)
    return server.started


def run_server(port, *, desktop=False, local_only=False, setup=False):
    prerequisites()
    import uvicorn
    from sqlalchemy.engine import make_url

    directory = data_dir()
    default_db = ROOT / "cyberguard.sqlite3"
    url = make_url(os.getenv("DATABASE_URL", f"sqlite:///{default_db.as_posix()}"))
    if url.get_backend_name() == "sqlite" and url.database and (
            url.database != ":memory:" and not url.query.get("uri")):
        # Different listener ports can share a database, but startup recovery assumes one owner.
        db_key = os.path.normcase(str(Path(url.database).resolve()))
    else:
        db_key = url.render_as_string(hide_password=True)
    db_lock = directory.parent / (sha256(db_key.encode("utf-8")).hexdigest() + ".db.lock")
    with (locked(directory / f"server-{port}.lock") as available,
          locked(db_lock) as database_available, socket.socket() as sock):
        if not available:
            raise LaunchError(f"Port {port} is already reserved by CyberGuard. Stop that instance or choose another port.")
        if not database_available:
            raise LaunchError("Another local CyberGuard instance already owns this database. Use a separate database for a second instance.")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            raise LaunchError(f"Port {port} is in use. Close the service using it or choose another port.") from None

        key, state = choose_key(WindowsVault(), local_only=local_only, setup=setup,
                                prompt=terminal_prompt, write=note if desktop else print)
        if state == "missing" and not desktop:
            print("Open Configure Gemini in this folder to set up Gemini once.")
        allowed = os.getenv("ALLOWED_ORIGINS", "http://127.0.0.1:8765,http://localhost:8765,http://127.0.0.1:5173,http://localhost:5173")
        os.environ["ALLOWED_ORIGINS"] = f"{allowed},{origin(port)}"
        from . import gemini_analyst, main

        gemini_analyst.configure_local(key, state)
        token = secrets.token_hex(32)
        record = {"checkout": CHECKOUT, "port": port, "pid": os.getpid(), "token": token}
        main.app.state.local_instance = record
        path = state_path(port)
        pending = path.with_suffix(".tmp")
        stop_path = stop_file(port, token)
        pending.write_text(json.dumps(record), encoding="utf-8")
        pending.replace(path)
        try:
            if desktop:
                note(f"Starting CyberGuard on port {port}. Gemini state: {state}.")
            else:
                print(f"CyberGuard AI  {origin(port)}/", flush=True)
            options = {"log_config": None, "access_log": False} if desktop else {}
            server = uvicorn.Server(uvicorn.Config(main.app, host="127.0.0.1", port=port,
                                                   proxy_headers=False, timeout_graceful_shutdown=8, **options))
            if not asyncio.run(serve_until_stopped(server, sock, stop_path)):
                raise LaunchError("The backend stopped before it was ready.")
        finally:
            path.unlink(missing_ok=True)
            stop_path.unlink(missing_ok=True)
            if desktop:
                note("CyberGuard backend exited.")


def open_dashboard(port):
    prerequisites()
    directory = data_dir()
    with locked(directory / f"launch-{port}.lock") as available:
        if not available:
            return
        stamp = directory / f"opened-{port}.stamp"
        try:
            if time.time() - stamp.stat().st_mtime < 2 and owns_server(port, load_owner(port)):
                return
        except FileNotFoundError:
            pass

        child = None
        record = load_owner(port)
        if not owns_server(port, record):
            if in_use(port):
                raise LaunchError(f"Port {port} is in use by another service or a different CyberGuard preview.")
            with locked(directory / f"server-{port}.lock") as server_available:
                if server_available:
                    child = subprocess.Popen([str(PYTHONW), str(ENTRY), "serve", str(port)],
                                             cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                             stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
        deadline = time.monotonic() + START_TIMEOUT
        while time.monotonic() < deadline:
            if owns_server(port, load_owner(port)) and frontend_ready(port):
                os.startfile(origin(port) + "/")
                stamp.touch()
                return
            if child is not None and child.poll() is not None and not owns_server(port, load_owner(port)):
                raise LaunchError(f"CyberGuard could not start on port {port}. Check the frontend, database and port.")
            time.sleep(0.2)
        record = load_owner(port)
        if child is not None and record is not None and record["pid"] == child.pid:
            stop_file(port, record["token"]).touch()
        raise LaunchError(f"CyberGuard on port {port} did not become ready. Check the launcher log before trying again.")


def stop_server(port):
    record = load_owner(port)
    if not owns_server(port, record):
        if in_use(port):
            raise LaunchError(f"Port {port} does not belong to this CyberGuard checkout.")
        return
    request = stop_file(port, record["token"])
    request.touch()
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if load_owner(port) != record:
            return
        time.sleep(0.15)
    raise LaunchError("CyberGuard did not finish stopping. Check the launcher log.")


def cli():
    parser = argparse.ArgumentParser(description="Start CyberGuard AI on Windows")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, choices=range(1, 65536), metavar="1–65535")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--gemini", action="store_true")
    mode.add_argument("--local-only", action="store_true")
    mode.add_argument("--update-gemini-key", action="store_true")
    mode.add_argument("--forget-gemini-key", action="store_true")
    args = parser.parse_args()
    try:
        vault = WindowsVault()
        if args.update_gemini_key:
            key = terminal_prompt("Replace the saved key for this Windows user (Enter cancels): ").strip()
            if key:
                vault.save(key)
                print("Saved. Restart any running CyberGuard server to use the new key.")
        elif args.forget_gemini_key:
            vault.forget()
            print("CyberGuard's saved key was removed. Restart any running server. This does not revoke the key at Google.")
        else:
            run_server(args.port, local_only=args.local_only, setup=args.gemini)
        return 0
    except (LaunchError, VaultError) as error:
        print(str(error), file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        return 130


if __name__ == "__main__":
    sys.exit(cli())
