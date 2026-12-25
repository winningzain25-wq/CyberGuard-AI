"""Manage the project-local ZAP installation used by the Windows launcher."""
import asyncio
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
from tempfile import TemporaryDirectory

from .store import ROOT
from .windows_job import ChildJob

DIRECTORY = ROOT / ".tools" / "zap-runtime"
VERSION = "2.17.1"
PORT = 8091
_process = None
_settings = None
_lock = asyncio.Lock()
_error = None
_supervisor = None
_children = {}
STARTUP_TIMEOUT = 120
RETRY_INTERVAL = 5


def archive_paths():
    java = sorted(DIRECTORY.glob("java/*/bin/java.exe"))
    jar = DIRECTORY / "zap" / ("ZAP_" + VERSION) / ("zap-" + VERSION + ".jar")
    return (java[0] if java else None), jar


def enabled():
    return (DIRECTORY / "enabled").is_file()


def settings():
    if not enabled() or _process is None or _process.returncode is not None:
        return None
    return _settings


def connection_error():
    if not enabled():
        return None
    if _process is not None and _process.returncode is not None:
        return "Managed ZAP exited unexpectedly. The local launcher will retry."
    return _error


def inventory():
    java, jar = archive_paths()
    java_version = None
    if java:
        try:
            text = (java.parent.parent / "release").read_text(encoding="utf-8")[:16000]
            found = re.search(r'^JAVA_VERSION="([0-9.]+)"$', text, re.M)
            java_version = found.group(1) if found else None
        except OSError:
            pass
    return {"installed": jar.is_file(), "installed_version": VERSION if jar.is_file() else None,
            "java_version": java_version, "enabled": enabled(), "running": settings() is not None,
            "configuration_error": connection_error()}


def _ensure_private_directory(path):
    # The profile and API override file can both contain the local API key.
    path.mkdir(parents=True, exist_ok=True)
    sid = subprocess.run(["whoami.exe", "/user", "/fo", "csv", "/nh"], check=True,
                         capture_output=True, text=True, timeout=5, creationflags=subprocess.CREATE_NO_WINDOW)
    match = re.search(r"S-1-(?:[0-9]+-)+[0-9]+", sid.stdout)
    if not match:
        raise OSError("Windows could not identify the current account.")
    subprocess.run(["icacls.exe", str(path), "/inheritance:r", "/grant:r",
                    f"*{match.group()}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=5, creationflags=subprocess.CREATE_NO_WINDOW)


def _loopback_port(preferred=0):
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind(("127.0.0.1", preferred))
        except OSError:
            if not preferred:
                raise
            sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _prepare(home, preferred):
    java, jar = archive_paths()
    if not java or not jar.is_file():
        raise OSError("The project-local ZAP and Java packages are required.")
    _ensure_private_directory(home)
    port = _loopback_port(preferred)
    key = secrets.token_hex(32)
    return _command(java, jar, home, port, key), (port, key)


def _command(java, jar, home, port, key):
    override = home / "security.properties"
    override.write_text(
        f"api.key={key}\napi.disablekey=false\napi.nokeyforsafeops=false\n"
        "api.filexfer=false\napi.enablejsonp=false\n"
        "callback.localaddr=127.0.0.1\ncallback.remoteaddr=127.0.0.1\n"
        "oast.callback.localaddr=127.0.0.1\noast.callback.remoteaddr=127.0.0.1\n", encoding="ascii")
    return [str(java), "-jar", str(jar), "-daemon", "-silent", "-dir", str(home),
            "-host", "127.0.0.1", "-port", str(port), "-configfile", str(override),
            "-config", "view.mode=safe"]


async def _launch(args):
    job = ChildJob()
    task = asyncio.create_task(asyncio.create_subprocess_exec(
        *args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        cwd=Path(args[2]).parent, creationflags=subprocess.CREATE_NO_WINDOW))
    process = None
    try:
        try:
            process = await asyncio.shield(task)
        except asyncio.CancelledError:
            process = await task
            raise
        job.attach(process.pid)
        _children[process] = job
        return process
    except BaseException:
        job.close()
        await stop_process(process)
        raise


async def isolated_process(home):
    if not settings():
        raise OSError("The managed ZAP runtime is not running.")
    java, jar = archive_paths()
    _ensure_private_directory(home)
    port = _loopback_port()
    key = secrets.token_hex(32)
    process = await _launch(_command(java, jar, home, port, key))
    return process, (port, key)


async def stop_process(process):
    if process is None:
        return
    job = _children.pop(process, None)
    try:
        if process.returncode is None:
            try:
                process.terminate()
            except ProcessLookupError:
                pass
            await asyncio.wait_for(process.wait(), timeout=8)
    finally:
        if job:
            job.close()


async def _serve(preferred):
    global _process, _settings, _error
    from . import passive_zap

    with TemporaryDirectory(dir=DIRECTORY, prefix="managed-", ignore_cleanup_errors=True) as directory:
        try:
            args, candidate = _prepare(Path(directory), preferred)
            _process = await _launch(args)
            deadline = asyncio.get_running_loop().time() + STARTUP_TIMEOUT
            while _process.returncode is None and asyncio.get_running_loop().time() < deadline:
                try:
                    status = await passive_zap.health(candidate)
                except passive_zap.ZapUnavailable:
                    await asyncio.sleep(0.5)
                    continue
                if status["version"] != VERSION:
                    raise OSError("Unexpected managed ZAP version.")
                _settings, _error = candidate, None
                await _process.wait()
                _error = "Managed ZAP exited unexpectedly. The local launcher will retry."
                return
            _error = "Managed ZAP did not finish starting. The local launcher will retry."
        finally:
            _settings = None
            try:
                await stop_process(_process)
            finally:
                _process = None


async def _supervise():
    global _error
    preferred = PORT
    while True:
        if enabled():
            _error = "Managed ZAP is starting. Native configuration review remains available."
            try:
                await _serve(preferred)
            except (OSError, TimeoutError, subprocess.SubprocessError):
                _error = "Managed ZAP could not start. Check the project-local Java and ZAP installation."
            preferred = 0
        await asyncio.sleep(RETRY_INTERVAL)


def _start():
    global _supervisor, _error
    if _supervisor is None or _supervisor.done():
        _error = "Managed ZAP is starting. Native configuration review remains available."
        _supervisor = asyncio.create_task(_supervise())


async def wait_for_managed_startup():
    deadline = asyncio.get_running_loop().time() + STARTUP_TIMEOUT + 3
    while (_supervisor is not None and not _supervisor.done() and enabled() and not settings()
           and asyncio.get_running_loop().time() < deadline):
        await asyncio.sleep(0.5)


async def restore():
    if os.name == "nt" and enabled() and not os.getenv("CYBERGUARD_ZAP_PORT"):
        async with _lock:
            _start()


async def _stop():
    global _supervisor, _error
    if _supervisor is not None:
        _supervisor.cancel()
        try:
            await asyncio.gather(_supervisor, return_exceptions=True)
        finally:
            _supervisor = None
    _error = None


async def close():
    async with _lock:
        await _stop()


async def configure(active):
    async with _lock:
        if active:
            java, jar = archive_paths()
            if os.name != "nt" or not java or not jar.is_file():
                raise ValueError("The managed Windows ZAP and Java packages are not installed.")
            (DIRECTORY / "enabled").touch()
            if not os.getenv("CYBERGUARD_ZAP_PORT"):
                _start()
        else:
            (DIRECTORY / "enabled").unlink(missing_ok=True)
            await _stop()
