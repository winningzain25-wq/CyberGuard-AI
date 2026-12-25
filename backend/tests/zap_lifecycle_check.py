"""Verify the installed Windows ZAP lifecycle without sending target traffic."""
import asyncio
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import socket
import sys
from time import perf_counter

from backend.app import passive_zap, zap_runtime


@dataclass
class Cycle:
    number: int
    port: int
    startup_seconds: float
    shutdown_seconds: float
    version: str
    recovery: str | None


async def wait_ready(previous=None, timeout=145):
    async with asyncio.timeout(timeout):
        while not zap_runtime.settings() or zap_runtime._process is previous:
            await asyncio.sleep(.2)
    settings = zap_runtime.settings()
    status = await passive_zap.health(settings)
    assert status == {"state": "connected", "version": zap_runtime.VERSION}
    return settings, status


async def verify(cycles, checkpoint):
    assert os.name == "nt" and all(path and path.is_file() for path in zap_runtime.archive_paths())
    assert zap_runtime.enabled(), "Enable managed ZAP in Engine Manager first."
    reports = []
    for number in range(1, cycles + 1):
        start = perf_counter()
        old_worker = zap_runtime._supervisor
        recovery = None
        try:
            await zap_runtime.restore()
            task = zap_runtime._supervisor
            assert task and old_worker is None
            await zap_runtime.restore()
            assert task is zap_runtime._supervisor
            settings, status = await wait_ready()
            startup = perf_counter() - start
            try:
                await passive_zap.health((settings[0], "0" * 64))
            except passive_zap.ZapUnavailable:
                pass
            else:
                raise AssertionError("The service accepted an unrelated credential.")
            if number == 1:
                old = zap_runtime._process
                old.terminate()
                await old.wait()
                new_settings, _ = await wait_ready(previous=old)
                assert new_settings != settings
                recovery = "authenticated replacement after owned child termination"
        finally:
            stop = perf_counter()
            previous = zap_runtime._process
            await zap_runtime.close()
            assert zap_runtime.settings() is None and zap_runtime._supervisor is None
            assert previous is None or previous.returncode is not None
        result = Cycle(number, settings[0], round(startup, 3), round(perf_counter() - stop, 3), status["version"], recovery)
        print(json.dumps(asdict(result)), flush=True)
        reports.append(asdict(result))
        checkpoint.write_text(json.dumps({"startup_shutdown_cycles": reports}, indent=2) + "\n", encoding="utf-8")

    # Exercise a deliberately occupied port while leaving the unrelated listener untouched.
    with socket.socket() as unrelated:
        unrelated.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        unrelated.bind(("127.0.0.1", 0))
        unrelated.listen()
        port = unrelated.getsockname()[1]
        try:
            zap_runtime.PORT = port
            await zap_runtime.restore()
            settings, status = await wait_ready()
            assert settings[0] != port
            with socket.create_connection(("127.0.0.1", port), timeout=2):
                pass
        finally:
            await zap_runtime.close()
    return {"startup_shutdown_cycles": reports, "unrelated_port": port, "fallback_port": settings[0],
            "occupied_port_service_preserved": True, "verified_version": status["version"]}


if __name__ == "__main__":
    output = Path(sys.argv[1])
    result = asyncio.run(verify(10, output))
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
