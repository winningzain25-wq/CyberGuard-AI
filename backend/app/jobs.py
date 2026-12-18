import asyncio
import json
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit
from posixpath import normpath
from uuid import uuid4

from . import store
from .assessment import PROFILES, dns_summary, finding, inspect_response, receive, redirect, resolve


def now():
    return datetime.now(timezone.utc).isoformat()


@dataclass
class ActiveJob:
    item: dict
    gate: asyncio.Event = field(default_factory=asyncio.Event)
    task: asyncio.Task | None = None
    private_address: tuple | None = None

    def publish(self, stage, level="INFO", **updates):
        self.item.update(stage=stage, **updates)
        self.item["logs"].append({"time": now(), "level": level, "message": stage})
        store.save(self.item)

    async def checkpoint(self):
        await self.gate.wait()


def create(target, profile, project, exclusions):
    return {
        "id": str(uuid4()), "created": now(), "target": target, "profile": profile, "project": project,
        "status": "Running", "stage": "Queued", "progress": 0, "requests": 0, "attempts": 0, "findings": [],
        "logs": [], "responses": [], "dns": {}, "errors": [], "finished": None,
        "conversation": [], "disclosure": None, "exclusions": exclusions,
    }


def demo(job):
    url = job.item["target"]
    fixture = json.loads((store.ROOT / "lab" / "response.json").read_text(encoding="utf-8"))
    findings, evidence = inspect_response(url, fixture["status"], fixture["headers"], fixture["body"].encode(), None, 0)
    return findings, evidence


async def run(job):
    item = job.item
    try:
        if item["profile"] == "demo":
            for progress, stage in [(20, "Loading offline fixture"), (55, "Reviewing sample headers"), (85, "Preparing demonstration evidence")]:
                await job.checkpoint()
                job.publish(stage, progress=progress)
                await asyncio.sleep(0.45)
            await job.checkpoint()
            findings, evidence = demo(job)
            item["findings"].extend(findings)
            item["responses"].append(evidence)
        else:
            await network_review(job)
        await job.checkpoint()
        job.publish("Assessment complete", "SUCCESS", status="Complete", progress=100, finished=now())
    except asyncio.CancelledError:
        raise
    except (OSError, ValueError, asyncio.TimeoutError) as error:
        message = str(error) if isinstance(error, ValueError) else "The target did not return a usable response."
        item["errors"].append(message)
        job.publish(message, "ERROR", status="Failed", finished=now())
    except Exception:
        job.publish("Assessment interrupted by an internal error", "ERROR", status="Failed", finished=now())
        raise


async def network_review(job):
    item = job.item
    profile = PROFILES[item["profile"]]
    url = item["target"]
    host = urlsplit(url).hostname
    mode = "private" if item["profile"] == "private" else "public"
    visited = set()

    # A comprehensive audit checks the HTTP upgrade from the identical hostname.
    if profile["dns"]:
        url = "http://" + url.split("://", 1)[1]
    for index in range(profile["limit"]):
        await job.checkpoint()
        path = normpath("/" + unquote(urlsplit(url).path).lstrip("/"))
        if any(prefix == "/" or path == prefix or path.startswith(prefix + "/") for prefix in item["exclusions"]):
            item["errors"].append("A resource was excluded by the assessment path scope.")
            break
        if url in visited:
            item["errors"].append("Redirect loop detected.")
            break
        visited.add(url)
        job.publish("Validating target address", progress=10 + index * 15)
        if mode == "private":
            if job.private_address is None:
                raise ValueError("This private URL has no registered address.")
            address = job.private_address
        else:
            address = await resolve(host, 443 if url.startswith("https://") else 80)
        await job.checkpoint()
        job.publish(f"Connecting to scoped {mode} resource", attempts=item["attempts"] + 1)

        def request_sent():
            job.publish(f"Requested scoped {mode} resource", requests=item["requests"] + 1)

        try:
            status, headers, body, certificate, duration = await receive(url, address, request_sent)
        except ssl.SSLCertVerificationError as error:
            await job.checkpoint()
            item["findings"].append(finding(
                "tls-verification", "TLS certificate verification failed", "Medium", "Transport", url,
                str(error.verify_message), "Install a trusted certificate chain for the requested DNS name.",
            ))
            item["errors"].append("TLS prevented HTTP response inspection.")
            break
        except OSError:
            if profile["dns"] and url.startswith("http://") and item["target"].startswith("https://"):
                item["errors"].append("The HTTP endpoint was unavailable. HTTPS was checked separately.")
                url = item["target"]
                continue
            raise
        await job.checkpoint()
        findings, evidence = inspect_response(url, status, headers, body, certificate, duration)
        item["responses"].append(evidence)
        location = next((value for name, value in headers if name.lower() == "location"), None)
        if 300 <= status < 400 and location:
            if mode == "private":
                item["errors"].append("The private endpoint returned a redirect. Only the registered URL was requested.")
                break
            try:
                url = redirect(url, location, host)
            except ValueError as error:
                item["errors"].append(str(error))
                break
            if index + 1 == profile["limit"]:
                item["errors"].append("Redirect budget exhausted.")
            continue

        item["findings"].extend(findings)
        if url.startswith("http://") and not item.get("local_lab"):
            item["findings"].append(finding(
                "cleartext", "HTTP response served without an HTTPS upgrade", "Medium", "Transport", url,
                f"The {mode} endpoint returned HTTP {status} without a redirect to HTTPS.",
                "Serve public resources over HTTPS and redirect HTTP entry points to HTTPS.", "CWE-319",
            ))
            if profile["dns"] and index + 1 < profile["limit"] and item["target"].startswith("https://"):
                url = item["target"]
                continue
        break

    if profile["dns"]:
        await job.checkpoint()
        job.publish("Reviewing public DNS record counts", progress=82)
        results = await dns_summary(host)
        await job.checkpoint()
        item["dns"] = results
    job.publish("Preparing assessment evidence", progress=95)

