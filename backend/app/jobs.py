import asyncio
import json
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit
from posixpath import normpath
from uuid import uuid4

from . import store, live_policies, passive_zap
from .live_approval import Approval
from .control_verification import EXPECTED
from .assessment import PROFILES, dns_summary, finding, inspect_response, receive, redirect, resolve


def now():
    return datetime.now(timezone.utc).isoformat()


@dataclass
class ActiveJob:
    item: dict
    gate: asyncio.Event = field(default_factory=asyncio.Event)
    task: asyncio.Task | None = None
    private_address: tuple | None = None
    approval: Approval | None = None

    def publish(self, stage, level="INFO", *, pdf=None, **updates):
        self.item.update(stage=stage, **updates)
        self.item["logs"].append({"time": now(), "level": level, "message": stage})
        store.save(self.item, pdf=pdf)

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
        if item.get("unified"):
            from .unified_review import run_unified
            await run_unified(job)
            return
        if item["profile"] == "demo":
            for progress, stage in [(20, "Loading offline fixture"), (55, "Reviewing sample headers"), (85, "Preparing demonstration evidence")]:
                await job.checkpoint()
                job.publish(stage, progress=progress)
                await asyncio.sleep(0.45)
            await job.checkpoint()
            findings, evidence = demo(job)
            item["findings"].extend(findings)
            item["responses"].append(evidence)
        elif item["profile"] == "zap-passive":
            await sync_passive(job)
        else:
            await network_review(job)
        await job.checkpoint()
        job.publish("Assessment complete", "SUCCESS", status="Complete", progress=100, finished=now())
    except asyncio.CancelledError:
        raise
    except (OSError, ValueError, asyncio.TimeoutError) as error:
        message = str(error) if isinstance(error, (ValueError, PermissionError)) else "The target did not return a usable response."
        item["errors"].append(message)
        job.publish(message, "ERROR", status="Failed", finished=now())
    except Exception:
        if item.get("unified") and item["unified"]["pdf"] == "pending":
            item["unified"]["pdf"] = "not-generated"
        job.publish("Assessment interrupted by an internal error", "ERROR", status="Failed", finished=now())
        raise


async def network_review(job, *, with_zap=True, captured=None):
    item = job.item
    profile = PROFILES[item["profile"]]
    url = item["target"]
    host = urlsplit(url).hostname
    mode = "private" if item["profile"] == "private" else "public"
    visited = set()

    for index in range(profile["limit"]):
        await job.checkpoint()
        if job.approval:
            job.approval.require(url)
        path = normpath("/" + unquote(urlsplit(url).path).lstrip("/"))
        if any(prefix == "/" or path == prefix or path.startswith(prefix + "/") for prefix in item["exclusions"]):
            item["errors"].append("A resource was excluded by the assessment path scope.")
            break
        if url in visited:
            item["errors"].append("Redirect loop detected.")
            break
        visited.add(url)
        job.publish("Validating target address", progress=10 + index * (15 if with_zap else 5))
        if mode == "private":
            if job.private_address is None:
                raise ValueError("This private URL has no registered address.")
            address = job.private_address
        else:
            address = await resolve(host, 443 if url.startswith("https://") else 80)
        await job.checkpoint()
        if job.approval:
            job.approval.require(url)
        job.publish(f"Connecting to scoped {mode} resource", attempts=item["attempts"] + 1)

        def request_sent():
            job.publish(f"Requested scoped {mode} resource", requests=item["requests"] + 1)

        try:
            args = {"captured": captured} if captured else {}
            status, headers, body, certificate, duration = await receive(url, address, request_sent, **args)
        except ssl.SSLCertVerificationError as error:
            await job.checkpoint()
            item["transport_failure"] = {"state": "fail", "check": "TLS hostname and certificate trust"}
            item["findings"].append(finding(
                "tls-verification", "TLS certificate verification failed", "Medium", "Transport", url,
                str(error.verify_message), "Install a trusted certificate chain for the requested DNS name.",
            ))
            raise ValueError("TLS verification failed before any HTTP response could be inspected.") from None
        await job.checkpoint()
        findings, evidence = inspect_response(url, status, headers, body, certificate, duration)
        evidence["live_policy_checks"] = live_policies.summarize(
            headers, "text/html" in evidence["headers"].get("content-type", "").lower())
        evidence["collected_at"] = now()
        item["responses"].append(evidence)
        response_ref = f"/responses/{len(item['responses']) - 1}"
        location = next((value for name, value in headers if name.lower() == "location"), None)
        if 300 <= status < 400:
            from .zap_exchange import redirect_kind
            evidence["redirect_kind"] = redirect_kind(url, status, location)
        if 300 <= status < 400 and location:
            if mode == "private":
                item["errors"].append("The private endpoint returned a redirect. Only the registered URL was requested.")
                break
            try:
                candidate = redirect(url, location, host)
                if job.approval:
                    job.approval.require(candidate)
                url = candidate
            except (ValueError, PermissionError) as error:
                item["errors"].append(str(error))
                break
            if index + 1 == profile["limit"]:
                item["errors"].append("Redirect budget exhausted.")
            continue

        if evidence["live_policy_checks"]["referrer-policy"]["state"] == "fail":
            policy = evidence["live_policy_checks"]["referrer-policy"]
            findings.append(finding("referrer-policy", "Referrer policy permits broader metadata sharing", "Low",
                                    "Headers", url, policy["observed"], policy["remediation"]))
        for observation in findings:
            rule = observation.get("rule")
            expectation = EXPECTED.get(rule)
            if expectation:
                observation["expected_configuration"] = expectation[0]
            if rule == "referrer-policy":
                observation["expected_configuration"] = "A recognized referrer policy limiting cross-origin metadata."
            observation["response_ref"] = response_ref
        item["findings"].extend(findings)
        if url.startswith("http://") and not item.get("local_lab"):
            item["findings"].append(finding(
                "cleartext", "HTTP response served without an HTTPS upgrade", "Medium", "Transport", url,
                f"The {mode} endpoint returned HTTP {status} without a redirect to HTTPS.",
                "Serve public resources over HTTPS and redirect HTTP entry points to HTTPS.", "CWE-319",
            ))
        break

    if with_zap and job.approval and item["responses"]:
        try:
            settings = passive_zap.config()
            if settings:
                await job.checkpoint()
                job.publish("Reading existing passive alerts from local ZAP", progress=90)
                findings, status = await passive_zap.existing_alerts(settings, job.approval, item["target"])
                await job.checkpoint()
                item["findings"].extend(findings)
                item["zap_sync"] = {**status, "synced": now()}
        except (passive_zap.ZapUnavailable, PermissionError) as error:
            item["zap_sync"] = {"state": "unavailable", "limitation": str(error)}
    if with_zap:
        job.publish("Preparing assessment evidence", progress=95)



async def sync_passive(job, *, findings=None, progress_start=0, progress_end=100):
    item = job.item
    target = item["target"]
    approval = job.approval
    settings = passive_zap.config()
    if not approval or not settings:
        raise ValueError("Passive synchronization requires an approved URL and a configured local ZAP instance.")
    if findings is None:
        findings = item["findings"]
    status = {"state": "waiting", "polls": 0, "successful_polls": 0,
              "limitation": "The message count covers the ZAP URL subtree. Only exact-path passive alerts are retained."}
    item["zap_sync"] = status
    for poll in range(passive_zap.POLL_COUNT):
        await job.checkpoint()
        approval.require(target)
        progress = progress_start + (poll + 1) * (progress_end - progress_start) // passive_zap.POLL_COUNT
        try:
            observed, snapshot = await passive_zap.existing_alerts(settings, approval, target)
            telemetry = await passive_zap.telemetry(settings, approval, target)
        except passive_zap.ZapUnavailable as error:
            status.update(state="unavailable", polls=poll + 1, error=str(error))
            job.publish("Local ZAP API unavailable for this polling attempt.", "WARNING", progress=progress)
        else:
            await job.checkpoint()
            approval.require(target)
            synced = now()
            added = passive_zap.merge(findings, observed, item["id"], synced)
            status.update(snapshot, **telemetry, synced=synced, unique=len(findings), new=added,
                          polls=poll + 1, successful_polls=status["successful_polls"] + 1)
            status.pop("error", None)
            status["limitation"] = "The message count covers the ZAP URL subtree. Only exact-path passive alerts are retained."
            if status["traffic"] == 0 and not findings:
                stage = "Insufficient traffic for passive assessment."
                status["state"] = "insufficient-traffic"
            elif status["pending"]:
                stage = "Saved passive observations synchronized. ZAP is still processing traffic."
                status["state"] = "processing"
            else:
                stage = "Saved passive observations synchronized."
                status["state"] = "synchronized"
            job.publish(stage, progress=progress)
        if poll + 1 < passive_zap.POLL_COUNT:
            await asyncio.sleep(passive_zap.POLL_INTERVAL)
    if status["state"] == "unavailable":
        raise ValueError("Local ZAP was unavailable at the end of synchronization. Earlier saved evidence is retained.")
    if status["state"] == "insufficient-traffic":
        item["errors"].append("Insufficient traffic for passive assessment.")
    if status.get("pending") or status.get("limit_reached"):
        item["errors"].append("The synchronization window ended with a pending queue or a full alert page.")
