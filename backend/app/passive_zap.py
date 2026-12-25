"""Read bounded, pre-existing passive alerts from an optional trusted loopback ZAP API."""
import asyncio
import json
import os
from hashlib import sha256
import re
from urllib.parse import urlsplit, urlunsplit

import httpx

from . import zap_runtime
from .assessment import finding, normalize
from .live_approval import read_approvals, utc_now
from .windows_credentials import VaultError, WindowsVault

VERSION_PATH = "/JSON/core/view/version/"
ALERT_PATH = "/JSON/alert/view/alerts/"
MESSAGES_PATH = "/JSON/core/view/numberOfMessages/"
QUEUE_PATH = "/JSON/pscan/view/recordsToScan/"
ALLOWED_VIEWS = {VERSION_PATH, ALERT_PATH, MESSAGES_PATH, QUEUE_PATH}
MAX_ALERTS = 100
POLL_COUNT = 4
POLL_INTERVAL = 4
RULES = {
    "10011": ("Cookie Secure flag", "Review Secure on cookies that require encrypted transport."),
    "10010": ("Cookie HttpOnly flag", "Identify sensitive cookies and set HttpOnly where appropriate."),
    "10021": ("Content type sniffing protection", "Validate the saved response and set nosniff with the correct media type."),
    "10035": ("Strict transport security", "Verify HSTS policy and HTTPS readiness for the applicable scope."),
    "10038": ("Content Security Policy", "Validate the enforcement and directives of the site-specific CSP."),
    "10054": ("Cookie SameSite policy", "Verify the cookie's intended use and choose an appropriate SameSite value."),
}
MAX_BODY = 384_000
RISK = {"High": "High", "Medium": "Medium", "Low": "Low", "Informational": "Info"}
CONFIDENCE = {"High", "Medium", "Low", "Confirmed", "False Positive"}
VAULT_TARGET = "CyberGuardAI/LocalZAPAPIKey"
KEY = re.compile(r"[\x21-\x7e]{8,128}")
NUMBER = re.compile(r"[1-9][0-9]{0,8}")


class ZapUnavailable(ValueError):
    pass


def config():
    port = os.getenv("CYBERGUARD_ZAP_PORT")
    key = os.getenv("CYBERGUARD_ZAP_API_KEY")
    if not port and not key:
        error = zap_runtime.connection_error()
        if error:
            raise ZapUnavailable(error)
        return zap_runtime.settings()
    if not port or not re.fullmatch(r"[0-9]{1,5}", port) or not 1024 <= int(port) <= 65535:
        raise ZapUnavailable("Configure a trusted local ZAP port before syncing.")
    if not key and os.name == "nt":
        try:
            key = WindowsVault(VAULT_TARGET).read()
        except VaultError:
            raise ZapUnavailable("Local ZAP credentials could not be read from Windows Credential Manager.") from None
    if not key or not KEY.fullmatch(key):
        raise ZapUnavailable("Configure the trusted local ZAP API key in the backend environment.")
    return int(port), key


async def fetch(settings, path, params=None, *, client=None):
    if path not in ALLOWED_VIEWS:
        raise ZapUnavailable("Unsupported local ZAP view.")
    if client is None:
        async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=2) as connection:
            return await _fetch(settings, path, params, connection, 4)
    return await _fetch(settings, path, params, client, 12)


async def _fetch(settings, path, params, client, timeout):
    port, key = settings
    payload = bytearray()
    try:
        async with asyncio.timeout(timeout):
            async with client.stream("GET", f"http://127.0.0.1:{port}{path}", params=params,
                                     headers={"X-ZAP-API-Key": key, "Accept-Encoding": "identity"}) as response:
                response.raise_for_status()
                if response.headers.get("content-encoding", "identity").lower() != "identity":
                    raise ZapUnavailable("Local ZAP returned an unsupported encoded response.")
                async for part in response.aiter_raw():
                    if len(payload) + len(part) > MAX_BODY:
                        raise ZapUnavailable("Local ZAP response exceeded the saved-alert limit.")
                    payload.extend(part)
        result = json.loads(payload)
        if not isinstance(result, dict):
            raise ValueError()
    except ZapUnavailable:
        raise
    except (httpx.HTTPError, ValueError, TimeoutError, RecursionError):
        raise ZapUnavailable("The trusted local ZAP API could not supply usable data.") from None
    return result


async def health(settings, *, client=None):
    if settings is None:
        return {"state": "disabled"}
    options = {"client": client} if client is not None else {}
    version = (await fetch(settings, VERSION_PATH, **options)).get("version")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9][A-Za-z0-9.+-]{0,39}", version):
        raise ZapUnavailable("Local ZAP did not report a usable version.")
    return {"state": "connected", "version": version}


def safe_finding(row, approval, target, *, exact_exchange=False):
    if not isinstance(row, dict) or str(row.get("sourceid")) != "3":
        return None
    url = row.get("url")
    plugin = str(row.get("pluginId", row.get("pluginid", "")))
    alert_id = str(row.get("id", ""))
    if not isinstance(url, str) or len(url) > 2048 or not NUMBER.fullmatch(plugin) or not re.fullmatch(r"[0-9]{1,9}", alert_id):
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in {"https", "http"} or parsed.username is not None:
            return None
        if exact_exchange:
            if url != target:
                return None
            canonical = target
        else:
            canonical = normalize(urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", "")))
            approval.require(canonical)
    except (ValueError, PermissionError):
        return None
    if canonical != target:
        return None
    risk, certainty = row.get("risk"), row.get("confidence")
    level = RISK.get(risk, "Info") if isinstance(risk, str) else "Info"
    cwe = str(row.get("cweid", ""))
    title, recommendation = RULES.get(plugin, (
        f"ZAP passive observation {plugin}", "Confirm the scoped source observation before remediation."))
    alert_ref = row.get("alertRef")
    rule_id = alert_ref if isinstance(alert_ref, str) and re.fullmatch(r"[0-9]{1,9}(?:-[0-9]{1,5})?", alert_ref) else plugin
    item = finding("zap-passive-" + rule_id, title, level,
                   "Imported evidence", canonical, f"Trusted local ZAP recorded passive alert {alert_id} for this URL path.",
                   recommendation,
                   f"CWE-{cwe}" if NUMBER.fullmatch(cwe) else None)
    item.update(source_tool="OWASP ZAP", source_locator=f"alert/{alert_id}", confidence="Unverified",
                description=f"Unverified passive observation about {title.lower()}. {recommendation}",
                method="Read-only passive alert synchronization", source_alert_ids=[alert_id],
                source_reported_risk=risk if isinstance(risk, str) and risk in RISK else "Unavailable",
                source_confidence=certainty if isinstance(certainty, str) and certainty in CONFIDENCE else "Unavailable",
                source_kind="existing-passive-alert")
    return item


def require_project_scope(approval, target):
    approval.require(target)
    path = urlsplit(target).path
    current_time = utc_now()
    for other in read_approvals().values():
        if (other.project != approval.project and other.origin == approval.origin
                and path in other.paths and other.expiry > current_time):
            raise PermissionError("This URL is assigned to multiple projects. Use a unique ZAP project scope.")


async def existing_alerts(settings, approval, target):
    require_project_scope(approval, target)
    status = await health(settings)
    approval.require(target)
    page = await fetch(settings, ALERT_PATH, {"baseurl": target, "start": 0, "count": MAX_ALERTS})
    approval.require(target)
    rows = page.get("alerts")
    if not isinstance(rows, list) or len(rows) > MAX_ALERTS:
        raise ZapUnavailable("Local ZAP returned an invalid or oversized saved-alert page.")
    items = {}
    for row in rows:
        item = safe_finding(row, approval, target)
        if item:
            if item["id"] in items:
                ids = items[item["id"]]["source_alert_ids"]
                if item["source_alert_ids"][0] not in ids:
                    ids.extend(item["source_alert_ids"])
            else:
                items[item["id"]] = item
    return list(items.values()), {**status, "received": len(rows), "unique": len(items),
                                  "limit_reached": len(rows) == MAX_ALERTS,
                                  "limitation": "An empty saved alert list does not establish traffic, coverage or safety."}


def read_count(payload, field):
    value = str(payload.get(field))
    return int(value) if re.fullmatch(r"[0-9]{1,10}", value) else None


async def telemetry(settings, approval, target):
    approval.require(target)
    result = await telemetry_for_exchange(settings, target)
    approval.require(target)
    return result


async def telemetry_for_exchange(settings, target):
    messages, pending = await asyncio.gather(
        fetch(settings, MESSAGES_PATH, {"baseurl": target}), fetch(settings, QUEUE_PATH)
    )
    return {"traffic": read_count(messages, "numberOfMessages"),
            "pending": read_count(pending, "recordsToScan")}


def merge(findings, observed, job_id, at):
    index = {item["id"]: item for item in findings}
    new = 0
    for item in observed:
        previous = index.get(item["id"])
        if previous is None:
            item.update(first_synced=at, last_synced=at, assessment_id=job_id,
                        evidence_id=sha256(f"{job_id}:{item['id']}".encode()).hexdigest()[:24])
            findings.append(item)
            index[item["id"]] = item
            new += 1
        else:
            previous["source_alert_ids"] = sorted(set(previous["source_alert_ids"] + item["source_alert_ids"]))
            previous["last_synced"] = at
    return new


def main():
    import argparse
    import getpass
    import sys

    parser = argparse.ArgumentParser(description="Store a local ZAP API key in Windows Credential Manager.")
    parser.add_argument("--configure", action="store_true", required=True)
    parser.parse_args()
    if os.name != "nt" or not sys.stdin.isatty():
        parser.exit(2, "Use an interactive Windows terminal.\n")
    key = getpass.getpass("Trusted local ZAP API key: ")
    if not KEY.fullmatch(key):
        parser.exit(2, "The API key is missing or invalid.\n")
    try:
        WindowsVault(VAULT_TARGET).save(key)
    except VaultError:
        parser.exit(2, "Windows Credential Manager could not save the key.\n")
    print("Local ZAP key saved in Windows Credential Manager.")


if __name__ == "__main__":
    main()
