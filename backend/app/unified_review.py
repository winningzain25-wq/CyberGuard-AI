"""Orchestrate approved configuration review, saved passive evidence and offline reporting."""
import asyncio
from copy import deepcopy
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

from . import passive_zap, reports, store, zap_exchange, zap_runtime
from .jobs import demo, network_review, now
from .live_approval import Approval
from .ml import impact

# Only alert variants with the same meaning as a direct check can be correlated.
EQUIVALENT = {"zap-passive-10035-1": "hsts", "zap-passive-10038-1": "csp", "zap-passive-10021": "mime",
              "zap-passive-10010": "cookie-httponly", "zap-passive-10011": "cookie-secure",
              "zap-passive-10054-1": "cookie-samesite"}


def source(item):
    fields = ("source_tool", "evidence", "observed_at", "response_ref", "source_locator",
              "source_alert_ids", "source_reported_risk", "source_confidence", "evidence_id", "last_synced",
              "source_exchange_sha256", "evidence_representation")
    return {key: item[key] for key in fields if key in item}


def correlate(item, passive, *, synthetic):
    direct_name = "Synthetic HTTP fixture" if synthetic else "CyberGuard HTTP configuration review"
    passive_name = "Synthetic ZAP-format fixture" if synthetic else "OWASP ZAP"
    check_time = now()
    responses = {f"/responses/{index}": response for index, response in enumerate(item["responses"])}
    for row in item["findings"]:
        saved = responses.get(row.get("response_ref"), {})
        row.update(source_tool=direct_name, observed_at=saved.get("collected_at", check_time))
        row.setdefault("description", row["evidence"])
        row["observations"] = [source(row)]
    direct = {(row["rule"], row["resource"]): row for row in item["findings"]}
    for row in passive:
        row["source_tool"] = passive_name
        row["observations"] = [source(row)]
        match = direct.get((EQUIVALENT.get(row["rule"]), row["resource"]))
        if match is not None:
            match["observations"].extend(row["observations"])
        else:
            item["findings"].append(row)


def link_history(item):
    indexed = {row["id"]: row for row in item["findings"]}
    for baseline in store.previous_evidence(item):
        if baseline.get("local_lab"):
            continue
        for previous in baseline["findings"]:
            row = indexed.get(previous["id"])
            if row and row["resource"] == previous["resource"]:
                row.setdefault("historical_references", []).append({
                    "assessment_id": baseline["id"], "finding_id": previous["id"],
                    "recorded_at": previous.get("observed_at") or previous.get("first_synced") or baseline["created"],
                })


def fixture_passive(item):
    target = item["target"]
    approval = Approval(item["project"], "https://training.example", frozenset({"/"}),
                        datetime(2099, 1, 1, tzinfo=timezone.utc), "public", None)
    rows = [
        {"sourceid": "3", "id": "1", "pluginId": "10035", "alertRef": "10035-1",
         "url": target, "risk": "Low", "confidence": "Medium", "cweid": "319"},
        {"sourceid": "3", "id": "2", "pluginId": "10021", "alertRef": "10021",
         "url": target, "risk": "Low", "confidence": "Medium", "cweid": "693"},
    ]
    observed = [passive_zap.safe_finding(row, approval, target) for row in rows]
    findings = []
    synced = now()
    passive_zap.merge(findings, [row for row in observed if row], item["id"], synced)
    item["zap_sync"] = {"state": "synthetic", "received": len(rows), "unique": len(findings),
                        "synced": synced, "limitation": "Predefined fixture alerts. Real ZAP traffic was not inspected."}
    return findings


async def assess_zap_evidence(job):
    item = job.item
    path = urlsplit(item["target"]).path.rstrip("/") or "/"
    if any(prefix == "/" or path == prefix or path.startswith(prefix + "/") for prefix in item["exclusions"]):
        return {"state": "not-tested", "limitation": "Excluded by the assessment path scope."}

    # The HTTP analyzer retains policy summaries, not importable HTTP exchanges.
    # A matching path in a separate ZAP session does not identify the captured response.
    connection = {}
    try:
        connection = await passive_zap.health(passive_zap.config())
    except passive_zap.ZapUnavailable as error:
        connection = {"state": "unavailable", "limitation": str(error)}
    result = {"connection": connection["state"]}
    if connection.get("version"):
        result["version"] = connection["version"]
    if connection.get("limitation"):
        result["connection_error"] = connection["limitation"]
    if not item["responses"]:
        return {**result, "state": "insufficient-evidence",
                "limitation": "No HTTP response was captured for this assessment."}
    return {**result, "state": "unsupported",
            "limitation": "CyberGuard retains sanitized HTTP summaries. ZAP requires a recorded HTTP exchange for offline import. "
                          "No ZAP alerts were attributed to this assessment."}


def passive_coverage(item):
    findings = item["findings"]
    mixed = any(row["rule"] == "mixed" for row in findings)
    return [
        {"name": "HTTP headers, cookies and transport", "state": item["unified"]["configuration"],
         "detail": "See saved response checks and certificate metadata for individual outcomes."},
        {"name": "Mixed content", "state": "observed" if mixed else "not established",
         "detail": "Native review can report explicit HTTP references in sampled HTTPS markup. It does not execute a browser."},
        {"name": "Sensitive information, application errors and session information", "state": "not tested",
         "detail": "Saved summaries omit raw bodies and cookie values. These disclosure checks require eligible evidence."},
    ]


async def run_unified(job):
    item = job.item
    state = item["unified"]
    synthetic = item["profile"] == "demo"
    captured = {}

    def capture(*parts):
        captured[parts[0]] = zap_exchange.prepare_exchange(*parts)

    state["eligibility"] = "pending"

    await job.checkpoint()
    if synthetic:
        findings, evidence = demo(job)
        item["findings"].extend(findings)
        item["responses"].append(evidence)
        state["configuration"] = "synthetic"
    else:
        try:
            record = capture if zap_runtime.settings() or item.get("local_lab") else None
            await network_review(job, with_zap=False, captured=record)
        except (OSError, ValueError, TimeoutError) as error:
            item["errors"].append(str(error) if isinstance(error, (ValueError, PermissionError))
                                  else "The approved endpoint did not return a usable response.")
        state["configuration"] = "reviewed" if item["responses"] else (
            "transport-failure" if item.get("transport_failure") else "unavailable")
    job.publish("Configuration stage finished", progress=35)
    await job.checkpoint()

    passive = []
    if synthetic:
        passive = fixture_passive(item)
    else:
        last = item["responses"][-1] if item["responses"] else None
        exchange, rejection = captured.get(last["url"], (None, None)) if last else (None, None)
        state["eligibility"] = ("eligible" if exchange else "unsupported" if rejection else
                                "insufficient-evidence" if not last else "not-evaluated")
        state["rejection_reason"] = rejection or (
            "A complete captured response was not available for eligibility checks." if last and not exchange else None)
        if exchange and zap_runtime.settings():
            state["representation"] = exchange.representation
            item["zap_sync"] = {"state": "processing", "connection": "pending",
                                "limitation": "The isolated ZAP worker is processing current evidence."}
            job.publish("Analyzing the current recorded exchange in an isolated ZAP session", progress=50)
            try:
                if job.approval:
                    job.approval.require(exchange.resource)
                observed, telemetry = await zap_exchange.analyze(exchange, f"/responses/{len(item['responses']) - 1}")
                if job.approval:
                    job.approval.require(exchange.resource)
                synced = now()
                passive_zap.merge(passive, observed, item["id"], synced)
                item["zap_sync"] = {**telemetry, "connection": "connected", "state": "analyzed",
                                    "synced": synced, "unique": len(passive),
                                    "limitation": ("Current response only. ZAP coverage is limited to selected "
                                                   "header and cookie-attribute rules. Body-dependent checks are untested.")}
            except (OSError, TimeoutError, httpx.HTTPError, ValueError) as error:
                if isinstance(error, passive_zap.ZapUnavailable):
                    reason = str(error)
                elif isinstance(error, TimeoutError):
                    reason = "The isolated ZAP analysis reached its time limit."
                elif isinstance(error, PermissionError):
                    reason = "Website authorization changed before passive analysis finished."
                else:
                    reason = "The isolated ZAP analysis was unavailable."
                connection = await assess_zap_evidence(job)
                item["zap_sync"] = {**connection, "state": "analysis-failed", "limitation": reason}
                item["errors"].append(reason)
        else:
            item["zap_sync"] = await assess_zap_evidence(job)
            if rejection and item["zap_sync"]["state"] == "unsupported":
                item["zap_sync"]["limitation"] = rejection
            if exchange and item["zap_sync"].get("connection") != "connected":
                item["zap_sync"]["state"] = "unavailable"
                item["zap_sync"]["limitation"] = "The current response is eligible, but managed local ZAP is unavailable."
            item["errors"].append(item["zap_sync"]["limitation"])
    correlate(item, passive, synthetic=synthetic)
    state["coverage"] = passive_coverage(item)
    if not synthetic and not item.get("local_lab"):
        link_history(item)

    await job.checkpoint()
    job.publish("Evidence sources combined", progress=70)
    item["impact_snapshot"] = await asyncio.to_thread(impact.assessment_predictions, deepcopy(item))
    await job.checkpoint()
    job.publish("Offline impact stage finished", progress=85)
    received_evidence = bool(item["responses"] or item["findings"])
    result = "Complete" if received_evidence else "Failed"
    finished = now()
    snapshot = deepcopy(item)
    snapshot.update(status=result, finished=finished)
    try:
        pdf = await asyncio.to_thread(reports.render, snapshot, "pdf", impact_advisory=snapshot["impact_snapshot"])
        if not pdf[0].startswith(b"%PDF-") or not pdf[0].rstrip().endswith(b"%%EOF"):
            raise ValueError("Incomplete report output.")
    except Exception:
        state["pdf"] = "unavailable"
        item["errors"].append("The automatic PDF could not be prepared. Saved evidence remains available.")
        job.publish("Assessment finished with a PDF error", "WARNING", status=result, progress=100, finished=finished)
        return
    await job.checkpoint()
    state["pdf"] = "ready"
    state["pdf_generated_at"] = now()
    stage = "Assessment complete" if result == "Complete" else "Assessment finished without usable evidence"
    job.publish(stage, "SUCCESS" if result == "Complete" else "WARNING", pdf=pdf[0],
                status=result, progress=100, finished=finished)
