"""Persist assessment verification from the first job event without capturing secrets."""
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit


DIRECT = {"quick", "comprehensive", "private"}
PROVENANCE = {"quick": "cyberguard-http", "comprehensive": "cyberguard-http", "private": "cyberguard-http",
              "demo": "controlled-synthetic", "capture": "manually-supplied", "zap-passive": "existing-recording"}


def begin(item):
    from .zap_runtime import inventory

    installed = inventory()
    profile = item["profile"]
    target = urlsplit(item["target"]) if profile in DIRECT | {"zap-passive", "demo"} else None
    origin = (urlunsplit((target.scheme, target.netloc, "", "", ""))
              if target and target.scheme in {"http", "https"} and target.username is None else None)
    item["verification"] = {
        "assessment_id": item["id"], "approved_origin": origin if profile != "demo" else None,
        "started_at": item["created"], "zap_installation": bool(installed["installed"]),
        "zap_installed_version": installed["installed_version"],
        "provenance": PROVENANCE.get(profile, "imported-report" if profile == "artifact" else
                                    "manually-supplied" if item.get("artifact") else "unknown"),
    }


def snapshot(item):
    from .zap_exchange import media_type

    base = item["verification"]
    profile = item["profile"]
    responses = item.get("responses", [])
    findings = item.get("findings", [])
    unified = item.get("unified", {})
    sync = item.get("zap_sync", {})
    running = item["status"] in {"Running", "Paused"}
    native = sum(
        row.get("source_tool") != "OWASP ZAP" and row.get("source_kind") != "existing-passive-alert"
        for row in findings
    ) if profile in DIRECT else 0
    outcome = sync.get("state", "pending" if running and profile in DIRECT | {"zap-passive"} else "not-tested")
    zap_count = sync.get("unique", 0) if outcome == "analyzed" or profile == "zap-passive" else 0
    last = responses[-1] if responses else {}
    phases = {
        "completed_at": item.get("finished"),
        "native_status": unified.get("configuration", "reviewed" if responses and profile in DIRECT else
                                     "pending" if running and profile in DIRECT else
                                     "unavailable" if profile in DIRECT else "not-tested"),
        "requests": item.get("requests", 0), "response_count": len(responses),
        "content_type": media_type(last.get("headers", {}).get("content-type", "")),
        "sanitized_evidence": bool(responses) or bool(findings) or bool(item.get("artifact")),
        "redirects": [row["redirect_kind"] for row in responses if row.get("redirect_kind")],
        "zap_connection": sync.get("connection", "connected" if sync.get("version") else
                                   "unavailable" if outcome == "unavailable" else
                                   "pending" if running and profile in DIRECT | {"zap-passive"} else "not-tested"),
        "evidence_eligibility": unified.get("eligibility", "pending" if running and profile in DIRECT else "not-tested"),
        "rejection_reason": unified.get("rejection_reason"),
        "evidence_representation": unified.get("representation"),
        "zap_status": outcome,
        "zap_error": sync.get("connection_error") or sync.get("error") or (
            sync.get("limitation") if outcome in {"analysis-failed", "unavailable"} else None),
        "processed_observations": sync.get("traffic") if outcome == "analyzed" else None,
        "zap_findings": zap_count,
        "engine_alert_count": sync.get("engine_alert_count") if outcome == "analyzed" else None,
        "native_findings": native,
        "manual_status": ("No manual browsing required" if profile in DIRECT and responses and
                          item.get("requests", 0) > 0 and (unified or not sync)
                          else "Not independently verified"),
        "additional_user_traffic": (False if profile in DIRECT and responses and item.get("requests", 0) > 0 and
                                    (unified or not sync) else None),
        "ai_status": item.get("impact_snapshot", {}).get("status_label", "Pending" if running and unified else "Not run"),
        "pdf_status": unified.get("pdf", "not-requested"),
        "pdf_generated_at": unified.get("pdf_generated_at"),
        "report_location": "/api/jobs/" + item["id"] + "/prepared-pdf" if unified.get("pdf") == "ready" else None,
    }
    return {**base, **phases}


def finish_interrupted(item):
    if "verification" in item:
        item["finished"] = datetime.now(timezone.utc).isoformat()
        if item.get("unified", {}).get("pdf") == "pending":
            item["unified"]["pdf"] = "not-generated"
