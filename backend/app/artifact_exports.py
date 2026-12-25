"""Structured, offline exports for assessment observations and npm inventory."""
from urllib.parse import quote

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"


def sarif(job):
    rules = {}
    results = []
    for finding in job["findings"]:
        rule = finding.get("rule", finding["id"])
        rules.setdefault(rule, {"id": rule, "shortDescription": {"text": finding["title"]}})
        results.append({
            "ruleId": rule,
            "level": {"Critical": "error", "High": "error", "Medium": "warning"}.get(finding["severity"], "note"),
            "kind": "informational",
            "message": {"text": finding["evidence"]},
            "partialFingerprints": {"cyberguardFindingId": finding["id"]},
            "properties": {
                "resource": finding["resource"], "reviewStatus": finding["status"],
                "confidence": finding["confidence"], "evidenceId": finding.get("evidence_id"),
                **({"sourceLocator": finding["source_locator"]} if finding.get("source_locator") else {}),
                **({"sourceObservations": finding["observations"]}
                   if any(row.get("source_exchange_sha256") for row in finding.get("observations", [])) else {}),
                **({"sourceTool": finding["source_tool"], "sourceAlertIds": finding["source_alert_ids"],
                    "sourceConfidence": finding["source_confidence"], "observedAtSync": finding.get("first_synced")}
                   if finding.get("source_kind") == "existing-passive-alert" and finding.get("source_alert_ids") else {}),
            },
        })
    return {"version": "2.1.0", "$schema": SARIF_SCHEMA, "runs": [{
        "tool": {"driver": {"name": "CyberGuard AI", "version": "4.0.0", "rules": list(rules.values())}},
        "results": results,
    }]}


def cyclonedx(job):
    components = []
    for item in job["artifact"]["inventory"]["components"]:
        reference = "pkg:npm/" + quote(item["name"], safe="/") + "@" + quote(item["version"], safe=".-")
        component = {
            "type": "library", "name": item["name"], "version": item["version"],
            "purl": reference, "bom-ref": reference,
            "properties": [
                {"name": "cyberguard:dependency:direct", "value": str(item["direct"]).lower()},
                {"name": "cyberguard:dependency:development-only", "value": str(item["development_only"]).lower()},
            ],
        }
        if item["license"]:
            component["licenses"] = [{"license": {"name": item["license"]}}]
        components.append(component)
    return {
        "$schema": "https://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": "urn:uuid:" + job["id"],
        "metadata": {"timestamp": job["created"], "component": {"type": "application", "name": job["target"]}},
        "components": components,
    }
