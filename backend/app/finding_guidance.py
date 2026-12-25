"""Advisory correlations computed from saved evidence and current operator state."""

from .finding_workflow import overdue


def review_context(job, finding):
    tool = finding.get("source_tool")
    locator = finding.get("source_locator")
    method = finding["method"].split(" · ", 1)[0] if job["profile"] == "capture" else "GET"
    evidence = [
        f"/responses/{index}" for index, response in enumerate(job.get("responses", []))
        if response.get("url") == finding["resource"] and response.get("method") == method
    ]
    source = f"Imported {tool} evidence" if tool else "Saved configuration evidence" if evidence else "Finding record only"
    duplicate = finding.get("duplicate_review", {}).get("primary_id")
    task = finding.get("remediation_task")
    if finding["status"] == "False positive":
        priority = "Operator decision recorded"
        reason = "This observation is marked false positive by an operator."
    elif duplicate:
        priority = "Review with primary finding"
        reason = "An operator linked this record to a primary finding."
    elif task and task["state"] == "Verified":
        priority = "Verified in retest"
        reason = "A comparable saved sample provided affirmative evidence for the remediation."
    elif task and overdue(task):
        priority = "Overdue remediation"
        reason = "The assigned due date has passed and remediation is awaiting verification."
    elif tool or not evidence:
        priority = "Validate source evidence"
        reason = "Confirm the reported observation against the applicable asset and scope."
    elif finding["severity"] in {"Critical", "High"}:
        priority = "Review first"
        reason = "The saved observation has High or Critical severity and matching response evidence."
    else:
        priority = "Review in severity order"
        reason = "The saved response supports review of this observation at its recorded severity."
    rule = finding.get("rule")
    candidates = []
    if not tool and rule:
        candidates = [
            row["id"] for row in job["findings"]
            if row["id"] != finding["id"] and row.get("rule") == rule
            and row["resource"] == finding["resource"] and row["method"] == finding["method"]
            and not row.get("source_tool")
        ]
    return {"priority": priority, "rationale": reason, "source": source, "source_locator": locator,
            "evidence_refs": evidence, "duplicate_candidates": candidates, "confidence": finding["confidence"],
            "limitation": "Deterministic review guidance. Severity, confidence and operator decisions remain independent."}
