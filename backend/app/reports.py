import csv
import html
import io
import json
from datetime import datetime
from collections import Counter

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer


from .artifact_exports import cyclonedx, sarif
from .coverage import coverage
from .verification import snapshot as verification_snapshot
from .finding_workflow import overdue
from .finding_guidance import review_context


def lines(job):
    yield "CyberGuard AI | Security Evidence Report"
    artifact = job.get("artifact")
    profile = job["profile"]
    yield {"demo": "DEMONSTRATION FIXTURE", "private": "PRIVATE CONFIGURATION REVIEW",
           "capture": "IMPORTED RESPONSE REVIEW", "zap-passive": "LOCAL ZAP PASSIVE OBSERVATIONS"}.get(profile, artifact["engine"]["name"] if artifact else "PUBLIC CONFIGURATION REVIEW")
    yield f'Target: {job["target"]}'
    yield f'Created: {job["created"]} | Status: {job["status"]}'
    if profile == "zap-passive" or job.get("unified"):
        if job.get("finished"):
            try:
                duration = datetime.fromisoformat(job["finished"]) - datetime.fromisoformat(job["created"])
            except (TypeError, ValueError):
                duration = None
            if duration is not None:
                yield f'Duration: {max(0, duration.total_seconds()):.1f} seconds'
        yield f'Project: {job["project"]}'
        sync = job.get("zap_sync", {})
        yield f'ZAP synchronization: {sync.get("state", "not started")} | Last successful read: {sync.get("synced", "unavailable")}'
        traffic = sync.get("traffic")
        yield f'ZAP URL-subtree messages: {traffic if traffic is not None else "unavailable"}'
        yield f'ZAP observations: {sync.get("unique", 0)} retained. Source alerts require independent verification.'
    if job.get("unified"):
        yield "Executive summary"
        yield f'Configuration source: {job["unified"]["configuration"]}. Recorded observations: {len(job["findings"])}.'
        yield "Coverage is limited to this assessment's captured evidence. Untested checks remain unverified."
        if sync.get("connection"):
            yield f'ZAP connection: {sync["connection"]}' + (f' | Version: {sync["version"]}' if sync.get("version") else "")
        if sync.get("connection_error"):
            yield f'ZAP connection limitation: {sync["connection_error"]}'
        if sync.get("limitation"):
            yield f'ZAP evidence limitation: {sync["limitation"]}'
        for area in job["unified"].get("coverage", []):
            yield f'{area["name"]} | {area["state"]} | {area["detail"]}'
        if profile == "demo":
            yield "Synthetic demonstration. No live website or ZAP session was contacted."
    yield f'Methodology: {job["profile"]} profile; {job["requests"]} HTTP requests recorded.'
    scope = {
        "demo": "Local demonstration fixture.",
        "zap-passive": "Existing passive alerts for the approved URL path. Zero target requests by CyberGuard.",
        "private": "One registered private URL, with no redirects followed.",
        "capture": "Imported response headers and cookie flags across captured paths. Zero target requests.",
    }.get(profile, "Selected public resource and bounded same-host redirects.")
    if artifact:
        yield "Scope: operator-authorized offline artifact review."
        yield f'Engine: {artifact["engine"]["name"]} {artifact["engine"]["version"]}'
        yield f'Artifact SHA-256: {artifact["sha256"]}'
        for key, value in artifact["inventory"].items():
            summary = f"{len(value)} records" if isinstance(value, list) else value
            yield f"Inventory {key.replace('_', ' ')}: {summary}"
    elif job.get("local_lab"):
        yield "Scope: one registered loopback laboratory origin. No redirects followed."
    else:
        yield f"Scope: {scope}"
    yield "Observations describe sampled configuration. Application exploitability and complete security coverage are outside the methodology."
    counts = Counter(item["severity"] for item in job["findings"])
    if job.get("verification"):
        check = verification_snapshot(job)
        yield "Processing verification summary"
        yield f'Assessment ID: {check["assessment_id"]}'
        yield f'Native observations: {check["native_findings"]} | Genuine ZAP observations retained: {check["zap_findings"]}'
        yield f'Evidence source: {check["provenance"]} | Compatibility: {check["evidence_eligibility"]}'
        yield f'Native HTTP: {check["native_status"]} | ZAP connection: {check["zap_connection"]} | ZAP analysis: {check["zap_status"]}'
        if check["processed_observations"] is not None:
            yield f'Current responses processed by ZAP: {check["processed_observations"]}'
            if check["engine_alert_count"] is not None:
                yield f'ZAP source alerts before the supported-rule filter: {check["engine_alert_count"]}'
        if check["rejection_reason"]:
            yield f'Evidence eligibility limitation: {check["rejection_reason"]}'
        if check["zap_error"]:
            yield f'ZAP processing limitation: {check["zap_error"]}'
        yield check["manual_status"]
    yield "Severity distribution: " + (", ".join(f"{key}: {value}" for key, value in counts.items()) or "No recorded observations")
    if not artifact:
        yield "ASVS 5.0.0 sample coverage:"
        for item in coverage(job)["controls"]:
            verification = item["verification"]
            yield f'{item["id"]} | {verification["state"]} | {item["title"]}'
            yield f'Expected: {verification["expected"]}'
            for detail in verification["observations"]:
                yield f'Observed: {detail["observed"]} | Evidence: {detail["evidence_ref"] or "unavailable"}'
            yield f'Control remediation: {verification["remediation"]}'
            yield f'Coverage limitation: {item["limitation"]}'
    for i, response in enumerate(job["responses"]):
        for key, row in response.get("live_policy_checks", {}).items():
            yield f'Saved response policy {key} | {row["state"]} | Evidence: /responses/{i}/live_policy_checks/{key}'
            yield f'Observed: {row["observed"]} | Recommendation: {row["remediation"]}'
    for error in job["errors"]:
        yield f"Assessment limitation: {error}"
    for item in sorted(job["findings"], key=lambda finding: ("Critical", "High", "Medium", "Low", "Info").index(finding["severity"])):
        yield f'{item["severity"]} | {item["title"]} | {item["status"]}'
        yield f'Resource: {item["resource"]}'
        yield f'Evidence: {item["evidence"]}'
        for observation in item.get("observations", []):
            recorded = observation.get("observed_at", observation.get("last_synced", "unavailable"))
            yield f'Source: {observation["source_tool"]} | Recorded or synchronized: {recorded}'
            yield f'Source evidence: {observation["evidence"]}'
            if observation.get("source_alert_ids"):
                ids = ", ".join(observation["source_alert_ids"])
                yield f'Alert IDs: {ids} | Risk: {observation["source_reported_risk"]} | Confidence: {observation["source_confidence"]}'
            if observation.get("source_exchange_sha256"):
                yield f'Current exchange SHA-256: {observation["source_exchange_sha256"]}'
        for reference in item.get("historical_references", []):
            yield f'Historical evidence (requires fresh verification): {reference["assessment_id"]} / {reference["finding_id"]} | {reference["recorded_at"]}'
        if item.get("expected_configuration"):
            yield f'Expected configuration: {item["expected_configuration"]}'
        if item.get("response_ref"):
            yield f'Saved response: {item["response_ref"]}'
        if item.get("source_reported_risk"):
            yield f'Source-reported risk: {item["source_reported_risk"]}'
        if item.get("source_confidence"):
            yield f'Source-reported confidence: {item["source_confidence"]}'
        if item.get("source_locator"):
            yield f'Source report locator: {item["source_locator"]}'
        if item.get("evidence_id"):
            yield f'Evidence ID: {item["evidence_id"]}'
        yield f'Remediation: {item["remediation"]}'
        context = review_context(job, item)
        yield f'Review priority: {context["priority"]} | {context["rationale"]}'
        task = item.get("remediation_task")
        if task:
            deadline = " (overdue)" if overdue(task) else ""
            yield f'Remediation task: {task["state"]} | {task["owner"]} | Due {task["due"]}{deadline}'
            for change in task["history"]:
                if change["action"] == "Retest reviewed":
                    evidence = change["evidence"]
                    yield f'Retest {change["retest_id"]} | {change["time"]} | {change["result"]}'
                    if "retest_pointer" in evidence:
                        yield f'Retest evidence: {evidence["retest_pointer"]}'
                    if evidence.get("limitation"):
                        yield evidence["limitation"]
                    if evidence.get("reason"):
                        yield evidence["reason"]
        duplicate = item.get("duplicate_review")
        if duplicate and duplicate["primary_id"]:
            yield f'Local duplicate link: {duplicate["primary_id"]}'
        yield "References: " + ", ".join(item["references"])
    for review in job.get("lab_reviews", []):
        yield f'Local operator review: {review["decision"]} | {review["time"]}'
        yield f'Baseline assessment: {review["baseline"]}'
        yield f'Review note: {review["note"]}'
    for turn in job["conversation"]:
        if turn["intent"] == "fix":
            yield f'{turn["source"]} remediation for {turn["finding"]}: {turn["answer"]}'


def csv_value(value):
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")) else value


def executive_lines(job):
    yield "CyberGuard AI | Executive Security Summary"
    yield f'Assessment ID: {job["id"]}'
    technical = list(lines(job))
    # Share the exact source label, scope, severity and limitations of the technical report.
    yield from (value for value in technical[1:] if value.startswith(
        ("Target:", "Created:", "Methodology:", "Scope:", "Severity distribution:", "Assessment limitation:",
         "Project:", "ZAP synchronization:", "ZAP URL-subtree messages:", "ZAP observations:")))
    yield f"Source: {technical[1]}"
    if not job.get("artifact"):
        states = Counter(item["verification"]["state"] for item in coverage(job)["controls"])
        yield "Sample control results: " + ", ".join(f"{key}: {value}" for key, value in sorted(states.items()))
    states = Counter(item["status"] for item in job["findings"])
    yield "Review status: " + (", ".join(f"{key}: {value}" for key, value in sorted(states.items())) or "No recorded observations")
    yield "Review status records an operator decision. Absence from a later sample cannot establish remediation."
    tasks = [item["remediation_task"] for item in job["findings"] if item.get("remediation_task")]
    if tasks:
        yield f"Finding remediation tasks: {len(tasks)} assigned | {sum(overdue(task) for task in tasks)} overdue"
        yield "Use the technical report for supporting evidence and individual remediation guidance."


def impact_lines(advisory, findings, *, executive):
    yield "AI Predicted Impact | Advisory"
    yield advisory["limitation"]
    yield advisory["status_label"]
    suggestions = advisory["findings"]
    if executive:
        counts = Counter(item["category"] or item["status_label"] for item in suggestions.values())
        yield from (f"{key}: {value}" for key, value in sorted(counts.items()))
        model = next((item["model_id"] for item in suggestions.values() if item["model_id"]), None)
        if model:
            yield f"Impact model: {model}"
        return
    for finding in findings:
        item = suggestions.get(finding["id"])
        if item is None:
            continue
        status = item["status_label"]
        category = item["category"]
        model = item["model_id"]
        classification = f"{category} | {status}" if category else status
        yield (f'{finding["title"]} [{finding["id"]}] | {classification}'
               + (f" | {model}" if model else ""))


def render(job, format, *, executive=False, impact_advisory=None, include_verification=False):
    if format == "sarif":
        return json.dumps(sarif(job), indent=2).encode(), "application/sarif+json"
    if format == "cyclonedx":
        return json.dumps(cyclonedx(job), indent=2).encode(), "application/vnd.cyclonedx+json"
    if format == "json":
        payload = dict(job)
        if include_verification:
            payload["control_verification"] = coverage(job)
            payload["review_guidance"] = {item["id"]: review_context(job, item) for item in job["findings"]}
        if impact_advisory is not None:
            payload["ai_impact"] = impact_advisory
        return json.dumps(payload, indent=2).encode(), "application/json"
    if format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        fields = ("title", "severity", "resource", "status", "confidence", "evidence", "remediation")
        if job["profile"] == "zap-passive":
            fields += ("source_tool", "source_locator", "source_reported_risk", "source_confidence", "first_synced")
        current_zap = job.get("zap_sync", {}).get("state") == "analyzed"
        writer.writerow(("profile", "target", "assessment_status", *fields,
                         *(("current_zap_observations",) if current_zap else ())))
        for item in job["findings"] or [{}]:
            values = [item.get(key, "") for key in fields]
            if current_zap:
                sources = [row for row in item.get("observations", []) if row.get("source_exchange_sha256")]
                values.append(json.dumps(sources) if sources else "")
            writer.writerow([csv_value(value) for value in (job["profile"], job["target"], job["status"], *values)])
        return output.getvalue().encode("utf-8-sig"), "text/csv"
    content = list(executive_lines(job) if executive else lines(job))
    if impact_advisory is not None:
        content.extend(impact_lines(impact_advisory, job["findings"], executive=executive))
    if format == "html":
        sections = "".join("<p>" + html.escape(value) + "</p>" for value in content[1:])
        body = '<!doctype html><meta charset="utf-8"><title>CyberGuard AI report</title><style>body{font:16px system-ui;max-width:850px;margin:3rem auto;padding:0 2rem;background:#04070a;color:#def4fc}h1{color:#00f0ff}p{line-height:1.5;overflow-wrap:anywhere}</style><h1>' + html.escape(content[0]) + "</h1>" + sections
        return body.encode(), "text/html"
    output = io.BytesIO()
    styles = getSampleStyleSheet()
    accent = colors.HexColor("#0E4F5C")
    styles["Title"].textColor = accent
    styles["Heading2"].textColor = accent
    styles["Heading2"].keepWithNext = True
    styles["BodyText"].leading = 14
    styles["BodyText"].splitLongWords = True
    paragraphs = [Paragraph(html.escape(content[0]), styles["Title"])]
    if not executive:
        paragraphs.extend([
            Spacer(1, 32),
            Paragraph(html.escape(f'Assessment ID: {job["id"]}'), styles["BodyText"]),
            Paragraph(html.escape(f'Target: {job["target"]}'), styles["BodyText"]),
            Paragraph(html.escape(f'Project: {job["project"]}'), styles["BodyText"]),
            Paragraph(html.escape(f'Created: {job["created"]} | Status: {job["status"]}'), styles["BodyText"]),
            Paragraph(html.escape(f'Recorded findings: {len(job["findings"])}'), styles["BodyText"]),
            PageBreak(),
        ])
    headings = {"Executive summary", "Processing verification summary", "ASVS 5.0.0 sample coverage:",
                "AI Predicted Impact | Advisory"}
    severity_levels = {"Critical", "High", "Medium", "Low", "Info"}
    for row in content[1:]:
        is_heading = row in headings or row.partition(" | ")[0] in severity_levels and " | " in row
        paragraphs.append(Paragraph(html.escape(row), styles["Heading2" if is_heading else "BodyText"]))

    def footer(canvas, document):
        canvas.saveState()
        canvas.setFillColor(accent)
        canvas.setFont("Helvetica", 9)
        canvas.drawString(document.leftMargin, 34, "CyberGuard AI")
        canvas.drawRightString(document.pagesize[0] - document.rightMargin, 34, f"Page {document.page}")
        canvas.restoreState()

    SimpleDocTemplate(output, title=content[0], author="CyberGuard AI").build(
        paragraphs, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue(), "application/pdf"
