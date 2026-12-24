import csv
import html
import io
import json
from collections import Counter

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


from .artifact_exports import cyclonedx, sarif
from .coverage import coverage
from .finding_workflow import overdue
from .finding_guidance import review_context


def lines(job):
    yield "CyberGuard AI | Security Evidence Report"
    artifact = job.get("artifact")
    profile = job["profile"]
    yield {"demo": "DEMONSTRATION FIXTURE", "private": "PRIVATE CONFIGURATION REVIEW",
           "capture": "IMPORTED RESPONSE REVIEW"}.get(profile, artifact["engine"]["name"] if artifact else "PUBLIC CONFIGURATION REVIEW")
    yield f'Target: {job["target"]}'
    yield f'Created: {job["created"]} | Status: {job["status"]}'
    yield f'Methodology: {job["profile"]} profile; {job["requests"]} HTTP requests recorded.'
    scope = {
        "demo": "Local demonstration fixture.",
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
    for error in job["errors"]:
        yield f"Assessment limitation: {error}"
    for item in sorted(job["findings"], key=lambda finding: ("Critical", "High", "Medium", "Low", "Info").index(finding["severity"])):
        yield f'{item["severity"]} | {item["title"]} | {item["status"]}'
        yield f'Resource: {item["resource"]}'
        yield f'Evidence: {item["evidence"]}'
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
        ("Target:", "Created:", "Methodology:", "Scope:", "Severity distribution:", "Assessment limitation:")))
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
        category = item["category"] or item["status_label"]
        model = item["model_id"]
        yield (f'{finding["title"]} [{finding["id"]}] | {category} | {item["status_label"]}'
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
        writer.writerow(("profile", "target", "assessment_status", *fields))
        for item in job["findings"] or [{}]:
            writer.writerow([csv_value(value) for value in (job["profile"], job["target"], job["status"], *(item.get(key, "") for key in fields))])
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
    styles["Title"].textColor = colors.HexColor("#0E4F5C")
    paragraphs = [Paragraph(html.escape(content[0]), styles["Title"])]
    for row in content[1:]:
        paragraphs.extend([Spacer(1, 8), Paragraph(html.escape(row), styles["BodyText"])])
    SimpleDocTemplate(output, title=content[0]).build(paragraphs)
    return output.getvalue(), "application/pdf"

