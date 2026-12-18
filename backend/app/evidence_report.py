"""A frozen reviewed report with one textual projection for PDF and HTML."""
from html import escape
from io import BytesIO
from uuid import uuid4

from pydantic import BaseModel, ConfigDict
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from .evidence_review import now

REPORT_VERSION = "saved-review-2"


class FrozenModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Record(FrozenModel):
    assessment_id: str
    project_alias: str
    environment: str
    input_method: str
    profile: str
    created_at: str | None
    collection_time: str | None
    engine_version: str | None
    revision_id: str
    revision: int
    source_digest: str
    imported_at: str
    supersedes: str | None
    sample_complete: bool
    source_limited: bool


class Event(FrozenModel):
    revision_id: str
    claim: str
    version: int
    decision: str
    previous: str
    reason: str
    time: str
    identity_source: str
    review_kind: str


class Claim(FrozenModel):
    id: str
    statement_id: str
    label: str
    status: str
    reason: str
    value: int | str | None
    locator: str
    revision_id: str
    contradicts: tuple[str, ...]
    decision: Event | None


class FollowUpEvent(FrozenModel):
    version: int
    status: str
    time: str
    reason: str
    revision: str | None


class FollowUp(FrozenModel):
    id: str
    claim: str
    revision_id: str
    owner: str
    due: str
    status: str
    closure_revision: str | None
    assigned_at: str
    closed_at: str | None
    version: int = 0
    history: tuple[FollowUpEvent, ...] = ()


class ReviewReport(FrozenModel):
    id: str
    template_version: str
    generated_at: str
    earliest_collection: str | None
    evidence: Record
    conclusions: tuple[Claim, ...]
    unresolved: tuple[Claim, ...]
    history: tuple[Event, ...]
    applicable: int
    excluded: int
    limitations: tuple[str, ...]
    followups: tuple[FollowUp, ...] = ()


def assemble(record, claims, events, earliest, followups=()):
    latest = {event["claim"]: event for event in events}
    conclusions, unresolved = [], []
    for item in claims:
        decision = latest.get(item["id"])
        claim = Claim(**item, decision=decision)
        if claim.status == "Supported" and decision and decision["decision"] == "Accepted":
            conclusions.append(claim)
        else:
            # Withheld values are available in the inspector, never as report conclusions.
            unresolved.append(claim.model_copy(update={"value": None}))
    return ReviewReport(
        id=str(uuid4()), template_version=REPORT_VERSION, generated_at=now(), earliest_collection=earliest,
        evidence=Record(**record), conclusions=tuple(conclusions), unresolved=tuple(unresolved),
        history=tuple(Event(**event) for event in events), applicable=len(claims), excluded=0,
        followups=tuple(FollowUp(**task) for task in followups),
        limitations=(
            "This review describes saved fields. Live behavior and exploitability are unobserved by this review.",
            "Coverage counts reviewed requirements. Website safety remains outside this measure.",
            "Use the saved assessment ID and field locator to inspect the original record locally.",
        ),
    )


def lines(report):
    evidence = report.evidence
    yield "CyberGuard AI | Saved Evidence Review"
    yield f"Report {report.id} | Template {report.template_version}"
    yield f"Generated UTC {report.generated_at}"
    yield "Executive summary"
    if report.unresolved:
        yield "Draft | Some requirements are unresolved."
    yield f"Reviewed coverage {len(report.conclusions)} of {report.applicable}" if report.applicable else "Reviewed coverage N/A"
    yield f"Unresolved {len(report.unresolved)} | Excluded {report.excluded}"
    yield "Scope and evidence register"
    yield f"{evidence.project_alias} | {evidence.environment} | {evidence.input_method}"
    yield f"Saved assessment {evidence.assessment_id} | Scope one saved sample | Profile {evidence.profile}"
    yield f"Revision {evidence.revision} | {evidence.revision_id}"
    yield f"Approved fields digest {evidence.source_digest}"
    if evidence.supersedes:
        yield f"Supersedes {evidence.supersedes}"
    yield f"Recorded UTC {evidence.created_at or 'Unknown'} | Collection UTC {evidence.collection_time or 'Unknown'}"
    yield f"Imported UTC {evidence.imported_at} | Source engine version {evidence.engine_version or 'Unknown'}"
    yield f"Review window starts UTC {report.earliest_collection or 'Not specified'}"
    yield f"Source completed {'Yes' if evidence.sample_complete else 'No'} | Source recorded limitations {'Yes' if evidence.source_limited else 'No'}"
    yield "Reviewed conclusions"
    if not report.conclusions:
        yield "No reviewed conclusions."
    for claim in report.conclusions:
        yield f"{claim.label} | {claim.value}"
        yield f"{claim.statement_id} | Field {claim.locator}"
        yield f"{claim.decision.review_kind} | {claim.decision.reason} | Decision UTC {claim.decision.time}"
    yield "Unresolved items and documentation"
    for claim in report.unresolved:
        yield f"{claim.statement_id} | {claim.label} | {claim.status} | {claim.reason}"
        yield f"Human decision {claim.decision.decision if claim.decision else 'Pending'}"
        for revision in claim.contradicts:
            yield f"Contradicting revision {revision}"
    yield "Review history"
    for event in report.history:
        yield f"{event.claim} | Decision {event.version} | {event.previous} to {event.decision} | {event.review_kind} | {event.reason} | {event.time}"
    if report.followups:
        yield "Follow-up history"
    for task in report.followups:
        yield f"{task.id} | {task.claim} | {task.owner} | Due {task.due} | {task.status}"
        yield f"Assigned UTC {task.assigned_at}"
        if task.closure_revision:
            yield f"Closure evidence {task.closure_revision} | Closed UTC {task.closed_at}"
        for event in task.history:
            yield f"{event.status} | {event.time} | {event.reason}"
            if event.revision:
                yield f"Referenced evidence revision {event.revision}"
    yield "Limitations"
    yield from report.limitations


def render(report, format):
    if format == "json":
        return report.model_dump_json(indent=2, exclude_unset=True).encode(), "application/json"
    content = list(lines(report))
    if format == "html":
        paragraphs = "".join("<p>" + escape(line) + "</p>" for line in content[1:])
        return ("<!doctype html><html lang='en'><meta charset='utf-8'><title>Saved Evidence Review</title>"
                "<h1>" + escape(content[0]) + "</h1>" + paragraphs + "</html>").encode(), "text/html"
    if format != "pdf":
        raise ValueError("Unsupported review report format.")
    output = BytesIO()
    styles = getSampleStyleSheet()
    sections = {"Executive summary", "Scope and evidence register", "Reviewed conclusions",
                "Unresolved items and documentation", "Review history", "Follow-up history", "Limitations"}
    blocks = [Paragraph(escape(content[0]), styles["Title"])]
    for line in content[1:]:
        style = styles["Heading2"] if line in sections else styles["BodyText"]
        blocks.extend((Paragraph(escape(line), style), Spacer(1, 5)))
    def footer(canvas, document):
        canvas.setFont("Helvetica", 8)
        canvas.drawString(document.leftMargin, 30, f"{report.id} | page {document.page}")
    SimpleDocTemplate(output, title=content[0], invariant=1).build(blocks, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue(), "application/pdf"

