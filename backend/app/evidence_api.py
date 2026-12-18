"""Local API for reviewed evidence. Review mutations never update saved assessments."""
from typing import Literal

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field

from . import store
from .evidence_explanation import explain
from .evidence_report import render
from .evidence_review import Environment, summarize
from .evidence_store import ReviewConflict, library

router = APIRouter(prefix="/api/evidence", tags=["Saved evidence review"])


class ImportRecord(BaseModel):
    assessment_id: str = Field(max_length=36)
    environment: Environment | None = None


class ReviewDecision(BaseModel):
    claim: str = Field(max_length=40)
    version: int = Field(ge=0)
    decision: Literal["Accepted", "Returned"]
    reason: Literal["Matched saved value", "Clarify scope", "Provide supporting field", "Check recorded value"]


class SnapshotRequest(BaseModel):
    earliest: str | None = Field(default=None, max_length=40)


class BatchImport(BaseModel):
    records: list[ImportRecord] = Field(min_length=1, max_length=20)
    preview: bool = True


class TaskRequest(BaseModel):
    claim: str = Field(max_length=40)
    owner: str = Field(max_length=12)
    due: str = Field(max_length=10)


class TaskClosure(BaseModel):
    revision: str = Field(max_length=36)
    version: int | None = Field(default=None, ge=0)


class TaskReopen(BaseModel):
    version: int = Field(ge=0)
    reason: Literal["Evidence recheck needed", "Closure evidence superseded"]


def invoke(operation, *args):
    try:
        return operation(*args)
    except ReviewConflict as error:
        raise HTTPException(409, str(error)) from error
    except KeyError as error:
        raise HTTPException(404, error.args[0]) from error
    except ValueError as error:
        raise HTTPException(422, str(error)) from error


@router.post("/records", status_code=201)
def import_record(body: ImportRecord):
    job = store.get(body.assessment_id)
    if job is None:
        raise HTTPException(404, "Saved assessment is unavailable.")
    return invoke(library().import_job, job, body.environment)


@router.get("/records")
def records(environment: Environment | None = None):
    return invoke(library().list, environment)


@router.post("/batch")
def batch(body: BatchImport):
    evidence = library()
    results = []
    seen = set()
    for index, item in enumerate(body.records):
        job = store.get(item.assessment_id)
        if job is None:
            results.append({"index": index, "status": "Unavailable", "reason": "Saved assessment is unavailable."})
            continue
        try:
            record = summarize(job, item.environment)
            key = record["assessment_id"], record["environment"]
            if key in seen:
                results.append({"index": index, "status": "Duplicate selection"})
                continue
            if body.preview:
                source = {"assessment_id": record["assessment_id"], "environment": record["environment"],
                          "required_fields": len(record["applicable"]), "present_fields": len(record["fields"])}
            else:
                source = evidence.import_job(job, item.environment)
            seen.add(key)
            results.append({"index": index, "status": "Preview" if body.preview else "Saved", "record": source})
        except ValueError as error:
            results.append({"index": index, "status": "Invalid", "reason": str(error)})
    return {"preview": body.preview, "items": results}


@router.get("/compare")
def compare(baseline: str, current: str):
    return invoke(library().compare, baseline, current)


@router.get("/records/{revision}")
def inspect(revision: str, earliest: str | None = None):
    return invoke(library().inspect, revision, earliest)


@router.get("/records/{revision}/claims/{claim}/explanation")
def explanation(revision: str, claim: str):
    detail = invoke(library().inspect, revision)
    return invoke(explain, detail, claim)


@router.post("/records/{revision}/decisions", status_code=201)
def decide(revision: str, body: ReviewDecision):
    return invoke(library().decide, revision, body.claim, body.version, body.decision, body.reason)


@router.post("/records/{revision}/reports", status_code=201)
def snapshot(revision: str, body: SnapshotRequest):
    return invoke(library().snapshot, revision, body.earliest)


@router.get("/records/{revision}/followups")
def followups(revision: str):
    return invoke(library().followups, revision)


@router.post("/records/{revision}/followups", status_code=201)
def assign(revision: str, body: TaskRequest):
    return invoke(library().assign, revision, body.claim, body.owner, body.due)


@router.post("/followups/{task_id}/close")
def close(task_id: str, body: TaskClosure):
    return invoke(library().close_followup, task_id, body.revision, body.version)


@router.post("/followups/{task_id}/reopen")
def reopen(task_id: str, body: TaskReopen):
    return invoke(library().reopen_followup, task_id, body.version, body.reason)


@router.get("/reports/{snapshot_id}/{format}")
def report(snapshot_id: str, format: Literal["pdf", "html", "json"]):
    snapshot = invoke(library().report, snapshot_id)
    data, mime = render(snapshot, format)
    return Response(data, media_type=mime, headers={
        "Content-Disposition": f'attachment; filename="cyberguard-review-{snapshot.id}.{format}"',
    })

