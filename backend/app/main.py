import asyncio
import json
from hmac import compare_digest
from datetime import date
import os
import re
import sqlite3
import time
from posixpath import normpath
from contextlib import asynccontextmanager
from typing import Literal
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.concurrency import run_in_threadpool
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy.exc import SQLAlchemyError

from . import live_approval, passive_zap, verification, zap_runtime
from . import analyst, analyst_chat, education_knowledge, gemini_analyst, gemini_education, reports, store, structured_analyst
from .artifact_engines import ArtifactInput, ENGINES, review_artifact
from .assessment import PROFILES
from .captures import CaptureImport, review_capture
from .coverage import compare, coverage
from .finding_guidance import review_context
from .evidence_api import router as evidence_router
from .evidence_review import digest
from .ingress import BoundedApiBody, DOCS_CSP, WORKSPACE_CSP
from .jobs import ActiveJob, create, now, run
from .lab_regression import LabReview, record_review
from . import finding_workflow as workflow
from .ml import impact
from .ml.impact_api import router as impact_router

ORIGINS = set(os.getenv("ALLOWED_ORIGINS", "http://127.0.0.1:8765,http://localhost:8765,http://127.0.0.1:5173,http://localhost:5173").split(","))
HOSTS = {urlsplit(origin).hostname for origin in ORIGINS} | {"127.0.0.1", "localhost"}
ACTIVE: dict[str, ActiveJob] = {}
ANALYZING: set[str] = set()
GUIDED_REVIEW_LOCK = asyncio.Lock()
LAST_NETWORK = float("-inf")
ARTIFACT_ACTIVE = False


@asynccontextmanager
async def lifespan(_app):
    store.initialize()
    if getattr(_app.state, "local_instance", None):
        await zap_runtime.restore()
    startup = asyncio.create_task(autostart_passive())
    try:
        yield
    finally:
        startup.cancel()
        await asyncio.gather(startup, return_exceptions=True)
        for job in list(ACTIVE.values()):
            await stop(job, "Stopped during server shutdown")
        if getattr(_app.state, "local_instance", None):
            await zap_runtime.close()


app = FastAPI(title="CyberGuard AI", lifespan=lifespan, docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)
app.include_router(evidence_router)
app.include_router(impact_router)
app.add_middleware(BoundedApiBody)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=sorted(HOSTS))


@app.exception_handler(RequestValidationError)
async def reject_invalid_input(_request, _error):
    return JSONResponse({"detail": "Input does not match the request schema."}, status_code=422)


@app.exception_handler(SQLAlchemyError)
@app.exception_handler(sqlite3.Error)
async def storage_failure(_request, _error):
    return JSONResponse({"detail": "Local storage could not complete the operation. Check database availability and try again."},
                        status_code=503, headers={"Cache-Control": "no-store"})


@app.middleware("http")
async def protect(request, call_next):
    origin = request.headers.get("origin")
    cross_site = request.headers.get("sec-fetch-site") == "cross-site"
    if (origin and origin not in ORIGINS) or (cross_site and request.method not in {"GET", "HEAD", "OPTIONS"}):
        return JSONResponse({"detail": "Origin is outside the workbench scope."}, status_code=403)
    if request.method == "POST" and request.headers.get("content-type", "").split(";")[0] != "application/json":
        return JSONResponse({"detail": "Use application/json."}, status_code=415)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    if not response.headers.get("Content-Disposition", "").startswith("attachment;"):
        policy = DOCS_CSP if request.url.path == "/api/docs" else WORKSPACE_CSP
        response.headers["Content-Security-Policy"] = policy
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


class Start(BaseModel):
    target: str = Field(default="", max_length=2048)
    profile: Literal["quick", "comprehensive", "private", "demo"]
    project: str = Field(default="Default workspace", min_length=1, max_length=80)
    exclusions: list[str] = Field(default_factory=list, max_length=20)
    unified: bool = False


class PassiveStart(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    project: str = Field(default="Default workspace", min_length=1, max_length=80)
    mode: Literal["public", "private"] = "public"


class Review(BaseModel):
    finding: str = Field(max_length=80)
    status: Literal["Observed", "Under review", "False positive", "Remediated"]
    expected_version: int | None = Field(default=None, ge=0)
    reason: Literal["Manual review", "Rule does not apply", "Insufficient evidence", "Retest reviewed"] = "Manual review"


class Analyze(BaseModel):
    finding: str = Field(max_length=80)
    intent: Literal["explain", "fix", "validate"]
    model: str = Field(default="", max_length=100)
    provider: Literal["gemini"] | None = None


class Disclosure(BaseModel):
    finding: str = Field(max_length=80)
    contact: str = Field(default="", max_length=250)
    status: Literal["Draft", "Reviewed"] = "Draft"


def get(job_id):
    data = store.get(job_id)
    if data is None:
        raise HTTPException(404, "Assessment was not found.")
    return data


def pick(item, finding_id):
    for finding in item["findings"]:
        if finding["id"] == finding_id:
            return finding
    raise HTTPException(404, "Finding was not found.")


def require_finished(item):
    if item["status"] in {"Running", "Paused"} or item["id"] in ANALYZING:
        raise HTTPException(409, "Wait for the current operation to finish.")


def clear_active(job_id, task):
    ACTIVE.pop(job_id, None)
    if not task.cancelled():
        error = task.exception()
        if error:
            import logging
            logging.getLogger(__name__).error("Assessment job %s failed", job_id, exc_info=error)


@app.get("/api/status")
async def status(request: Request):
    instance = getattr(app.state, "local_instance", None)
    proof = request.headers.get("x-cyberguard-launch")
    if proof is not None:
        if (instance is None or request.client is None or request.client.host != "127.0.0.1"
                or not proof.isascii() or not compare_digest(proof, instance["token"])):
            raise HTTPException(404, "Local instance was not found.")
        return {"application": "CyberGuard AI local", "pid": os.getpid()}
    ollama_host = urlsplit(analyst.OLLAMA).hostname
    models = await analyst.models() if instance is None or ollama_host in {"127.0.0.1", "::1", "localhost"} else []
    return {"connected": True, "profiles": PROFILES, "models": models,
            "gemini": gemini_analyst.provider_status(), "impact_ml": impact.enabled()}


@app.get("/api/local-zap/status")
async def local_zap_status():
    try:
        return await passive_zap.health(passive_zap.config())
    except passive_zap.ZapUnavailable as error:
        return {"state": "unavailable", "limitation": str(error)}


class ManagedZapSetting(BaseModel):
    enabled: bool


@app.get("/api/local-zap/installation")
async def zap_installation(project: str = Query(default="Default workspace", min_length=1, max_length=80)):
    result = zap_runtime.inventory()
    result["can_manage"] = bool(getattr(app.state, "local_instance", None))
    result["external"] = bool(os.getenv("CYBERGUARD_ZAP_PORT"))
    result["evidence_compatibility"] = (
        "Saved HTTP summaries are not supported by ZAP offline import. Eligible current root exchanges can "
        "be processed in an isolated managed ZAP session."
    )
    latest = store.latest_zap_sync(project)
    if latest:
        result.update(last_sync=latest["synced"], observations=latest.get("unique", 0))
    return result


@app.post("/api/local-zap/installation")
async def set_zap_installation(body: ManagedZapSetting, request: Request):
    if not getattr(app.state, "local_instance", None) or request.client is None or request.client.host != "127.0.0.1":
        raise HTTPException(403, "Manage ZAP from the local Windows launcher.")
    if os.getenv("CYBERGUARD_ZAP_PORT"):
        raise HTTPException(409, "This application uses an externally configured ZAP service.")
    if ACTIVE:
        raise HTTPException(409, "Finish the active assessment before changing the ZAP integration.")
    try:
        await zap_runtime.configure(body.enabled)
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    return zap_runtime.inventory()


@app.get("/api/local-zap/scopes")
def passive_scopes(project: str = Query(default="Default workspace", min_length=1, max_length=80)):
    try:
        approvals = live_approval.read_approvals().values()
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    return [{"url": row.origin + path, "mode": row.mode, "expires": row.expiry.isoformat()}
            for row in approvals if row.project == project and row.expiry > live_approval.utc_now()
            for path in sorted(row.paths)]


def launch(job):
    verification.begin(job.item)
    job.gate.set()
    job.publish("Assessment queued")
    job_id = job.item["id"]
    ACTIVE[job_id] = job
    job.task = asyncio.create_task(run(job))
    job.task.add_done_callback(lambda task: clear_active(job_id, task))
    return job.item


@app.post("/api/local-zap/assessments", status_code=201)
async def start_passive(body: PassiveStart):
    if ACTIVE or ARTIFACT_ACTIVE:
        raise HTTPException(409, "An assessment is already active.")
    project = body.project.strip() or "Default workspace"
    try:
        if passive_zap.config() is None:
            raise passive_zap.ZapUnavailable("Configure a trusted local ZAP instance first.")
        target, _, _, approval = await live_approval.authorize(
            body.target, "private" if body.mode == "private" else "quick", project)
        if approval is None:
            raise PermissionError("Add the website to the expiring project approval registry before passive synchronization.")
        passive_zap.require_project_scope(approval, target)
    except passive_zap.ZapUnavailable as error:
        raise HTTPException(503, str(error)) from None
    except PermissionError as error:
        raise HTTPException(403, str(error)) from None
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    if ACTIVE or ARTIFACT_ACTIVE:
        raise HTTPException(409, "An assessment is already active.")
    item = create(target, "zap-passive", project, [])
    item["authorization"] = {"mode": "dns-verified" if approval.token else "operator-approved private pin",
                             "expires": approval.expiry.isoformat(), "origin": approval.origin,
                             "paths": [urlsplit(target).path]}
    return launch(ActiveJob(item, approval=approval))


async def autostart_passive():
    target = os.getenv("CYBERGUARD_ZAP_AUTO_TARGET")
    if target:
        try:
            await zap_runtime.wait_for_managed_startup()
            await start_passive(PassiveStart(target=target,
                project=os.getenv("CYBERGUARD_ZAP_AUTO_PROJECT", "Default workspace"),
                mode=os.getenv("CYBERGUARD_ZAP_AUTO_MODE", "public")))
        except (HTTPException, ValueError):
            # Health and approval errors remain available through the interactive actions.
            import logging
            logging.getLogger(__name__).warning("Configured passive synchronization could not start.")


@app.get("/api/knowledge")
def knowledge():
    return analyst.articles()


@app.get("/api/jobs")
def history(limit: int | None = Query(default=None, ge=1, le=200), offset: int = Query(default=0, ge=0)):
    return store.history_summary(limit=limit, offset=offset)


@app.post("/api/website-approval")
async def website_approval(body: Start):
    if body.profile == "demo":
        raise HTTPException(422, "Choose a live review profile to check an approved website.")
    try:
        _, _, local_lab, approval = await live_approval.authorize(
            body.target, body.profile, body.project.strip() or "Default workspace")
    except PermissionError as error:
        raise HTTPException(403, str(error)) from None
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    return {"status": "Registered localhost" if local_lab else
            "DNS ownership verified" if approval.token else "Private endpoint approved",
            "expires": approval.expiry.isoformat() if approval else None}


@app.post("/api/jobs", status_code=201)
async def start(body: Start):
    global LAST_NETWORK
    if ACTIVE or ARTIFACT_ACTIVE:
        raise HTTPException(409, "An assessment is already active.")
    target = "https://training.example/" if body.profile == "demo" else body.target
    project = body.project.strip() or "Default workspace"
    private_address, local_lab, approval = None, False, None
    if body.profile != "demo":
        try:
            target, private_address, local_lab, approval = await live_approval.authorize(target, body.profile, project)
        except PermissionError as error:
            raise HTTPException(403, str(error)) from None
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        if ACTIVE or ARTIFACT_ACTIVE:
            raise HTTPException(409, "An assessment is already active.")
    if any(not path.startswith("/") or len(path) > 250 or any(character in path for character in "%\\?#") for path in body.exclusions):
        raise HTTPException(422, "Exclusions must be absolute URL paths without encoded characters, queries, or fragments.")
    if body.profile != "demo":
        if time.monotonic() - LAST_NETWORK < 15:
            raise HTTPException(429, "Wait 15 seconds between network assessment starts.")
        LAST_NETWORK = time.monotonic()
    excluded = [normpath("/" + path.lstrip("/")) for path in body.exclusions]
    job = ActiveJob(create(target, body.profile, project, excluded),
                    private_address=private_address, approval=approval)
    if body.unified:
        job.item["unified"] = {"configuration": "pending", "pdf": "pending"}
    if approval:
        job.item["authorization"] = {"mode": "dns-verified" if approval.token else "operator-approved private pin",
                                     "expires": approval.expiry.isoformat(), "origin": approval.origin,
                                     "paths": sorted(approval.paths)}
    elif local_lab:
        job.item["authorization"] = {"mode": "operator-approved local fixture", "paths": ["/"]}
    if local_lab:
        job.item["local_lab"] = True
    return launch(job)


@app.get("/api/jobs/{job_id}")
async def details(job_id: str):
    return get(job_id)


@app.get("/api/jobs/{job_id}/findings/{finding_id}/impact")
def saved_finding_impact(job_id: str, finding_id: str):
    item = get(job_id)
    finding = pick(item, finding_id)
    if item.get("impact_snapshot"):
        advisory = item["impact_snapshot"]
        return advisory["findings"].get(finding_id) or {key: value for key, value in advisory.items() if key != "findings"}
    if not impact.enabled():
        return impact.prediction("disabled")
    if item["status"] != "Complete":
        return impact.prediction("insufficient_evidence")
    return impact.finding_prediction(finding, impact.available_model())


@app.get("/api/engines")
def engines():
    return [engine.descriptor for engine in ENGINES.values()]


@app.post("/api/artifacts", status_code=201)
async def artifact(body: ArtifactInput):
    global ARTIFACT_ACTIVE
    if ACTIVE or ARTIFACT_ACTIVE:
        raise HTTPException(409, "Wait for the active assessment to finish.")
    ARTIFACT_ACTIVE = True
    try:
        job = await run_in_threadpool(review_artifact, body)
        verification.begin(job)
        store.save(job)
        return job
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    finally:
        ARTIFACT_ACTIVE = False


@app.post("/api/captures", status_code=201)
async def import_capture(body: CaptureImport):
    if ACTIVE or ARTIFACT_ACTIVE:
        raise HTTPException(409, "Wait for the active assessment before importing a capture.")
    try:
        job = review_capture(body)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    verification.begin(job)
    store.save(job)
    return job


async def stop(job, stage):
    if job.item.get("unified"):
        job.item["unified"]["pdf"] = "not-generated"
    if job.item.get("zap_sync") is not None and (job.item["profile"] == "zap-passive" or job.item.get("unified")):
        job.item["zap_sync"]["state"] = "stopped"
    job.publish(stage, "WARNING", status="Stopped", finished=now())
    job.task.cancel()
    await asyncio.gather(job.task, return_exceptions=True)


@app.post("/api/jobs/{job_id}/lab-reviews", status_code=201)
async def lab_review(job_id: str, body: LabReview):
    current = get(job_id)
    require_finished(current)
    try:
        result = record_review(get(body.baseline), current, body)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    store.save(current)
    return result


@app.post("/api/jobs/{job_id}/{action}")
async def control(job_id: str, action: Literal["pause", "resume", "stop"]):
    get(job_id)
    job = ACTIVE.get(job_id)
    if job is None or job.task.done():
        raise HTTPException(409, "Assessment is already finished.")
    status = job.item["status"]
    if action == "pause" and status == "Running":
        job.gate.clear()
        job.publish("Paused at the next safe checkpoint", status="Paused")
    elif action == "resume" and status == "Paused":
        job.publish("Assessment resumed", status="Running")
        job.gate.set()
    elif action == "stop" and status in {"Running", "Paused"}:
        await stop(job, "Assessment stopped by operator")
    else:
        raise HTTPException(409, "The current assessment state does not allow that action.")
    return job.item


@app.delete("/api/jobs/{job_id}", status_code=204)
async def remove(job_id: str):
    require_finished(get(job_id))
    store.delete(job_id)


@app.post("/api/jobs/{job_id}/findings/review")
async def review(job_id: str, body: Review):
    def decide(item):
        require_finished(item)
        finding = pick(item, body.finding)
        events = finding.setdefault("history", [])
        if body.expected_version is not None and body.expected_version != len(events):
            raise HTTPException(409, "The finding review changed. Reload its history and try again.")
        if finding["status"] == body.status:
            return
        events.append({"time": now(), "from": finding["status"], "to": body.status, "reason": body.reason})
        finding["status"] = body.status

    item = store.mutate(job_id, decide)
    if item is None:
        raise HTTPException(404, "Assessment was not found.")
    return item


class WorkflowVersion(BaseModel):
    version: int = Field(ge=0)


class Assignment(WorkflowVersion):
    owner: str = Field(pattern=r"^Owner [1-9][0-9]{0,5}$")
    due: date


class RemediationState(WorkflowVersion):
    state: Literal["Open", "In progress", "Ready for verification"]


class Retest(WorkflowVersion):
    assessment_id: str = Field(max_length=36)


class DuplicateReview(WorkflowVersion):
    primary_id: str | None = Field(max_length=80)


def change_workflow(job_id, finding_id, operation):
    def change(item):
        require_finished(item)
        if item["status"] != "Complete":
            raise HTTPException(409, "Open a completed assessment to manage this finding.")
        operation(item, pick(item, finding_id))

    try:
        item = store.mutate(job_id, change)
    except workflow.Conflict as error:
        raise HTTPException(409, str(error)) from None
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    if item is None:
        raise HTTPException(404, "Assessment was not found.")
    return item


@app.post("/api/jobs/{job_id}/findings/{finding_id}/remediation")
async def assign_remediation(job_id: str, finding_id: str, body: Assignment):
    return change_workflow(job_id, finding_id, lambda _, finding: workflow.assignment(
        finding, body.version, body.owner, body.due))


@app.post("/api/jobs/{job_id}/findings/{finding_id}/remediation/state")
async def change_remediation(job_id: str, finding_id: str, body: RemediationState):
    return change_workflow(job_id, finding_id, lambda _, finding: workflow.transition(
        finding, body.version, body.state))


@app.post("/api/jobs/{job_id}/findings/{finding_id}/remediation/retest")
async def verify_remediation(job_id: str, finding_id: str, body: Retest):
    retest = get(body.assessment_id)
    return change_workflow(job_id, finding_id, lambda item, finding: workflow.verify(
        finding, item, retest, body.version))


@app.post("/api/jobs/{job_id}/findings/{finding_id}/duplicate")
async def record_duplicate(job_id: str, finding_id: str, body: DuplicateReview):
    return change_workflow(job_id, finding_id, lambda item, finding: workflow.link_duplicate(
        item, finding, body.primary_id, body.version))


@app.post("/api/jobs/{job_id}/analyst/guided")
async def guided_review(job_id: str, body: structured_analyst.GuidedReview):
    item = get(job_id)
    if item["status"] != "Complete":
        raise HTTPException(409, "Open a completed assessment for guided review.")
    finding = pick(item, body.finding)
    if not body.model:
        return await structured_analyst.review(finding, body)
    if GUIDED_REVIEW_LOCK.locked():
        raise HTTPException(409, "Wait for the current guided model request to finish.")
    async with GUIDED_REVIEW_LOCK:
        return await structured_analyst.review(finding, body)


@app.post("/api/jobs/{job_id}/analyst/chat")
async def chat(job_id: str, body: Analyze):
    if body.provider == "gemini":
        return question_stream(job_id, analyst_chat.Question(
            question=gemini_analyst.PRESETS[body.intent], scope="finding",
            finding=body.finding, provider=body.provider,
        ), body.intent)
    item = get(job_id)
    require_finished(item)
    if len(item["conversation"]) >= 40:
        raise HTTPException(409, "Clear the conversation before adding another turn.")
    finding = pick(item, body.finding)
    ANALYZING.add(job_id)

    async def stream():
        chunks = []
        source = ""
        try:
            async for source, content in analyst.answer(finding, body.intent, body.model):
                chunks.append(content)
                yield json.dumps({"source": source, "content": content}) + "\n"
            item["conversation"].append({
                "source": source, "answer": "".join(chunks), "finding": finding["title"],
                "intent": body.intent, "time": now(), "references": analyst.retrieve(finding),
                "finding_id": finding["id"], "scope": "finding",
                "model": body.model if source == "Ollama" else None,
            })
            store.save(item)
        finally:
            ANALYZING.discard(job_id)

    return StreamingResponse(stream(), media_type="application/x-ndjson")


@app.post("/api/jobs/{job_id}/analyst/question")
async def ask_question(job_id: str, body: analyst_chat.Question):
    return question_stream(job_id, body)


def question_stream(job_id: str, body: analyst_chat.Question, intent="custom"):
    item = get(job_id)
    require_finished(item)
    if (body.scope == "finding") != (body.finding is not None):
        raise HTTPException(422, "Select a finding for finding-scoped chat.")
    finding = pick(item, body.finding) if body.finding is not None else None
    if len(item["conversation"]) >= 40:
        raise HTTPException(409, "Clear a conversation before adding another turn.")
    cloud = body.provider == "gemini"
    question, redacted = analyst_chat.redact(body.question)
    saved = analyst_chat.context(item, finding)
    if cloud:
        saved["revision"] = digest([saved["revision"], item["findings"], item["responses"]])
    prior = [turn for turn in item["conversation"] if turn.get("question") and turn.get("state") == "complete"
             and analyst_chat.same_scope(turn, body.scope, body.finding, item["findings"])]
    education = reviewed = None
    if cloud:
        prior = [turn for turn in prior if turn.get("source") in {gemini_analyst.SOURCE, education_knowledge.REVIEWED_SOURCE}
                 and turn.get("revision") == saved["revision"]]
        try:
            if intent == "custom":
                education = gemini_education.classify(body.question, prior[-1] if prior else None)
            if education:
                reviewed = education_knowledge.lesson(education)
            if reviewed:
                gemini_analyst.require_question(item, body.question, education)
                model = None
            else:
                key, model = gemini_analyst.configuration(item, body.question, education)
        except gemini_education.EducationFormatError as error:
            raise HTTPException(422, str(error)) from None
        except gemini_analyst.GeminiError as error:
            raise HTTPException(error.status, str(error)) from None
        prior = [turn for turn in prior if not turn.get("education")]
        history = [turn["question"] for turn in prior if not turn.get("redacted")
                   and len(turn["question"]) <= 300 and gemini_analyst.approved_question(turn["question"])][-3:]
    else:
        model = body.model
        history = [analyst_chat.redact(turn["question"][:300])[0] for turn in prior[-3:]]
    turn = {"intent": intent, "question": question, "redacted": redacted, "scope": body.scope,
            "finding_id": body.finding, "finding": "", "time": now(), "references": [],
            "evidence_refs": [], "assessment_id": job_id, "revision": saved["revision"],
            "environment": saved["environment"],
            "source": gemini_analyst.SOURCE if cloud else "Ollama" if model else "Rule-based guidance",
            "model": None if cloud else model or None, "state": "incomplete", "answer": ""}
    if reviewed:
        turn["source"] = education_knowledge.REVIEWED_SOURCE
    ANALYZING.add(job_id)

    async def stream():
        def event(**values):
            return json.dumps(values, ensure_ascii=False) + "\n"

        try:
            yield event(kind="start", question=question, redacted=redacted, source="Preparing review")
            if education:
                if reviewed:
                    paragraphs = gemini_education.format_explanation(reviewed.text, education)
                    label = education_knowledge.REVIEWED_SOURCE
                else:
                    turn["model"] = model
                    paragraphs = await gemini_analyst.explain(key, model, education)
                    label = f"{turn['source']} {model} · education"
            else:
                paragraphs, label = await evidence_response()
            separator = "\n" if education and education.formatting.layout in {"bullets", "numbered"} else "\n\n"
            for paragraph in paragraphs:
                chunk = (separator if turn["answer"] else "") + paragraph
                turn["answer"] += chunk
                yield event(kind="chunk", source=label, content=chunk)
                await asyncio.sleep(0)
            if education:
                turn["education"] = education.metadata()
                settings = gemini_education.example_settings(turn["answer"]) if education.style == "example" else ()
                turn["education"]["example_history"] = list(dict.fromkeys(
                    (*education.earlier_examples, *education.previous_examples, *settings)
                ))
                if reviewed:
                    turn["education"]["facts"] = list(reviewed.fact_ids)
            turn["state"] = "complete"
        except (gemini_analyst.GeminiError, gemini_education.EducationFormatError) as error:
            turn["state"] = "failed"
            turn["error"] = str(error)
        except (TimeoutError, ValueError, TypeError, KeyError, AttributeError, httpx.HTTPError):
            turn["state"] = "failed"
            turn["error"] = ("Gemini could not complete the reply. Retry or choose Rule-based guidance." if cloud else
                             "The local provider could not complete the reply. Retry or choose Rule-based guidance.")
        finally:
            try:
                if cloud and turn["state"] != "complete":
                    turn.update(answer="", evidence_refs=[])
                item["conversation"].append(turn)
                store.save(item)
            finally:
                ANALYZING.discard(job_id)
        yield event(kind="end", state=turn["state"], error=turn.get("error"))

    async def evidence_response():
        local = analyst_chat.rule_plan(question, history)
        if cloud:
            turn["model"] = model
            plan = await gemini_analyst.plan(key, model, question, history, gemini_analyst.request_context(saved, body.scope))
        else:
            plan = await analyst_chat.provider_plan(model, question, history, saved) if model else local
        if model:
            plan = plan.model_copy(update={
                "language": local.language if local.language == "ur" or "in english" in question.lower() else plan.language,
                "topics": ["unknown"] if analyst_chat.OUTSIDE_EVIDENCE.search(question) else plan.topics,
            })
        label = f"{turn['source']} {model} · evidence templates" if model else turn["source"]
        asks_for_all = bool(re.search(r"\b(all|every|tamam|saari|sab)\b.{0,24}\b(findings?|observations?|issues?)\b", question, re.I))
        if body.scope == "finding" and asks_for_all:
            paragraphs = ["Sab observations ke liye Whole assessment scope select karein." if plan.language == "ur"
                          else "Select Whole assessment to review all saved observations."]
        else:
            if "unknown" not in plan.topics:
                turn["evidence_refs"] = [fact["ref"] for fact in saved["facts"]]
            paragraphs = list(analyst_chat.paragraphs(plan, saved))
            if cloud and intent == "validate":
                paragraphs.append("Compare the configuration and a new authorized response against the saved observation. "
                                  "The offline sample cannot verify a deployed fix.")
        if cloud and len(prior) > len(history):
            paragraphs.append("Kuch purane sawal is cloud reply ke context mein shamil nahin thay." if plan.language == "ur"
                              else "Some earlier questions were outside this cloud reply's history limit.")
        return paragraphs, label

    return StreamingResponse(stream(), media_type="application/x-ndjson")


@app.delete("/api/jobs/{job_id}/analyst/chat", status_code=204)
async def clear_chat(job_id: str, scope: analyst_chat.Scope | None = None, finding: str | None = None, presets_only: bool = False):
    item = get(job_id)
    require_finished(item)
    if scope is not None:
        if (scope == "finding") != (finding is not None):
            raise HTTPException(422, "Select a finding for finding-scoped chat.")
        if finding is not None:
            pick(item, finding)
        item["conversation"] = [turn for turn in item["conversation"]
                                if not analyst_chat.same_scope(turn, scope, finding, item["findings"])]
    elif presets_only:
        item["conversation"] = [turn for turn in item["conversation"]
                                if turn["intent"] == "custom" or turn["source"] == gemini_analyst.SOURCE]
    else:
        item["conversation"] = []
    store.save(item)


@app.post("/api/jobs/{job_id}/disclosure/draft")
async def disclosure(job_id: str, body: Disclosure):
    item = get(job_id)
    require_finished(item)
    finding = pick(item, body.finding)
    prefix = "DEMONSTRATION DRAFT\n\n" if item["profile"] == "demo" else ""
    draft = (
        f'{prefix}Subject: Security configuration observation for {item["target"]}\n\n'
        f'Hello,\n\nI observed the following configuration on {finding["resource"]}: {finding["title"]}.\n\n'
        f'Evidence: {finding["evidence"]}\n\n'
        f'Potential impact: The observation may affect security protections depending on where and how the configuration is used. '
        f'Please review the affected resource and evaluate the applicability in your environment.\n\n'
        f'Suggested action: {finding["remediation"]}\n\n'
        f'Thank you,\n{body.contact.strip() or "[researcher contact]"}'
    )
    item["disclosure"] = {"draft": draft, "status": body.status}
    store.save(item)
    return item["disclosure"]


@app.get("/api/jobs/{job_id}/findings/{finding_id}/review-context")
def finding_review_context(job_id: str, finding_id: str):
    item = get(job_id)
    finding = next((entry for entry in item["findings"] if entry["id"] == finding_id), None)
    if finding is None:
        raise HTTPException(404, "Finding not found in this assessment.")
    return review_context(item, finding)


@app.get("/api/jobs/{job_id}/coverage")
def control_coverage(job_id: str):
    item = get(job_id)
    result = coverage(item)
    def previous_match(row):
        if row["created"] >= item["created"]:
            return False
        try:
            compare(row, item)
        except ValueError:
            return False
        return True

    previous = store.comparable_jobs(item, previous_match, 10)
    result["verification_history"] = [
        {"assessment_id": row["id"], "created": row["created"],
         "states": {entry["id"]: entry["verification"]["state"] for entry in coverage(row)["controls"]}}
        for row in previous
    ]
    return result


@app.get("/api/jobs/{job_id}/regression/{baseline_id}")
def regression(job_id: str, baseline_id: str):
    try:
        baseline, current = get(baseline_id), get(job_id)
        result = compare(baseline, current)
        verification = {}
        for item in baseline["findings"]:
            try:
                status, evidence = workflow.retest(item, baseline, current)
            except ValueError:
                status, evidence = workflow.Result.INSUFFICIENT, {"reason": "Saved evidence was not comparable."}
            verification[item["id"]] = {"status": status.value, "evidence": evidence}
        result["verification"] = verification
        return result
    except ValueError as error:
        raise HTTPException(422, str(error)) from error


@app.get("/api/jobs/{job_id}/trends")
def assessment_trends(job_id: str, limit: int = Query(default=12, ge=1, le=30)):
    item = get(job_id)

    def comparable(other):
        if other["id"] == job_id:
            return item["status"] == "Complete"
        try:
            compare(item, other)
        except ValueError:
            return False
        return True

    assessments = store.comparable_jobs(item, comparable, limit)
    return {"assessments": [{
        "id": row["id"], "created": row["created"], "collection_time": row.get("collection_time"),
        "observations": len(row["findings"]), "responses": len(row["responses"]),
        "false_positives": sum(finding["status"] == "False positive" for finding in row["findings"]),
        "linked_duplicates": sum(bool(finding.get("duplicate_review", {}).get("primary_id")) for finding in row["findings"]),
        "open_tasks": sum(1 for finding in row["findings"] if (task := finding.get("remediation_task"))
                          and task["state"] != "Verified"),
        "overdue_tasks": sum(workflow.overdue(task) for finding in row["findings"]
                             if (task := finding.get("remediation_task"))),
    } for row in reversed(assessments)], "limitation": "Counts describe saved samples and operator decisions."}


@app.get("/api/jobs/{job_id}/prepared-pdf")
def prepared_report(job_id: str):
    get(job_id)
    content = store.prepared_pdf(job_id)
    if content is None:
        raise HTTPException(404, "An automatic PDF is not available for this assessment.")
    return Response(content, media_type="application/pdf")


@app.get("/api/jobs/{job_id}/reports/{format}")
def report(
    job_id: str,
    format: Literal["json", "csv", "html", "pdf", "sarif", "cyclonedx"],
    view: Literal["technical", "executive"] = "technical",
    include_impact: bool = False,
    include_verification: bool = False,
):
    item = get(job_id)
    if format == "cyclonedx" and item["profile"] != "dependency":
        raise HTTPException(404, "CycloneDX is available for npm inventory assessments.")
    if view == "executive" and format not in {"pdf", "html"}:
        raise HTTPException(422, "Executive summaries are available as PDF or HTML.")
    advisory = (item.get("impact_snapshot") or impact.report_predictions(item)) if include_impact and format in {"html", "pdf", "json"} else None
    content, media_type = reports.render(item, format, executive=view == "executive", impact_advisory=advisory,
                                         include_verification=include_verification)
    extension = "cdx.json" if format == "cyclonedx" else format
    suffix = "-executive" if view == "executive" else ""
    return Response(content, media_type=media_type, headers={
        "Content-Disposition": f'attachment; filename="cyberguard-{item["id"]}{suffix}.{extension}"',
    })


@app.websocket("/ws/jobs/{job_id}")
async def updates(websocket: WebSocket, job_id: str):
    if websocket.headers.get("origin") not in ORIGINS or websocket.url.hostname not in HOSTS:
        await websocket.close(code=1008)
        return
    await websocket.accept()
    previous = None
    try:
        while True:
            item = store.get(job_id)
            if item is None:
                await websocket.close(code=1008)
                return
            if item != previous:
                await websocket.send_json(item)
                previous = item
            try:
                message = await asyncio.wait_for(websocket.receive(), timeout=0.35)
                if message["type"] == "websocket.disconnect":
                    return
            except asyncio.TimeoutError:
                pass
    except WebSocketDisconnect:
        return


assets = store.ROOT / "frontend" / "dist"
if assets.is_dir():
    app.mount("/", StaticFiles(directory=assets, html=True), name="frontend")
