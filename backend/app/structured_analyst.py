"""Select an ordering for reviewed defensive actions without granting model tools."""
import asyncio
import json
import re
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field

from . import analyst

Role = Literal["analyst", "threat-modeler", "code-reviewer", "risk-prioritizer", "evidence-verifier", "remediation-engineer"]
ROLES: dict[str, tuple[str, str, str]] = {
    "analyst": (
        "Confirm what was observed and which assessment recorded it.",
        "Identify the intended protection for the affected component.",
        "Record what requires further evidence before deciding applicability.",
    ),
    "threat-modeler": (
        "Identify the affected asset, data classification and trust boundary.",
        "Record which users and components can reach the boundary in the intended deployment.",
        "Review existing controls and record residual uncertainty with the asset owner.",
    ),
    "code-reviewer": (
        "Locate the configuration or owned source responsible for this observation.",
        "Review the intended control and relevant framework defaults before proposing a change.",
        "Have a maintainer review the proposed defensive change and its compatibility tests.",
    ),
    "risk-prioritizer": (
        "Confirm applicability, exposure and asset importance before changing priority.",
        "Separate observed technical severity from business impact and compensating controls.",
        "Record the owner's decision and what evidence would change it.",
    ),
    "evidence-verifier": (
        "Check the source, scope, time and completeness of the recorded evidence.",
        "Compare like-for-like samples and flag any resources missing from a later sample.",
        "Leave untested behavior and unverified remediation open for review.",
    ),
    "remediation-engineer": (
        "Review the recorded remediation and propose the smallest suitable defensive change.",
        "Obtain maintainer approval and preserve a rollback path before applying changes.",
        "Validate the change in the approved scope and compare the recorded evidence.",
    ),
}
CATEGORIES = {"Headers", "Transport", "Cookies", "API contract", "Source code", "Infrastructure", "Imported evidence"}
MAX_MODEL_RESPONSE = 32_768


class GuidedReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding: str = Field(min_length=1, max_length=80)
    role: Role
    model: str = Field(default="", max_length=100)


class StepOrder(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    order: list[int] = Field(min_length=3, max_length=3)


async def model_order(model, role, category, steps):
    prompt = {
        "model": model,
        "stream": False,
        "format": StepOrder.model_json_schema(),
        "options": {"temperature": 0, "num_predict": 80},
        "messages": [
            {"role": "system", "content": "Order the three approved defensive review steps by relevance. "
             "Return only the JSON order containing each of 1, 2 and 3 once. You have no tools."},
            {"role": "user", "content": json.dumps({"role": role, "category": category, "approved_steps": steps})},
        ],
    }
    async with asyncio.timeout(20):
        async with httpx.AsyncClient(timeout=8, trust_env=False, follow_redirects=False) as client:
            async with client.stream("POST", analyst.OLLAMA + "/api/chat", json=prompt) as response:
                response.raise_for_status()
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(body) + len(chunk) > MAX_MODEL_RESPONSE:
                        raise ValueError("Model response exceeds the size limit.")
                    body.extend(chunk)
    reply = json.loads(body)
    if not isinstance(reply, dict) or reply.get("done") is not True:
        raise ValueError("Model did not complete the response.")
    message = reply.get("message")
    if not isinstance(message, dict) or not isinstance(message.get("content"), str):
        raise ValueError("Model did not return a structured message.")
    result = StepOrder.model_validate_json(message["content"]).order
    if set(result) != {1, 2, 3}:
        raise ValueError("Model response must order each approved step once.")
    return result


async def review(finding, request):
    steps = ROLES[request.role]
    category = finding["category"] if finding["category"] in CATEGORIES else "Other"
    order = [1, 2, 3]
    source = "Rule-based guidance"
    model = None
    fallback = None
    if request.model:
        if not re.fullmatch(r"[a-zA-Z0-9_./:-]{1,100}", request.model) or request.model not in await analyst.models():
            fallback = "The selected local model is unavailable."
        else:
            try:
                order = await model_order(request.model, request.role, category, steps)
                source = "Ollama-ranked checklist"
                model = request.model
            except (TimeoutError, httpx.HTTPError, ValueError, TypeError, RecursionError):
                fallback = "The local provider did not return a valid checklist order."
    return {
        "finding_id": finding["id"],
        "role": request.role,
        "source": source,
        "model": model,
        "fallback": fallback,
        "steps": [steps[index - 1] for index in order],
        "references": analyst.retrieve(finding),
        "limitation": "Guidance supports human review. It makes no changes and adds no findings.",
    }
