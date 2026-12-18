
"""Explicitly enabled, offline research endpoint for CWE impact triage."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from . import impact

router = APIRouter(prefix="/api/ml", tags=["Experimental local ML"])


class Description(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    description: str = Field(min_length=25, max_length=impact.MAX_DESCRIPTION)


@router.post("/impact")
def suggest_impact(body: Description):
    if not impact.enabled():
        raise HTTPException(404, "The experimental local impact classifier is disabled.")
    model = impact.available_model()
    if model is None:
        raise HTTPException(503, "The local impact model artifact is unavailable.")
    return impact.classify(body.description, model)
