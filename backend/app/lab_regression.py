"""Record local operator review against paired read-only laboratory observations."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .coverage import compare
from .jobs import now


class LabReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    baseline: str = Field(min_length=1, max_length=36)
    decision: Literal["reviewed", "needs-follow-up"]
    note: str = Field(min_length=1, max_length=600)


def valid_sample(job):
    responses = job["responses"]
    return (
        job.get("local_lab") is True and job["profile"] == "private" and job["status"] == "Complete"
        and job["requests"] == job["attempts"] == 1 and len(responses) == 1
        and responses[0]["url"] == job["target"] and responses[0]["method"] == "GET"
        and 200 <= responses[0]["status"] < 300
    )


def record_review(baseline, current, request):
    if not valid_sample(baseline) or not valid_sample(current):
        raise ValueError("Operator review requires two successful registered laboratory samples.")
    if baseline["created"] >= current["created"]:
        raise ValueError("Choose a baseline recorded before the current assessment.")
    result = compare(baseline, current)
    note = request.note.strip()
    if not note:
        raise ValueError("Enter a review note.")
    reviews = current.setdefault("lab_reviews", [])
    if len(reviews) >= 20:
        raise ValueError("This assessment has reached its operator review limit.")
    review = {
        "baseline": baseline["id"], "current": current["id"], "time": now(),
        "decision": request.decision, "note": note,
        "counts": {key: len(result[key]) for key in ("new", "persistent", "absent", "out_of_scope")},
    }
    reviews.append(review)
    return review
