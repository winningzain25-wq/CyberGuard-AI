"""Retrieve versioned local guidance separately from saved-field facts."""
from functools import lru_cache
import json
import re

from . import analyst
from .evidence_review import canonical, digest

QUERIES = {
    "request_count": "http transport request evidence",
    "response_count": "http response security headers",
    "observation_count": "review validate evidence applicability",
    "artifact_digest": "artifact input validation",
}


def terms(text):
    return set(re.findall(r"[a-z0-9]+", text.lower()))


@lru_cache(maxsize=2)
def index(content):
    entries = json.loads(content)
    return tuple((item, terms(" ".join([item["title"], *item["categories"], item["summary"]])))
                 for item in entries if item.get("id") and item.get("curated_version"))


def retrieve(query):
    content = canonical(analyst.articles())
    keywords = terms(query)
    matches = [(len(words & keywords), item) for item, words in index(content) if words & keywords]
    matches.sort(key=lambda match: (-match[0], match[1]["id"]))
    return digest(json.loads(content)), [{
        "article_id": item["id"], "version": item["curated_version"], "title": item["title"],
        "source": item["url"], "guidance": item["summary"],
    } for _, item in matches[:3]]


def explain(inspection, claim_id):
    claim = next((item for item in inspection["claims"] if item["id"] == claim_id), None)
    if claim is None:
        raise KeyError("Claim is unavailable in the selected revision.")
    index_digest, guidance = retrieve(QUERIES.get(claim_id, "evidence observation review"))
    source = inspection["record"]
    fact = None
    if claim["status"] == "Supported":
        fact = {"label": claim["label"], "value": claim["value"], "field": claim["locator"],
                "statement_id": claim["statement_id"], "revision_id": claim["revision_id"],
                "assessment_id": source["assessment_id"], "collection_time": source["collection_time"],
                "recorded_time": source["created_at"], "environment": source["environment"]}
    return {
        "mode": "Rules and local keyword retrieval", "current_revision": inspection["current"],
        "evidence_status": claim["status"], "fact": fact, "guidance": guidance,
        "knowledge_index_digest": index_digest,
        "unknowns": [claim["reason"]] if fact is None else [],
        "interpretation": "The statement describes a saved field within the evidence scope.",
    }

