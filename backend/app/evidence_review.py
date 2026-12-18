"""Deterministic review of allowlisted fields from already saved assessments."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from typing import Literal
from uuid import UUID

Environment = Literal["Public", "Private", "Localhost", "Undeployed", "Unknown", "Demo"]

RULE_VERSION = "saved-facts-1"
TEMPLATES = {
    "request_count": ("Recorded HTTP requests", "/requests"),
    "response_count": ("Recorded response entries", "/responses"),
    "observation_count": ("Recorded observations", "/findings"),
    "artifact_digest": ("Source-reported artifact digest", "/artifact/sha256"),
}
HTTP_PROFILES = {"quick": "Public", "comprehensive": "Public", "private": "Private"}
FINISHED = {"Complete", "Stopped", "Failed"}
SEVERITIES = {"Critical", "High", "Medium", "Low", "Info"}


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def digest(value):
    return sha256(canonical(value).encode()).hexdigest()


def utc(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(timezone.utc).isoformat() if parsed.tzinfo else None
    except (OverflowError, ValueError):
        return None


def now():
    return datetime.now(timezone.utc).isoformat()


def provenance(job, declared=None):
    profile = job.get("profile")
    if profile == "demo":
        return "Demo", "Offline demo"
    if job.get("artifact"):
        return "Undeployed", "Offline artifact"
    if profile == "capture":
        if declared not in (None, "Unknown", "Public", "Private", "Localhost"):
            raise ValueError("Choose a capture environment compatible with recorded HTTP evidence.")
        return declared or "Unknown", "Offline capture"
    if job.get("local_lab") and profile == "private":
        return "Localhost", "Saved HTTP assessment"
    return HTTP_PROFILES.get(profile, "Unknown"), "Saved HTTP assessment" if profile in HTTP_PROFILES else "Unknown"


def summarize(job, declared=None):
    try:
        job_id = str(UUID(job["id"]))
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise ValueError("Saved record needs a valid assessment ID.") from error
    if job.get("status") not in FINISHED:
        raise ValueError("Select a finished saved assessment.")
    project = job.get("project")
    if not isinstance(project, str) or not project.strip():
        raise ValueError("Saved record has no project scope.")
    target = job.get("target")
    if not isinstance(target, str) or not target:
        raise ValueError("Saved record has no resource scope.")
    environment, method = provenance(job, declared)
    if declared not in (None, "Unknown", environment):
        raise ValueError("Declared environment conflicts with the saved profile.")
    fields = {}
    requests = job.get("requests")
    if type(requests) is int and requests >= 0:
        fields["request_count"] = requests
    for field, key in (("response_count", "responses"), ("observation_count", "findings")):
        if isinstance(job.get(key), list):
            fields[field] = len(job[key])
    artifact = job.get("artifact")
    if isinstance(artifact, dict):
        value = artifact.get("sha256")
        if isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value):
            fields["artifact_digest"] = value
    applicable = list(TEMPLATES) if environment == "Undeployed" else list(TEMPLATES)[:-1]
    if isinstance(job.get("findings"), list):
        for index, finding in enumerate(job["findings"]):
            key = f"observation-{index + 1}-severity"
            applicable.append(key)
            severity = finding.get("severity") if isinstance(finding, dict) else None
            if isinstance(severity, str) and severity in SEVERITIES:
                fields[key] = severity
    # Path identities remain local. A scope comparison never exports raw URLs or paths.
    paths = {entry["url"] for entry in job.get("responses", []) or []
             if isinstance(entry, dict) and isinstance(entry.get("url"), str)}
    engine_version = artifact.get("engine", {}).get("version") if isinstance(artifact, dict) else None
    engine_version = engine_version if isinstance(engine_version, str) and re.fullmatch("[0-9.-]{1,32}", engine_version) else None
    return {
        "assessment_id": job_id, "project_key": digest(project), "environment": environment, "input_method": method,
        "scope_key": digest([target, job.get("profile"), sorted(job.get("exclusions") or [])]),
        "profile": job.get("profile") if job.get("profile") in {*HTTP_PROFILES, "capture", "demo"} else "Artifact" if artifact else "Unknown",
        "created_at": utc(job.get("created")), "collection_time": utc(job.get("collection_time")),
        "fields": fields, "applicable": applicable, "engine_version": engine_version,
        "path_keys": sorted(digest(path) for path in paths), "sample_complete": job["status"] == "Complete",
        "source_limited": bool(job.get("errors")),
    }


def claims(record, rivals=(), earliest=None):
    for key in record["applicable"]:
        if key in TEMPLATES:
            label, locator = TEMPLATES[key]
        else:
            number = int(key.split("-")[1])
            label, locator = f"Source-reported severity for observation {number}", f"/findings/{number - 1}/severity"
        value = record["fields"].get(key)
        collection = record["collection_time"]
        conflicting = [
            other["revision_id"] for other in rivals
            if collection and other["collection_time"] == collection
            and other["source_digest"] != record["source_digest"]
            and key in TEMPLATES and key in other["fields"] and other["fields"][key] != value
        ] if key in record["fields"] else []
        if conflicting:
            status, reason = "Conflicting", "Comparable records for the same collection time disagree."
        elif key not in record["fields"] or not record["created_at"]:
            status, reason = "Insufficient", "Provide the missing saved field or a valid record timestamp."
        elif earliest and collection is None:
            status, reason = "Insufficient", "Provide the collection time to check the requested date range."
        elif earliest and datetime.fromisoformat(collection) < datetime.fromisoformat(earliest):
            status, reason = "Historical only", "The collection time falls before the requested window."
        else:
            status, reason = "Supported", "The saved field directly supplies this value."
        yield {
            "id": key, "statement_id": record["revision_id"] + ":" + key, "label": label, "status": status,
            "reason": reason, "value": value, "locator": locator, "revision_id": record["revision_id"],
            "contradicts": sorted(conflicting),
        }


def compare_records(baseline, current):
    if any(baseline[key] != current[key] for key in
           ("project_key", "environment", "scope_key", "profile", "input_method", "engine_version")):
        raise ValueError("Records differ in project, environment, resource scope, profile, input method or recorded engine version.")
    if not baseline["sample_complete"] or not current["sample_complete"]:
        raise ValueError("Compare completed samples only.")
    if not baseline["created_at"] or not current["created_at"] or baseline["created_at"] >= current["created_at"]:
        raise ValueError("Select an earlier baseline and a later sample with recorded timestamps.")
    return {
        "baseline_revision": baseline["revision_id"], "current_revision": current["revision_id"],
        "coverage": "Changed" if baseline["path_keys"] != current["path_keys"] else "Recorded path sets match",
        "unavailable_paths": len(set(baseline["path_keys"]) - set(current["path_keys"])),
        "new_paths": len(set(current["path_keys"]) - set(baseline["path_keys"])),
        "limitations": ["Missing paths have no comparable record in the current sample.",
                        "Coverage and source rule versions can be incomplete in saved records."],
    }

