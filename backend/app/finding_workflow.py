
"""Finding-scoped remediation and duplicate decisions stored with the assessment."""
from datetime import date, datetime, timezone
from enum import Enum
import re

from .coverage import compare
from .control_verification import cookie_signal
from .evidence_review import utc
from .jobs import now

CONTROLS = {
    "Referrer policy permits broader metadata sharing": ("referrer-policy", "referrer-policy"),
    "Cookie issued without Secure": ("cookie-secure", "secure"),
    "Cookie issued without HttpOnly": ("cookie-httponly", "httponly"),
    "Cookie issued without explicit SameSite": ("cookie-samesite", "samesite"),
    "HSTS policy absent": ("hsts", "strict-transport-security"),
    "Content Security Policy header absent": ("csp", "content-security-policy"),
    "Content type sniffing protection absent": ("mime", "x-content-type-options"),
}
TRANSITIONS = {
    "Open": {"In progress"},
    "In progress": {"Open", "Ready for verification"},
    "Ready for verification": {"In progress"},
    "Verified": {"In progress"},
}


class Conflict(ValueError):
    pass


class Result(str, Enum):
    VERIFIED = "Verified in retest"
    PERSISTS = "Observation persists"
    INSUFFICIENT = "Insufficient retest evidence"


def check_version(record, version):
    if record.get("version", 0) != version:
        raise Conflict("This finding workflow changed. Reload the assessment and retry.")


def event(record, action, **details):
    record["version"] += 1
    record["history"].append({"version": record["version"], "time": now(), "action": action, **details})


def assignment(finding, version, owner, due):
    record = finding.get("remediation_task")
    check_version(record or {}, version)
    if record and record["state"] == "Verified":
        raise Conflict("Reopen the verified task before changing its assignment.")
    deadline = due.isoformat()
    if record and (record["owner"], record["due"]) == (owner, deadline):
        return
    if record is None:
        record = {"version": 0, "state": "Open", "history": []}
        finding["remediation_task"] = record
    record.update(owner=owner, due=deadline)
    event(record, "Assignment saved", owner=owner, due=deadline)


def overdue(record, today=None):
    return record["state"] != "Verified" and date.fromisoformat(record["due"]) < (
        today or datetime.now(timezone.utc).date()
    )


def transition(finding, version, state):
    record = finding.get("remediation_task")
    if record is None:
        raise Conflict("Assign remediation before changing its state.")
    check_version(record, version)
    previous = record["state"]
    if state == previous:
        return
    if state not in TRANSITIONS[previous]:
        raise Conflict("This remediation state transition is not allowed.")
    record["state"] = state
    event(record, "State changed", previous=previous, state=state)


def control_key(finding):
    item = CONTROLS.get(finding.get("title"))
    if item and finding.get("rule") in (None, item[0]):
        return item
    return None


def signal(response, rule, header):
    # Existing evidence stores CSP presence and a redacted value, not policy quality.
    headers = response.get("headers")
    status = response.get("status")
    if not isinstance(headers, dict) or type(status) is not int or not 200 <= status < 300:
        return None
    if rule == "referrer-policy":
        state = response.get("live_policy_checks", {}).get(header, {}).get("state")
        return state == "pass" if state in {"pass", "fail"} else None
    if rule.startswith("cookie-"):
        return cookie_signal(response, header)
    if rule == "hsts" and not response["url"].startswith("https://"):
        return None
    if rule != "hsts" and "text/html" not in str(headers.get("content-type", "")).lower():
        return None
    if rule == "mime":
        return str(headers.get(header, "")).strip().lower() == "nosniff"
    value = headers.get(header)
    if rule == "hsts" and value and value != "[present; value omitted]":
        age = re.search(r"(?:^|;)\s*max-age\s*=\s*([0-9]+)\s*(?:;|$)", str(value), re.I)
        return bool(age and age[1].lstrip("0"))
    return bool(value)


def evidence_clock(job, response):
    value = response.get("collected_at")
    if value is None and job["profile"] != "capture":
        value = job.get("created")
    return utc(value)


def retest(finding, baseline, current):
    compare(baseline, current)
    if baseline.get("local_lab", False) != current.get("local_lab", False):
        raise ValueError("The retest must share the original assessment environment.")
    if baseline["profile"] not in {"quick", "comprehensive", "private", "capture"}:
        return Result.INSUFFICIENT, {"reason": "This assessment mode has no supported response retest."}

    control = control_key(finding)
    if control is None:
        return Result.INSUFFICIENT, {"reason": "This finding type has no comparable saved control check."}
    rule, header = control
    resource = finding["resource"]
    method = finding.get("method", "").split(" ", 1)[0]
    if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
        method = "GET"
    def matching(job):
        return [(index, row) for index, row in enumerate(job["responses"])
                if row.get("url") == resource and row.get("method") == method]

    before, after = matching(baseline), matching(current)
    if len(before) != 1 or len(after) != 1 or signal(before[0][1], rule, header) is not False:
        return Result.INSUFFICIENT, {"reason": "The original and later samples must each contain one comparable response."}
    index, response = after[0]
    first, second = evidence_clock(baseline, before[0][1]), evidence_clock(current, response)
    if not first or not second:
        return Result.INSUFFICIENT, {"reason": "Comparable response collection times were not recorded."}
    if second <= first:
        raise ValueError("The retest requires a later recorded collection time.")
    cookie = rule.startswith("cookie-")
    if cookie and before[0][1].get("cookies") != response.get("cookies"):
        return Result.INSUFFICIENT, {"reason": "Saved cookie counts differ. Collect comparable cookie metadata."}
    observed = signal(response, rule, header)
    if observed is None:
        return Result.INSUFFICIENT, {"reason": "The later response does not establish that this check applies."}
    evidence_field = "cookie_policy" if cookie else "live_policy_checks" if rule == "referrer-policy" else "headers"
    receipt = {
        "baseline_pointer": f"/responses/{before[0][0]}/{evidence_field}/{header}",
        "retest_pointer": f"/responses/{index}/{evidence_field}/{header}",
        "method": method, "http_status": response["status"], "header": header, "retest_collected_at": second,
        "expected_header_observed": observed,
    }
    if cookie:
        receipt["limitation"] = "Saved flag counts only. Cookie identity and policy values were not recorded."
    still_observed = any(row["resource"] == resource and control_key(row) == control for row in current["findings"])
    if observed and still_observed:
        return Result.INSUFFICIENT, {**receipt, "reason": "Saved finding and response evidence disagree."}
    return (Result.VERIFIED if observed else Result.PERSISTS), receipt


def verify(finding, baseline, current, version):
    record = finding.get("remediation_task")
    if record is None or record["state"] != "Ready for verification":
        raise Conflict("Set the task to Ready for verification first.")
    check_version(record, version)
    result, evidence = retest(finding, baseline, current)
    if result == Result.VERIFIED:
        last = next((change["evidence"].get("retest_collected_at") for change in reversed(record["history"])
                     if change.get("result") == Result.VERIFIED.value), None)
        if last and evidence["retest_collected_at"] <= last:
            raise Conflict("A reopened task requires more recent retest evidence.")
        record["state"] = "Verified"
    event(record, "Retest reviewed", result=result.value, retest_id=current["id"], evidence=evidence)


def link_duplicate(job, finding, primary, version):
    record = finding.get("duplicate_review", {"version": 0, "history": [], "primary_id": None})
    check_version(record, version)
    if record["primary_id"] == primary:
        return
    if primary is not None:
        targets = {item["id"]: item for item in job["findings"]}
        if primary == finding["id"] or primary not in targets:
            raise ValueError("Select another finding from the same assessment.")
        if targets[primary].get("duplicate_review", {}).get("primary_id") or any(
            item.get("duplicate_review", {}).get("primary_id") == finding["id"] for item in targets.values()
        ):
            raise Conflict("A primary finding cannot be linked to another duplicate.")
    old = record["primary_id"]
    record["primary_id"] = primary
    event(record, "Duplicate linked" if primary else "Duplicate link removed", previous=old, primary_id=primary)
    finding["duplicate_review"] = record
