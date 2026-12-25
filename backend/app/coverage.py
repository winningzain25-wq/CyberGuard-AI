"""Versioned ASVS sample coverage backed by existing observation IDs."""

from dataclasses import dataclass

from .control_verification import control_result

ASVS_REF = "https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en"
HTTP_MODES = {"quick", "comprehensive", "private", "capture", "demo"}


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    signal: str
    missing: str
    guidance: str


CONTROLS = (
    Control("3.3.1", "Secure cookie configuration", "cookie", "cookie-secure",
            "Sampled cookie flags do not establish naming prefixes or application-wide coverage."),
    Control("3.3.2", "SameSite attributes", "cookie", "cookie-samesite",
            "Attribute presence does not establish whether the value is appropriate for the session."),
    Control("3.3.4", "HttpOnly attributes", "cookie", "cookie-httponly",
            "Cookie sensitivity and alternative means of exposure require manual review."),
    Control("3.4.1", "HSTS headers", "https", "hsts",
            "Coverage is limited to sampled responses. Header age and subdomain policy require appropriate evidence."),
    Control("3.4.2", "CORS policy", "cors", "cors-wildcard",
            "Passive headers cannot establish trusted-origin enforcement or response data sensitivity."),
    Control("3.4.3", "Content Security Policy", "html", "csp",
            "Observed header presence does not establish directive quality or all required policy features."),
    Control("3.4.4", "Content type sniffing protection", "html", "mime",
            "Review is limited to responses sampled by the analyzer."),
    Control("12.2.1", "Encrypted external HTTP connectivity", "http-transport", "cleartext",
            "Available protocol observations cover the selected resource and request path only."),
    Control("12.2.2", "Trusted external TLS certificates", "certificate", "tls-verification",
            "Trust is evaluated against the local trust store for the negotiated hostname."),
)


def sample_matches(control, response):
    headers = response.get("headers", {})
    return {
        "cookie": bool(response.get("cookies")),
        "https": response.get("url", "").startswith("https://"),
        "html": "text/html" in headers.get("content-type", "").lower(),
        "cors": "access-control-allow-origin" in headers,
        "http-transport": response.get("duration") is not None,
        "certificate": bool(response.get("certificate")),
    }[control.signal]


def coverage(job):
    controls = []
    available = job["profile"] in HTTP_MODES and job["status"] == "Complete"
    for control in CONTROLS:
        evidence = [
            item for item in job["findings"]
            if item.get("rule") == control.missing
            or ("rule" not in item and item["id"].startswith(control.missing + "-"))
        ] if available else []
        matched = [response for response in job["responses"] if sample_matches(control, response)] if available else []
        if control.signal in {"http-transport", "certificate"} and (job["profile"] in {"capture", "demo"} or job.get("local_lab")):
            evidence = []
            matched = []
        if evidence and control.signal in {"https", "html", "http-transport", "certificate"}:
            status = "Failed in sample"
        elif matched or evidence:
            status = "Partially verified"
        else:
            status = "Not tested"
        controls.append({
            "id": "v5.0.0-" + control.id, "title": control.title, "status": status,
            "evidence": [item["id"] for item in evidence], "samples": len(matched), "limitation": control.guidance,
            "verification": control_result(job, control.missing, available),
        })
    return {"standard": "OWASP ASVS 5.0.0", "reference": ASVS_REF, "controls": controls,
            "verification_version": "saved-configuration-1", "limitation": "States describe sampled configuration checks, not full requirement or application conformance."}


def compare(baseline, current):
    if baseline["id"] == current["id"] or any(job["status"] != "Complete" for job in (baseline, current)):
        raise ValueError("Select two distinct completed assessments.")
    if any(baseline[key] != current[key] for key in ("project", "profile", "target")) or set(baseline.get("exclusions", [])) != set(current.get("exclusions", [])):
        raise ValueError("Compared assessments must share the asset, project, assessment mode and scope exclusions.")
    baseline_engine = baseline.get("artifact", {}).get("engine")
    current_engine = current.get("artifact", {}).get("engine")
    if baseline_engine != current_engine:
        raise ValueError("Use artifacts assessed with the same engine version.")
    earlier = {item["id"]: item for item in baseline["findings"]}
    later = {item["id"]: item for item in current["findings"]}
    observed = set((item["url"], item["method"]) for item in current["responses"])
    earlier_urls = {item["url"] for item in baseline["responses"]}
    absent = []
    out_of_scope = []
    for key in sorted(earlier.keys() - later.keys()):
        item = earlier[key]
        method = item["method"].split(" · ", 1)[0] if " · " in item["method"] else "GET"
        sampled = (item["resource"], method) in observed
        passive_untested = item.get("source_kind") == "current-passive-exchange" and (
            current.get("zap_sync", {}).get("state") != "analyzed"
        )
        destination = out_of_scope if current["profile"] == "zap-passive" or passive_untested or (
            item["resource"] in earlier_urls and not sampled
        ) else absent
        destination.append(item)
    return {
        "baseline": baseline["id"], "current": current["id"],
        "new": [later[key] for key in sorted(later.keys() - earlier.keys())],
        "persistent": [later[key] for key in sorted(later.keys() & earlier.keys())],
        "absent": absent, "out_of_scope": out_of_scope,
        "limitation": "An observation absent from new evidence does not establish that remediation was verified.",
    }
