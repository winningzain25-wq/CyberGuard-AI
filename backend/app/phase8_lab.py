"""Run synthetic security checks and export a before/after verification demo."""
import argparse
from collections import Counter
from datetime import date
import json
from pathlib import Path

from . import assessment, finding_workflow, reports
from .artifact_engines import api_review, container_review, dependencies
from .captures import CaptureImport, review_capture
from .coverage import coverage
from .ml import impact

URL = "https://phase-eight.example/"
WEB_RULES = {"hsts", "csp", "mime", "cookie-secure", "cookie-httponly", "cookie-samesite"}
TLS_RULES = {"certificate-renewal"}
API_RULES = {"api-auth-documentation"}
CONFIG_RULES = {"compose-privileged", "compose-network_mode", "compose-pid"}
SECURE_HEADERS = [
    ("content-type", "text/html"), ("strict-transport-security", "max-age=31536000"),
    ("content-security-policy", "object-src 'none'; base-uri 'none'; default-src 'self'"),
    ("x-content-type-options", "nosniff"),
    ("set-cookie", "synthetic=fixture; Secure; HttpOnly; SameSite=Strict"),
]


def inspect(headers, cert=None):
    return assessment.inspect_response(URL, 200, headers, b"", cert, 0)


def api_contract(security):
    return json.dumps({"openapi": "3.1.0", "paths": {"/catalog": {"get": {"security": security}}},
                       "components": {"securitySchemes": {"reader": {"type": "http", "scheme": "bearer"}}}})


def fixture_metrics():
    fixtures = [
        ("secure-http", WEB_RULES, set(), inspect(SECURE_HEADERS)[0]),
        ("misconfigured-http", WEB_RULES, WEB_RULES,
         inspect([("content-type", "text/html"), ("set-cookie", "synthetic=fixture")])[0]),
        ("cookie-only-regression", WEB_RULES, {"cookie-httponly"},
         inspect([*SECURE_HEADERS[:-1], ("set-cookie", "synthetic=fixture; Secure; SameSite=Lax")])[0]),
        ("valid-saved-tls", TLS_RULES, set(),
         inspect(SECURE_HEADERS, {"notAfter": "Jan  1 00:00:00 2099 GMT"})[0]),
        ("expired-saved-tls", TLS_RULES, TLS_RULES,
         inspect(SECURE_HEADERS, {"notAfter": "Jan  1 00:00:00 2000 GMT"})[0]),
        ("declared-api-authentication", API_RULES, set(), api_review(api_contract([{"reader": []}])).findings),
        ("mandatory-auth-undeclared-in-contract", API_RULES, API_RULES, api_review(api_contract([])).findings),
        ("least-privilege-compose", CONFIG_RULES, set(), container_review('{"services":{"app":{"privileged":false}}}').findings),
        ("permissive-compose", CONFIG_RULES, CONFIG_RULES,
         container_review('{"services":{"app":{"privileged":true,"network_mode":"host","pid":"host"}}}').findings),
    ]
    benchmark = Counter(tp=0, fp=0, fn=0, tn=0)
    records = []
    for name, universe, expected, findings in fixtures:
        found = {item["rule"] for item in findings}
        counts = dict(tp=len(found & expected), fp=len(found - expected), fn=len(expected - found),
                      tn=len(universe - expected - found))
        benchmark.update(counts)
        records.append({"fixture": name, "expected": sorted(expected), "observed": sorted(found), **counts})
    inventory = dependencies(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"fixture-lib": "~1.0.0"}},
        "node_modules/fixture-lib": {"version": "1.0.0", "license": "MIT"}}})).fields
    return {"population": "controlled synthetic fixtures only", "counts": dict(benchmark),
            "precision": benchmark["tp"] / (benchmark["tp"] + benchmark["fp"]),
            "recall": benchmark["tp"] / (benchmark["tp"] + benchmark["fn"]),
            "inventory_matches": [(row["name"], row["version"], row["direct"])
                                  for row in inventory["components"]] == [("fixture-lib", "1.0.0", True)],
            "fixtures": records}


def captures():
    common = {"url": URL, "method": "GET", "status": 200, "html": True}
    earlier = {**common, "collected_at": "2025-01-01T00:00:00Z", "headers": [], "cookies": [["samesite"]]}
    later = {**common, "collected_at": "2025-01-02T00:00:00Z",
             "headers": ["strict-transport-security", "content-security-policy", "x-content-type-options"],
             "cookies": [["secure", "httponly", "samesite"]]}
    return [review_capture(CaptureImport.model_validate({"project": "Synthetic Phase 8 demo", "responses": [value]}))
            for value in (earlier, later)]


def demonstrate():
    baseline, corrected = captures()
    model = impact.load()
    suggestions = {item["id"]: impact.finding_prediction(item, model) for item in baseline["findings"]}
    for item in baseline["findings"]:
        finding_workflow.assignment(item, 0, "Owner 1", date(2099, 1, 1))
        finding_workflow.transition(item, 1, "In progress")
        finding_workflow.transition(item, 2, "Ready for verification")
        finding_workflow.verify(item, baseline, corrected, 3)
    return baseline, corrected, suggestions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    metrics = fixture_metrics()
    baseline, corrected, suggestions = demonstrate()
    args.output.mkdir(parents=True, exist_ok=False)
    for name, job in (("before-with-retest", baseline), ("after", corrected)):
        advisory = {"findings": suggestions, "status_label": "Local synthetic sample",
                    "limitation": impact.ADVISORY} if job is baseline else None
        for kind, executive in (("json", False), ("html", False), ("pdf", False), ("pdf", True)):
            data, _ = reports.render(job, kind, executive=executive, impact_advisory=advisory, include_verification=True)
            (args.output / (name + (".executive" if executive else "") + "." + kind)).write_bytes(data)
    (args.output / "fixture-metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf8")
    summary = {"requests": sum(job["requests"] for job in (baseline, corrected)),
               "before": len(baseline["findings"]), "after": len(corrected["findings"]),
               "verified_retests": sum(row["remediation_task"]["state"] == "Verified" for row in baseline["findings"]),
               "impact_suggestions": sum(bool(row["category"]) for row in suggestions.values()),
               "before_controls": coverage(baseline), "after_controls": coverage(corrected)}
    (args.output / "demo-results.json").write_text(json.dumps(summary, indent=2), encoding="utf8")
    print(json.dumps({**metrics["counts"], "precision": metrics["precision"], "recall": metrics["recall"],
                      "verified_retests": summary["verified_retests"]}))
    return 1 if metrics["counts"]["fp"] or metrics["counts"]["fn"] or not metrics["inventory_matches"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
