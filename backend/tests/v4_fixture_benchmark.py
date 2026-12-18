"""Measure designated configuration rules on fixed synthetic response cases."""

import json
from collections import Counter
from itertools import product

from backend.app.assessment import inspect_response

RULES = ("hsts", "csp", "mime", "cookie-secure", "cors-wildcard")
RESOURCE = "https://assessment.example/"


def evaluate():
    counts = {rule: Counter() for rule in RULES}
    sample_count = 0
    for hsts, csp, mime, secure, wildcard in product((False, True), repeat=len(RULES)):
        sample_count += 1
        headers = [("Content-Type", "text/html"), ("Set-Cookie", "fixture=demo; HttpOnly; SameSite=Lax" + ("; Secure" if secure else ""))]
        for present, name, value in (
            (hsts, "Strict-Transport-Security", "max-age=31536000"),
            (csp, "Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'"),
            (mime, "X-Content-Type-Options", "nosniff"),
            (wildcard, "Access-Control-Allow-Origin", "*"),
        ):
            if present:
                headers.append((name, value))
        expected = dict(zip(RULES, (not hsts, not csp, not mime, not secure, wildcard), strict=True))
        findings, _ = inspect_response(RESOURCE, 200, headers, b"<p>Fixture</p>", None, 1)
        predicted = {item["rule"] for item in findings}
        for rule, truth in expected.items():
            outcome = ("t" if (rule in predicted) == truth else "f") + ("p" if rule in predicted else "n")
            counts[rule][outcome] += 1
    aggregate = sum(counts.values(), Counter())
    return {
        "cases": sample_count,
        "rules": {rule: {key: count[key] for key in ("tp", "tn", "fp", "fn")} for rule, count in counts.items()},
        "aggregate": {key: aggregate[key] for key in ("tp", "tn", "fp", "fn")},
        "precision": aggregate["tp"] / (aggregate["tp"] + aggregate["fp"]),
        "recall": aggregate["tp"] / (aggregate["tp"] + aggregate["fn"]),
        "false_positive_rate": aggregate["fp"] / (aggregate["fp"] + aggregate["tn"]),
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
