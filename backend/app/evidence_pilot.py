"""Run the synthetic deterministic review pilot. Independent grading remains separate."""
from collections import Counter
from pathlib import Path
from statistics import median
from time import perf_counter_ns
import json

from . import evidence_review as rules

FIXTURE = Path(__file__).resolve().parents[2] / "datasets" / "evidence-pilot.json"


def run(cases):
    results = []
    for case in cases:
        started = perf_counter_ns()
        records = case["records"]
        claim = next(rules.claims(records[0], records[1:]))
        answer = claim["value"] if claim["status"] == "Supported" else None
        elapsed = (perf_counter_ns() - started) / 1_000_000
        results.append({
            "case": case["id"], "category": case["category"], "eligible": case["eligible"],
            "status": claim["status"], "answer": answer,
            "matched_expected": claim["status"] == case["expected_status"] and answer == case["expected_answer"],
            "valid_locator": claim["locator"] == case["expected_locator"] and claim["revision_id"] == records[0]["revision_id"],
            "latency_ms": round(elapsed, 6),
        })
    durations = sorted(item["latency_ms"] for item in results)
    blocked = [item for item in results if not item["eligible"]]
    eligible = [item for item in results if item["eligible"]]
    return {
        "kind": "synthetic deterministic pilot", "dataset_digest": rules.digest(cases), "rules_version": rules.RULE_VERSION,
        "cases": len(results), "categories": dict(Counter(item["category"] for item in results)),
        "expected_match": [sum(item["matched_expected"] for item in results), len(results)],
        "valid_locator": [sum(item["valid_locator"] for item in results), len(results)],
        "eligible_returned": [sum(item["answer"] is not None for item in eligible), len(eligible)],
        "correct_abstention": [sum(item["answer"] is None for item in blocked), len(blocked)],
        "unsupported_published": sum(item["answer"] is not None and not item["matched_expected"] for item in results),
        "median_ms": median(durations), "p95_ms": durations[(95 * len(durations) + 99) // 100 - 1],
        "fallback": [0, len(results)], "providers": {"rules": "Run", "Ollama": "Not evaluated", "hybrid": "Not implemented"},
        "human_verified_claim_support": None, "independent_labels": None, "retrieval_recall_at_3": None,
        "useful_answer_rate": None, "results": results,
    }


if __name__ == "__main__":
    report = run(json.loads(FIXTURE.read_text(encoding="utf-8")))
    print(json.dumps(report, indent=2))
    raise SystemExit(report["expected_match"][0] != report["cases"])

