
"""Read-only historical findings inventory and label-only public benchmark adapter."""
from collections import Counter
from contextlib import closing
import csv
from hashlib import sha256
import json
import re
import sqlite3
from urllib.parse import urlsplit
from uuid import UUID

from . import dataset as data

REVISION = "7be342d3812ddc5f41f502b37ef18e938c26358d"
BENCHMARK_FILE = "expectedresults-1.2.csv"
BENCHMARK_SHA256 = "1809f6a690c6cf7dd6685df6ebe2eef8fe3ca93d19a7ca0ce45987ca4f5d78e1"
LICENSE_SHA256 = "c03cea027b4b40e4402fabd08557736727ec3d5bc54ad64ab6472de432198cad"
BENCHMARK_BASE = f"https://raw.githubusercontent.com/OWASP-Benchmark/BenchmarkJava/{REVISION}"
BENCHMARK_COLUMNS = ("# test name", "category", "real vulnerability", "cwe")
HEADER_CHECKS = {
    "HSTS policy absent": ("hsts", "transport", "strict-transport-security", "Review whether the saved HTTPS response lacks an HSTS header."),
    "Content Security Policy header absent": ("csp", "headers", "content-security-policy", "Review whether the saved HTML response lacks a Content Security Policy header."),
    "Content type sniffing protection absent": ("mime", "headers", "x-content-type-options", "Review whether the saved HTML response lacks the expected nosniff directive."),
}
DISPLAY_CATEGORIES = {"Headers", "Cookies", "Transport", "API contract", "Imported evidence", "Infrastructure", "Source code"}
DISPLAY_LEVELS = {"Critical", "High", "Medium", "Low", "Info"}
CAPTURE_FIXTURES = {"northstar-training.example", "training.example"}


def historical_jobs(path):
    # SQLite mode=ro includes committed WAL history without permitting DB writes.
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        return [json.loads(row[0]) for row in db.execute("SELECT data FROM assessments ORDER BY id")]


def hostname(value):
    try:
        return urlsplit(value).hostname
    except (ValueError, TypeError):
        return None


def provenance(job):
    profile = job["profile"]
    if profile == "demo" or (profile == "capture" and hostname(job.get("target")) in CAPTURE_FIXTURES):
        return "documented_fixture"
    if profile == "capture" or job.get("artifact"):
        return "external_or_unknown"
    if isinstance(job.get("requests"), int) and job["requests"] > 0:
        return "recorded_network"
    return "no_request_recorded"


def finding_key(finding):
    return (finding.get("rule") or finding.get("id") or "unknown", finding.get("resource") or "")


def exact_matches(job, finding):
    if not isinstance(finding.get("resource"), str):
        return []
    return [i for i, response in enumerate(job.get("responses", ())) if response.get("url") == finding["resource"]]


def inventory(jobs):
    findings = [(job, item) for job in jobs for item in job.get("findings", ())]
    combinations = Counter(finding_key(item) for _, item in findings)
    scopes = Counter(
        (item["profile"], item.get("target"), tuple(sorted(set(item.get("exclusions", ())))))
        for item in jobs
    )
    sources = Counter("external_import" if item.get("artifact") else "cyberguard"
                      for item, _ in findings)
    category = Counter(item["category"] if item.get("category") in DISPLAY_CATEGORIES else "Other"
                       for _, item in findings)
    severity = Counter(item["severity"] if item.get("severity") in DISPLAY_LEVELS else "Unknown"
                       for _, item in findings)
    return {
        "assessments": len(jobs), "findings": len(findings),
        "distinct_workspace_names": len({job.get("project") for job in jobs}),
        "distinct_recorded_hosts": len({host for job in jobs if (host := hostname(job.get("target")))}),
        "distinct_nonfixture_hosts": len({host for job in jobs if provenance(job) != "documented_fixture"
                                            and (host := hostname(job.get("target")))}),
        "repeat_scope_occurrences": len(jobs) - len(scopes),
        "unique_rule_resource_keys": len(combinations),
        "repeated_finding_keys": sum(count > 1 for count in combinations.values()),
        "occurrences_beyond_first_finding_key": sum(count - 1 for count in combinations.values()),
        "candidate_duplicate_pairs": sum(count * (count - 1) // 2 for count in combinations.values()),
        "finding_categories": dict(category), "reported_severity": dict(severity), "source_tools": dict(sources),
        "assessment_provenance": dict(Counter(provenance(job) for job in jobs)),
        "finding_provenance": dict(Counter(provenance(job) for job, _ in findings)),
        "finding_evidence_notes": sum(bool(item.get("evidence")) for _, item in findings),
        "exact_response_match": sum(len(exact_matches(job, item)) == 1 for job, item in findings),
        "review_history_present": sum(bool(item.get("history")) for _, item in findings),
        "independently_confirmed_projects": 0,
    }


def dossier(job, finding, index):
    if provenance(job) != "recorded_network" or job["status"] != "Complete":
        return None, "fixture_unknown_or_unfinished"
    check = HEADER_CHECKS.get(finding.get("title"))
    if check is None:
        return None, "no_independent_metadata_projection"
    matches = exact_matches(job, finding)
    if len(matches) != 1:
        return None, "missing_or_ambiguous_response"
    response_index = matches[0]
    sample = job["responses"][response_index]
    headers = sample.get("headers")
    status = sample.get("status")
    if (not isinstance(headers, dict) or type(status) is not int or not 100 <= status <= 599
            or sample.get("method") not in {"GET", "HEAD"}):
        return None, "invalid_response_metadata"
    _, _, header, question = check
    html_type = headers.get("content-type")
    is_html = "text/html" in html_type.lower() if isinstance(html_type, str) else None
    value = headers.get(header)
    nosniff = value.strip().lower() == "nosniff" if header == "x-content-type-options" and isinstance(value, str) else None
    return {
        "question": question, "https_recorded": finding["resource"].startswith("https://"),
        "html_response": is_html, "http_status": status, "method": sample["method"],
        "header_name_present_in_saved_metadata": header in headers, "nosniff_directive_recorded": nosniff,
        "limitation": "Saved metadata only. Check applicability and mark insufficient when scope or evidence is unclear.",
    }, (index, response_index)


def candidate_records(jobs, key):
    rows, material, excluded = [], {}, Counter()
    for job in jobs:
        for index, finding in enumerate(job.get("findings", ())):
            evidence, locator = dossier(job, finding, index)
            if evidence is None:
                excluded[locator] += 1
                continue
            stable_rule, category, _, _ = HEADER_CHECKS[finding["title"]]
            assessment = str(UUID(job["id"]))
            issue = sha256(data.canonical([stable_rule, finding["resource"]]).encode()).hexdigest()
            source = {
                "record_id": f"{assessment}:{index}", "source_report_id": assessment,
                # Workspace names and hostnames alone cannot establish independent ownership.
                "project_group_id": "historical_local_unverified_family", "finding_group_id": issue,
                "finding_category": category, "evidence_type": "http_metadata",
                "evidence_available": True, "source_tool": "cyberguard",
            }
            row = data.normalized(source, "historical_header_pilot", "approved", key)
            rows.append(row)
            material[row.record_id] = (evidence, {
                "assessment_id": assessment, "finding_pointer": f"/findings/{locator[0]}",
                "response_pointer": f"/responses/{locator[1]}",
            })
    return sorted(rows, key=lambda row: row.record_id), material, dict(excluded)


def benchmark_rows(path, key):
    """Map only the defensive cookie-policy slice of the expected-results CSV."""
    normalized, labels, counts = [], [], Counter()
    seen = set()
    if path.stat().st_size > 2 * 1024 * 1024:
        raise data.SourceError("benchmark_file_too_large")
    with path.open(encoding="utf-8-sig", newline="") as handle:
        rows = csv.reader(handle)
        if tuple(value.strip().lower() for value in next(rows, [])[:4]) != BENCHMARK_COLUMNS:
            raise data.SourceError("unexpected_benchmark_csv_header")
        for row in rows:
            if len(row) != 4:
                raise data.SourceError("malformed_benchmark_csv_row")
            name, category, value, cwe = [field.strip() for field in row]
            if (not re.fullmatch(r"BenchmarkTest[0-9]{5}", name) or value not in {"true", "false"}
                    or not cwe.isascii() or not cwe.isdecimal() or name in seen):
                raise data.SourceError("invalid_or_duplicate_benchmark_row")
            seen.add(name)
            if category != "securecookie":
                counts["out_of_scope_category"] += 1
                continue
            if cwe != "614":
                raise data.SourceError("unexpected_benchmark_category_key")
            record = data.normalized({
                "record_id": name, "source_report_id": "owasp-java-expected-1.2",
                "project_group_id": "owasp-java-benchmark", "finding_group_id": name,
                "finding_category": "cookies", "cwe_id": "CWE-614", "evidence_type": "none",
                "evidence_available": False, "source_tool": "other",
            }, "owasp_java_12", "benchmark", key)
            normalized.append(record)
            labels.append({
                "record_id": record.record_id, "label_source": "published_benchmark",
                "source_field": "real vulnerability", "source_boolean": value == "true",
                "eligible_ground_truth": False, "source_version": "1.2",
            })
    if not seen:
        raise data.SourceError("empty_benchmark_csv")
    counts.update({"original": len(seen), "normalized": len(normalized),
                   "publisher_true": sum(label["source_boolean"] for label in labels),
                   "publisher_false": sum(not label["source_boolean"] for label in labels)})
    return sorted(normalized, key=lambda row: row.record_id), sorted(labels, key=lambda row: row["record_id"]), dict(counts)
