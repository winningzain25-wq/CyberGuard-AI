
"""Versioned, allowlisted research records and deterministic data preparation."""
from collections import Counter
import csv
from hashlib import file_digest, sha256
import hmac
import json
import re

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from typing import Literal

VERSION = "1.0"
KINDS = ("approved", "synthetic", "public_metadata", "benchmark")
CATEGORIES = {
    "transport": "Transport configuration observation",
    "headers": "HTTP header configuration observation",
    "cookies": "Cookie configuration observation",
    "dependency": "Dependency advisory observation",
    "source": "Source code observation",
    "container": "Container configuration observation",
    "api": "API contract observation",
    "other": "Other observation",
}
EVIDENCE = {"http_metadata", "artifact_locator", "package_inventory", "none"}
SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium", "moderate": "Medium",
            "low": "Low", "info": "Informational", "informational": "Informational", "none": None, "": None}
TOOLS = {"cyberguard", "sarif_unspecified", "npm_audit", "cyclonedx", "manual", "other"}
FEATURES = ("finding_category", "evidence_type", "evidence_available")
MISSING_FIELDS = ("reported_severity", "cwe_id", "cve_id", "cvss_score", "near_duplicate_group_id")
MAX_ROW_BYTES = 64 * 1024
MAX_ROWS = 100_000
ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}\Z")
SHA = re.compile(r"[a-f0-9]{64}\Z")


class SourceError(ValueError):
    pass


class CaseInput(BaseModel):
    """Private staging schema. Free text is deliberately excluded from outputs."""
    model_config = ConfigDict(strict=True, extra="forbid")
    record_id: str
    source_report_id: str
    project_group_id: str
    finding_group_id: str
    near_duplicate_group_id: str | None = None
    finding_category: str
    finding_title: str | None = None
    finding_description: str | None = None
    reported_severity: str | None = None
    cwe_id: str | None = None
    cve_id: str | None = None
    cvss_score: float | None = Field(default=None, ge=0, le=10, allow_inf_nan=False)
    evidence_type: str
    evidence_available: bool
    source_tool: str


class Record(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    dataset_version: Literal["1.0"]
    record_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    source_type: Literal["approved", "synthetic", "public_metadata", "benchmark"]
    source_dataset: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,39}$")
    source_report_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    project_group_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    finding_group_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    near_duplicate_group_id: str | None = Field(pattern=r"^[a-f0-9]{64}$")
    finding_category: Literal["transport", "headers", "cookies", "dependency", "source", "container", "api", "other"]
    finding_title: str
    finding_description: None = None
    reported_severity: Literal["Critical", "High", "Medium", "Low", "Informational"] | None
    cwe_id: str | None = Field(pattern=r"^CWE-[1-9][0-9]{0,5}$")
    cve_id: str | None = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,12}$")
    cvss_score: float | None = Field(ge=0, le=10, allow_inf_nan=False)
    evidence_type: Literal["http_metadata", "artifact_locator", "package_inventory", "none"]
    evidence_available: bool
    source_tool: Literal["cyberguard", "sarif_unspecified", "npm_audit", "cyclonedx", "manual", "other"]


def json_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise SourceError("duplicate_json_key")
    return obj


def invalid_constant(_value):
    raise SourceError("invalid_json_number")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def alias(key, namespace, value):
    if not isinstance(value, str) or not ALIAS.fullmatch(value):
        raise SourceError("invalid_source_alias")
    return hmac.digest(key, f"{namespace}\0{value}".encode(), "sha256").hex()


def normalized(raw, dataset, kind, key):
    entry = CaseInput.model_validate(raw)
    category = entry.finding_category.strip().lower()
    ev = entry.evidence_type.strip().lower()
    tool = entry.source_tool.strip().lower()
    severity = (entry.reported_severity or "").strip().lower()
    if category not in CATEGORIES or ev not in EVIDENCE or tool not in TOOLS:
        raise SourceError("unknown_normalized_enum")
    if severity not in SEVERITY:
        raise SourceError("unknown_severity")
    if ev == "none" and entry.evidence_available:
        raise SourceError("inconsistent_evidence_flag")
    return Record(
        dataset_version=VERSION, source_dataset=dataset, source_type=kind,
        record_id=alias(key, f"record:{dataset}", entry.record_id),
        source_report_id=alias(key, "report", entry.source_report_id),
        project_group_id=alias(key, "project", entry.project_group_id),
        finding_group_id=alias(key, "finding", entry.finding_group_id),
        near_duplicate_group_id=(alias(key, "near", entry.near_duplicate_group_id)
                                 if entry.near_duplicate_group_id else None),
        finding_category=category, finding_title=CATEGORIES[category],
        reported_severity=SEVERITY[severity], evidence_type=ev, evidence_available=entry.evidence_available,
        source_tool=tool, cwe_id=identifier(entry.cwe_id, r"CWE-[1-9][0-9]{0,5}"),
        cve_id=identifier(entry.cve_id, r"CVE-[0-9]{4}-[0-9]{4,12}"), cvss_score=entry.cvss_score,
    )


def identifier(value, pattern):
    if value is None or not value.strip():
        return None
    value = value.strip().upper()
    if not re.fullmatch(pattern, value):
        raise SourceError("invalid_taxonomy_identifier")
    return value


def prepare(path, dataset, kind, key):
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", dataset) or kind not in KINDS or len(key) < 32:
        raise SourceError("invalid_dataset_configuration")
    records, issues, seen, conflicted = {}, [], {}, set()
    count = 0
    with path.open("rb") as file:
        while line := file.readline(MAX_ROW_BYTES + 1):
            count += 1
            if count > MAX_ROWS:
                raise SourceError("input_row_limit_exceeded")
            try:
                if len(line) > MAX_ROW_BYTES:
                    while not line.endswith(b"\n") and len(line) == MAX_ROW_BYTES + 1:
                        line = file.readline(MAX_ROW_BYTES + 1)
                    raise SourceError("row_byte_limit_exceeded")
                data = json.loads(line, object_pairs_hook=json_object, parse_constant=invalid_constant)
                record = normalized(data, dataset, kind, key)
                fingerprint = sha256(canonical(data).encode()).digest()
                rid = record.record_id
                if rid in conflicted:
                    raise SourceError("conflicting_record_id")
                if rid in seen:
                    previous_line, previous_fingerprint = seen[rid]
                    if previous_fingerprint == fingerprint:
                        issues.append({"line": count, "reason": "exact_duplicate_record"})
                        continue
                    conflicted.add(rid)
                    del records[rid]
                    issues.append({"line": previous_line, "reason": "conflicting_record_id"})
                    raise SourceError("conflicting_record_id")
                seen[rid] = (count, fingerprint)
                records[rid] = record
            except SourceError as error:
                issues.append({"line": count, "reason": str(error)})
            except (ValidationError, ValueError, RecursionError):
                issues.append({"line": count, "reason": "invalid_record"})
    return sorted(records.values(), key=lambda row: row.record_id), sorted(issues, key=lambda row: row["line"]), count


def quality(records, issues, discovered):
    counts = Counter(item["reason"] for item in issues)
    duplicates = counts.pop("exact_duplicate_record", 0)
    return {
        "discovered": discovered, "normalized": len(records), "rejected": sum(counts.values()),
        "exact_duplicates_excluded": duplicates, "unique_finding_groups": len({r.finding_group_id for r in records}),
        "occurrences_in_repeated_finding_groups": len(records) - len({r.finding_group_id for r in records}),
        "source_distribution": dict(Counter(r.source_type for r in records)),
        "dataset_distribution": dict(Counter(r.source_dataset for r in records)),
        "reported_severity": dict(Counter(r.reported_severity or "Missing" for r in records)),
        "missing_fields": {key: sum(getattr(r, key) is None for r in records) for key in MISSING_FIELDS},
        "eligible_independent_labels_at_ingestion": 0, "unreviewed_records": len(records), "rejection_reasons": dict(counts),
    }


def features(record):
    return {name: getattr(record, name) for name in FEATURES}


def write_json(path, data):
    with path.open("x", encoding="utf-8", newline="\n") as file:
        file.write(canonical(data) + "\n")


def write_jsonl(path, items):
    with path.open("x", encoding="utf-8", newline="\n") as file:
        for item in items:
            file.write(canonical(item) + "\n")


def write_csv(path, names, items):
    with path.open("x", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=names, lineterminator="\n")
        writer.writeheader()
        writer.writerows(items)


def read_csv(path, expected=None):
    with path.open(encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        header = reader.fieldnames or []
        if len(header) != len(set(header)) or (expected is not None and set(header) != set(expected)):
            raise SourceError("invalid_csv_header")
        rows = list(reader)
    if len(rows) > MAX_ROWS or any(None in row or None in row.values() for row in rows):
        raise SourceError("malformed_csv_rows")
    return rows


def checksum(path):
    with path.open("rb") as file:
        return file_digest(file, "sha256").hexdigest()


def seal(folder, names, *, phase, source=None):
    manifest = {"schema_version": VERSION, "phase": phase, "source": source,
                "sha256": {name: checksum(folder / name) for name in sorted(names)}}
    write_json(folder / "manifest.json", manifest)


def verify(folder, phase):
    manifest = json.loads((folder / "manifest.json").read_bytes())
    if manifest.get("schema_version") != VERSION or manifest.get("phase") != phase:
        raise SourceError("incompatible_manifest")
    for name, digest in manifest.get("sha256", {}).items():
        if not isinstance(digest, str) or not SHA.fullmatch(digest) or not re.fullmatch(r"[a-z][a-z0-9_.-]+", name):
            raise SourceError("invalid_manifest_entry")
        if checksum(folder / name) != digest:
            raise SourceError("manifest_checksum_mismatch")
    return manifest


def load_records(folder):
    manifest = verify(folder, "prepared")
    if "records.jsonl" not in manifest["sha256"]:
        raise SourceError("unsealed_records")
    with (folder / "records.jsonl").open(encoding="utf-8") as file:
        rows = [Record.model_validate_json(line) for line in file]
    if len({row.record_id for row in rows}) != len(rows):
        raise SourceError("duplicate_prepared_record_id")
    if any(row.finding_title != CATEGORIES[row.finding_category] for row in rows):
        raise SourceError("invalid_prepared_title")
    return rows
