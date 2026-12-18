
"""Offline acquisition, blinded review and readiness commands for Phase 3B."""
import argparse
from collections import Counter, defaultdict
from datetime import date
import hmac
import json
from pathlib import Path
import shutil
import sqlite3
import sys

from pydantic import ValidationError

from . import dataset as data, labeling, splitting, study_sources as sources
from .phase3 import research_key, write_prepared

GUIDE = """# Private reviewer packet

Send only the assigned reviewer folder. Do not share the curator folder or the other reviewer copy.
Read evidence.csv alongside review.csv using the matching case evidence reference.
Complete only the blank decision columns. Send the completed CSV directly to the study curator.
See HUMAN_REVIEW_GUIDE.md or HUMAN_REVIEW_GUIDE_ROMAN_URDU.md for detailed instructions.
"""


def pilot(args):
    jobs = sources.historical_jobs(args.database)
    key = research_key(args.key_file)
    rows, material, exclusions = sources.candidate_records(jobs, key)
    summary = sources.inventory(jobs)
    summary.update(review_candidates=len(rows), unique_candidate_groups=len({r.finding_group_id for r in rows}),
                   evidence_exclusions=exclusions)
    args.output.mkdir(parents=True, exist_ok=False)
    key_tag = hmac.digest(key, b"CyberGuard research grouping namespace v1", "sha256").hex()
    write_prepared(args.output / "prepared", rows, [], len(rows), key_tag, [
        {"id": "historical_header_pilot", "kind": "approved", "provenance_id": "local_saved_metadata"},
    ])
    curator = args.output / "curator"
    curator.mkdir()
    packet = list(labeling.make_packet(rows, {}, "false_positive"))
    data.write_csv(curator / "review.csv", labeling.REVIEW_FIELDS, packet)
    evidence = [{"case_evidence_ref": row["case_evidence_ref"], **material[row["unit_id"]][0]} for row in packet]
    data.write_jsonl(curator / "trace.jsonl", (
        {"case_evidence_ref": row["case_evidence_ref"], **material[row["unit_id"]][1]} for row in packet
    ))
    evidence_cols = ("case_evidence_ref", "question", "https_recorded", "html_response", "http_status", "method",
                     "header_name_present_in_saved_metadata", "nosniff_directive_recorded", "limitation")
    data.write_csv(curator / "evidence.csv", evidence_cols, evidence)
    data.seal(curator, ("review.csv", "evidence.csv", "trace.jsonl"), phase="packet", source={
        "prepared": data.checksum(args.output / "prepared" / "manifest.json"), "task": "false_positive", "rehearsal": False,
    })
    for slot in ("reviewer_A", "reviewer_B"):
        folder = args.output / slot
        folder.mkdir()
        for name in ("review.csv", "evidence.csv"):
            shutil.copyfile(curator / name, folder / name)
        (folder / "REVIEW_INSTRUCTIONS.md").write_text(GUIDE, encoding="utf-8")
    (args.output / "REVIEW_INSTRUCTIONS.md").write_text(GUIDE, encoding="utf-8")
    data.write_json(args.output / "inventory.json", summary)
    data.seal(args.output, ("inventory.json",), phase="pilot", source={
        "packet_sha256": data.checksum(curator / "manifest.json"),
        "prepared_sha256": data.checksum(args.output / "prepared" / "manifest.json"),
    })


def benchmark(args):
    if data.checksum(args.input) != sources.BENCHMARK_SHA256 or data.checksum(args.license) != sources.LICENSE_SHA256:
        raise data.SourceError("benchmark_acquisition_checksum_mismatch")
    downloaded = date.fromisoformat(args.downloaded).isoformat()
    key = research_key(args.key_file)
    rows, labels, counts = sources.benchmark_rows(args.input, key)
    args.output.mkdir(parents=True, exist_ok=False)
    data.write_jsonl(args.output / "records.jsonl", (row.model_dump() for row in rows))
    data.write_jsonl(args.output / "publisher_labels.jsonl", labels)
    data.write_json(args.output / "counts.json", counts)
    data.seal(args.output, ("records.jsonl", "publisher_labels.jsonl", "counts.json"), phase="benchmark",
              source={"id": "owasp_java_expected_1_2", "release": "1.2", "commit": sources.REVISION,
                      "url": f"{sources.BENCHMARK_BASE}/{sources.BENCHMARK_FILE}", "sha256": sources.BENCHMARK_SHA256,
                      "license": "GPL-2.0", "license_sha256": sources.LICENSE_SHA256, "acquired_utc": downloaded})


def import_pilot(args):
    bundle = data.verify(args.pilot, "pilot")
    curator = args.pilot / "curator"
    manifest = data.verify(curator, "packet")
    if bundle["source"]["packet_sha256"] != data.checksum(curator / "manifest.json"):
        raise data.SourceError("pilot_packet_changed")
    if bundle["source"]["prepared_sha256"] != data.checksum(args.pilot / "prepared" / "manifest.json"):
        raise data.SourceError("pilot_dataset_changed")
    data.load_records(args.pilot / "prepared")
    packet = data.read_csv(curator / "review.csv", labeling.REVIEW_FIELDS)
    valid_files = []
    identities = set()
    for filename in (args.reviewer_a, args.reviewer_b):
        if filename is None:
            continue
        file_rows = data.read_csv(filename, labeling.REVIEW_FIELDS)
        completed = [row for row in file_rows if any(row[column] for column in labeling.DECISION_FIELDS[2:])]
        aliases = {row["reviewer_id"] for row in completed}
        if len(aliases) > 1 or aliases & identities:
            raise data.SourceError("reviewer_slots_require_distinct_consistent_aliases")
        identities.update(aliases)
        valid_files.append(filename)
    expected, decisions = labeling.import_reviews(packet, valid_files)
    resolutions = labeling.adjudications(args.adjudications, expected, decisions)
    reviewed = list(labeling.reconcile(expected, decisions, resolutions))
    args.output.mkdir(parents=True, exist_ok=False)
    data.write_jsonl(args.output / "labels.jsonl", reviewed)
    quality = {
        "units": len(reviewed), "review_status": dict(Counter(row["review_status"] for row in reviewed)),
        "class_support": dict(Counter(row["ground_truth_label"] for row in reviewed if row["eligible_ground_truth"])),
        "reviewer_agreement": labeling.agreement(decisions),
    }
    data.write_json(args.output / "label_quality.json", quality)
    data.seal(args.output, ("labels.jsonl", "label_quality.json"), phase="reviewed", source=manifest["source"])


def readiness(rows, labels, pairs):
    approved = {r.record_id for r in rows if r.source_type == "approved"}
    unique = {row["unit_id"]: row for row in labels}
    if len(unique) != len(labels):
        raise data.SourceError("repeated_labeled_unit")
    confirmed = {row["unit_id"]: row["ground_truth_label"] for row in labels
                 if row["unit_id"] in approved and row["eligible_ground_truth"]
                 and row["task"] == "false_positive"
                 and row["ground_truth_label"] in {"Confirmed true positive", "Confirmed false positive"}}
    assignment, split_quality = splitting.split(rows, pairs)
    counts = defaultdict(Counter)
    for unit, label in confirmed.items():
        if unit in assignment:
            counts[assignment[unit]][label] += 1
    reasons = []
    if not confirmed:
        reasons.append("no_independent_ground_truth")
    if split_quality["status"] != "assigned":
        reasons.append("insufficient_independent_components")
    elif any(len(counts[name]) < 2 for name in splitting.PARTITIONS):
        reasons.append("confirmed_classes_missing_from_partitions")
    technical_gate_passed = not reasons
    if technical_gate_passed:
        # Software checks cannot confirm consent, dossier scope, or statistical power.
        reasons.append("requires_curator_confirmation_and_frozen_study_protocol")
    return {
        "decision": "NOT READY FOR MODEL TRAINING", "reasons": reasons,
        "records": len(rows), "approved_review_candidates": len(approved),
        "evidence_available_candidates": sum(r.evidence_available for r in rows if r.record_id in approved),
        "independent_class_counts": dict(Counter(confirmed.values())),
        "unreviewed": sum(row["review_status"] == "unreviewed" for row in labels),
        "insufficient_consensus": sum(row["ground_truth_label"] == "Insufficient evidence" for row in labels),
        "conflicts": sum(row["review_status"] == "conflict" for row in labels),
        "split": split_quality, "partition_class_support": {key: dict(counts[key]) for key in splitting.PARTITIONS},
        "technical_gate_passed": technical_gate_passed,
        "scorable_training_cases": sum(counts["train"].values()),
        "scorable_test_cases": sum(counts["test"].values()),
        "training_eligible": 0, "independent_test_eligible": 0,
    }


def readiness_command(args):
    rows = data.load_records(args.prepared)
    manifest = data.verify(args.reviewed, "reviewed")
    source = manifest["source"]
    if (source["prepared"] != data.checksum(args.prepared / "manifest.json") or source["rehearsal"]
            or source.get("task") != "false_positive" or "labels.jsonl" not in manifest["sha256"]):
        raise data.SourceError("readiness_requires_matching_false_positive_review")
    labels = [json.loads(line) for line in (args.reviewed / "labels.jsonl").read_text(encoding="utf-8").splitlines()]
    out = readiness(rows, labels, labeling.pairs_from_csv(args.pairs, rows))
    if "label_quality.json" in manifest["sha256"]:
        quality = json.loads((args.reviewed / "label_quality.json").read_bytes())
        out["reviewer_agreement"] = quality["reviewer_agreement"]
    data.write_json(args.output, out)


def parser():
    root = argparse.ArgumentParser(description=__doc__)
    commands = root.add_subparsers(dest="action", required=True)

    def add(name, handler, paths):
        child = commands.add_parser(name)
        child.set_defaults(handler=handler)
        for path in paths:
            child.add_argument(path, type=Path)
        return child

    child = add("pilot", pilot, ("database", "key_file", "output"))
    child = add("benchmark", benchmark, ("input", "license", "key_file", "output"))
    child.add_argument("--downloaded", required=True, help="UTC acquisition date in YYYY-MM-DD form")
    child = add("submit", import_pilot, ("pilot", "output"))
    for name in ("reviewer-a", "reviewer-b", "adjudications"):
        child.add_argument("--" + name, type=Path)
    child = add("readiness", readiness_command, ("prepared", "reviewed", "output"))
    child.add_argument("--pairs", type=Path)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        args.handler(args)
        return 0
    except data.SourceError as error:
        print(f"Study operation rejected: {error}", file=sys.stderr)
    except (OSError, sqlite3.Error, ValueError, ValidationError, KeyError, TypeError):
        print("Study input or output could not be validated. Check the selected files and schema.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
