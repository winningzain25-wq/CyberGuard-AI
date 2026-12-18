
"""Offline commands for the CyberGuard Phase 3 research pipeline."""
import argparse
from collections import Counter
import hmac
import json
from pathlib import Path
import re
import sys

from pydantic import ValidationError

from . import dataset as data, labeling, splitting

DEFAULT_SEED = 42
STAGING_COLUMNS = ("finding_id", "finding_group_id", "near_duplicate_group_id")
DEMO_KEY = b"Public reproducible CyberGuard demo key; never use for private data"
DEMO_CATEGORIES = {"hsts": "transport", "csp": "headers", "mime": "headers", "cookie-secure": "cookies"}


def research_key(path):
    value = path.read_bytes()
    if len(value) != 32:
        raise data.SourceError("research_key_must_be_32_random_bytes")
    return value


def create_folder(path):
    path.mkdir(parents=True, exist_ok=False)


def write_prepared(path, records, issues, count, key_tag, provenance):
    create_folder(path)
    data.write_jsonl(path / "records.jsonl", (row.model_dump() for row in records))
    data.write_jsonl(path / "exclusions.jsonl", issues)
    data.write_json(path / "quality.json", data.quality(records, issues, count))
    data.seal(path, ("records.jsonl", "exclusions.jsonl", "quality.json"), phase="prepared",
              source={"key_tag": key_tag, "inputs": provenance})


def prepare(args):
    key = research_key(args.key_file) if args.key_file else DEMO_KEY if args.kind == "synthetic" else None
    if key is None:
        raise data.SourceError("research_key_required")
    records, issues, count = data.prepare(args.input, args.dataset, args.kind, key)
    tag = hmac.digest(key, b"CyberGuard research grouping namespace v1", "sha256").hex()
    write_prepared(args.output, records, issues, count, tag,
                   [{"id": args.dataset, "kind": args.kind, "staged_sha256": data.checksum(args.input),
                     "provenance_id": args.provenance_id}])


def combine(args):
    records, issues, count, tags, provenance = [], [], 0, set(), []
    dataset_names = set()
    for folder in args.inputs:
        manifest = data.verify(folder, "prepared")
        metadata = manifest["source"]
        names = {item["id"] for item in metadata["inputs"]}
        if names & dataset_names:
            raise data.SourceError("repeated_source_dataset")
        dataset_names.update(names)
        tags.add(metadata["key_tag"])
        records.extend(data.load_records(folder))
        if {"quality.json", "exclusions.jsonl"} - set(manifest["sha256"]):
            raise data.SourceError("unsealed_quality_data")
        count += json.loads((folder / "quality.json").read_bytes())["discovered"]
        issues.extend({"source_group": sorted(names), **json.loads(line)}
                      for line in (folder / "exclusions.jsonl").read_text(encoding="utf-8").splitlines())
        provenance.extend(metadata["inputs"])
    if len(tags) != 1:
        raise data.SourceError("grouping_key_mismatch")
    write_prepared(args.output, sorted(records, key=lambda row: row.record_id), issues, count,
                   next(iter(tags)), sorted(provenance, key=lambda source: source["id"]))


def demo(args):
    from ..jobs import ActiveJob, create, demo as generate_demo

    job = create("https://training.example/", "demo", "synthetic", [])
    observations, _ = generate_demo(ActiveJob(job))
    rows = []
    for item in observations:
        rule = item["rule"]
        if rule not in DEMO_CATEGORIES:
            raise data.SourceError("new_demo_rule_requires_explicit_category")
        rows.append({"record_id": rule, "source_report_id": "bundled-http-demo", "project_group_id": "training-demo",
                     "finding_group_id": f"demo-{rule}", "finding_category": DEMO_CATEGORIES[rule],
                     "reported_severity": item["severity"], "cwe_id": item["cwe"], "source_tool": "cyberguard",
                     "evidence_type": "http_metadata", "evidence_available": True})
    data.write_jsonl(args.output, rows)


def stage_report(args):
    """Convert an existing CyberGuard JSON export using curator-supplied group metadata."""
    if args.input.stat().st_size > 16 * 1024 * 1024:
        raise data.SourceError("report_exceeds_byte_limit")
    report = json.loads(args.input.read_bytes(), object_pairs_hook=data.json_object, parse_constant=data.invalid_constant)
    findings = report.get("findings") if isinstance(report, dict) else None
    if not isinstance(findings, list) or any(not isinstance(row, dict) for row in findings):
        raise data.SourceError("invalid_cyberguard_export")
    groups = data.read_csv(args.groups, STAGING_COLUMNS)
    by_id = {row["finding_id"]: row for row in groups}
    if (len(by_id) != len(groups) or any(not isinstance(row.get("id"), str) for row in findings)
            or set(by_id) != {row["id"] for row in findings} or len(by_id) != len(findings)):
        raise data.SourceError("every_finding_needs_one_group_assignment")
    category_map = {
        "transport": "transport", "security headers": "headers", "headers": "headers", "session": "cookies",
        "cookies": "cookies", "api contract": "api", "source code": "source", "infrastructure": "container",
    }
    artifact = report.get("artifact") or {}
    inventory = artifact.get("inventory") or {}
    format_name = inventory.get("format")
    tool = {"npm audit v2": "npm_audit", "SARIF 2.1.0": "sarif_unspecified"}.get(format_name, "cyberguard")
    evidence_type = "artifact_locator" if artifact else "http_metadata"
    rows = []
    for item in findings:
        raw_category = item.get("category")
        category = category_map.get(raw_category.strip().lower(), "other") if isinstance(raw_category, str) else "other"
        rows.append({"record_id": f"{args.report_id}:{item['id']}", "source_report_id": args.report_id,
                     "project_group_id": args.project_id, "finding_group_id": by_id[item["id"]]["finding_group_id"],
                     "near_duplicate_group_id": by_id[item["id"]]["near_duplicate_group_id"] or None,
                     "finding_category": "dependency" if tool == "npm_audit" else category,
                     "reported_severity": item.get("severity"), "cwe_id": item.get("cwe"), "cve_id": item.get("cve"),
                     "cvss_score": item.get("cvss"), "source_tool": tool, "evidence_type": evidence_type,
                     "evidence_available": bool(item.get("evidence"))})
    # Validate before writing anything; the adapter never writes source text or URLs.
    for row in rows:
        data.normalized(row, "staging", "approved", DEMO_KEY)
    data.write_jsonl(args.output, rows)


def packet(args):
    records = data.load_records(args.prepared)
    pairs = labeling.pairs_from_csv(args.pairs, records)
    rows = list(labeling.make_packet(records, pairs, args.task, rehearsal=args.rehearsal))
    create_folder(args.output)
    data.write_csv(args.output / "review.csv", labeling.REVIEW_FIELDS, rows)
    data.seal(args.output, ("review.csv",), phase="packet",
              source={"prepared": data.checksum(args.prepared / "manifest.json"), "task": args.task,
                      "rehearsal": args.rehearsal})


def reviews(args):
    manifest = data.verify(args.packet, "packet")
    if "review.csv" not in manifest["sha256"]:
        raise data.SourceError("unsealed_review_packet")
    packet_rows = data.read_csv(args.packet / "review.csv", labeling.REVIEW_FIELDS)
    expected, decisions = labeling.import_reviews(packet_rows, args.reviews)
    resolutions = labeling.adjudications(args.adjudications, expected, decisions)
    source = manifest["source"]
    rows = list(labeling.reconcile(expected, decisions, resolutions, rehearsal=source["rehearsal"]))
    create_folder(args.output)
    data.write_jsonl(args.output / "labels.jsonl", rows)
    data.write_json(args.output / "label_quality.json", {
        "units": len(rows), "review_status": dict(Counter(row["review_status"] for row in rows)),
        "eligible_ground_truth": sum(row["eligible_ground_truth"] for row in rows),
        "class_support": dict(Counter(row["ground_truth_label"] for row in rows if row["eligible_ground_truth"])),
        "reviewer_agreement": labeling.agreement(decisions),
    })
    data.seal(args.output, ("labels.jsonl", "label_quality.json"), phase="reviewed",
              source={**source, "packet_sha256": data.checksum(args.packet / "manifest.json")})


def split(args):
    rows = data.load_records(args.prepared)
    pairs = labeling.pairs_from_csv(args.pairs, rows)
    assignment, quality = splitting.split(rows, pairs, args.seed, rehearsal=args.rehearsal)
    create_folder(args.output)
    for key in splitting.PARTITIONS:
        data.write_jsonl(args.output / f"{key}.jsonl", (
            {"record_id": row.record_id, "features": data.features(row)}
            for row in rows if assignment.get(row.record_id) == key
        ))
    data.write_json(args.output / "split.json", {"assignment": assignment, "pairs": pairs, "quality": quality,
                                                "ratios": splitting.RATIOS, "seed": args.seed})
    data.seal(args.output, ("split.json", "train.jsonl", "validation.jsonl", "test.jsonl"), phase="split",
              source={"prepared": data.checksum(args.prepared / "manifest.json"), "rehearsal": args.rehearsal})


def evaluation(args):
    from . import metrics

    frozen = data.verify(args.split, "split")
    reviewed = data.verify(args.reviewed, "reviewed")
    prepared_sha = data.checksum(args.prepared / "manifest.json")
    if any(item["source"]["prepared"] != prepared_sha or item["source"]["rehearsal"] for item in (frozen, reviewed)):
        raise data.SourceError("evaluation_needs_matching_independent_artifacts")
    if "split.json" not in frozen["sha256"] or "labels.jsonl" not in reviewed["sha256"]:
        raise data.SourceError("unsealed_evaluation_material")
    rows = data.load_records(args.prepared)
    plan = json.loads((args.split / "split.json").read_bytes())
    assignment, pairs = plan["assignment"], plan["pairs"]
    if plan["quality"]["status"] != "assigned":
        raise data.SourceError("evaluation_has_no_frozen_split")
    splitting.check(rows, pairs, assignment)
    components = splitting.components([r for r in rows if r.record_id in assignment], pairs)
    labeled = {key: {} for key in splitting.PARTITIONS}
    task = reviewed["source"]["task"]
    for line in (args.reviewed / "labels.jsonl").read_text(encoding="utf-8").splitlines():
        label = json.loads(line)
        if not label["eligible_ground_truth"]:
            continue
        left, right = label["left"], label["right"]
        if left not in assignment or (right and (pairs.get(label["unit_id"]) != [left, right]
                                                  or assignment[left] != assignment.get(right))):
            raise data.SourceError("reviewed_unit_outside_frozen_partition")
        labeled[assignment[left]][label["unit_id"]] = label
    observed = {key: set(item["ground_truth_label"] for item in labels.values()) for key, labels in labeled.items()}
    task_classes = set(labeling.LABELS[task]) - labeling.EXCLUDE
    if observed["train"] != task_classes or observed[args.partition] != task_classes:
        raise data.SourceError("insufficient_independent_class_support")
    if args.partition == "test" and not args.final_holdout:
        raise data.SourceError("confirm_locked_test_scoring_with_final_holdout")
    train = [item["ground_truth_label"] for item in labeled["train"].values()]
    units = labeled[args.partition]
    actual = [units[key]["ground_truth_label"] for key in sorted(units)]
    groups = [components[units[key]["left"]] for key in sorted(units)]
    kwargs = {"groups": groups, "bootstrap": args.bootstrap, "seed": plan["seed"]}
    comparison = {"majority": metrics.measure(task, actual, [metrics.majority(train)] * len(actual), **kwargs)}
    if args.predictions:
        raw = data.read_csv(args.predictions, ("unit_id", "prediction", "positive_score"))
        predictions = {row["unit_id"]: row for row in raw}
        if len(raw) != len(predictions) or set(predictions) != set(units):
            raise data.SourceError("prediction_ids_must_match_evaluation_partition")
        ordered = [predictions[key] for key in sorted(units)]
        scores = [row["positive_score"] for row in ordered]
        if any(scores) and not all(scores):
            raise data.SourceError("incomplete_probability_scores")
        comparison[args.method] = metrics.measure(
            task, actual, [row["prediction"] for row in ordered],
            scores=[float(score) for score in scores] if scores and all(scores) else None, **kwargs,
        )
    data.write_json(args.output, {"task": task, "partition": args.partition, "comparison": comparison,
                                 "split_sha256": data.checksum(args.split / "manifest.json"),
                                 "review_sha256": data.checksum(args.reviewed / "manifest.json"),
                                 "prediction_sha256": data.checksum(args.predictions) if args.predictions else None})


def registry_alias(value):
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", value):
        raise argparse.ArgumentTypeError("Expected a local registry alias.")
    return value


def parser():
    root = argparse.ArgumentParser(description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)

    def command(name, handler):
        child = commands.add_parser(name)
        child.set_defaults(handler=handler)
        return child

    def paths(child, *names):
        for name in names:
            child.add_argument(name, type=Path)

    child = command("demo", demo)
    paths(child, "output")
    child = command("stage-report", stage_report)
    paths(child, "input", "groups", "output")
    child.add_argument("--report-id", required=True)
    child.add_argument("--project-id", required=True)
    child = command("prepare", prepare)
    paths(child, "input", "output")
    child.add_argument("--dataset", required=True)
    child.add_argument("--kind", choices=data.KINDS, required=True)
    child.add_argument("--key-file", type=Path)
    child.add_argument("--provenance-id", required=True, type=registry_alias)
    child = command("combine", combine)
    paths(child, "output")
    child.add_argument("inputs", type=Path, nargs="+")
    child = command("packet", packet)
    paths(child, "prepared", "output")
    child.add_argument("--task", choices=labeling.LABELS, required=True)
    child.add_argument("--pairs", type=Path)
    child.add_argument("--rehearsal", action="store_true")
    child = command("reviews", reviews)
    paths(child, "packet", "output")
    child.add_argument("reviews", type=Path, nargs="*")
    child.add_argument("--adjudications", type=Path)
    child = command("split", split)
    paths(child, "prepared", "output")
    child.add_argument("--pairs", type=Path)
    child.add_argument("--seed", type=int, default=DEFAULT_SEED)
    child.add_argument("--rehearsal", action="store_true")
    child = command("evaluate", evaluation)
    paths(child, "prepared", "split", "reviewed", "output")
    child.add_argument("--partition", choices=("validation", "test"), default="validation")
    child.add_argument("--final-holdout", action="store_true")
    child.add_argument("--predictions", type=Path)
    child.add_argument("--method", choices=("rules", "model"), default="rules")
    child.add_argument("--bootstrap", type=int, default=0)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        args.handler(args)
        return 0
    except data.SourceError as error:
        print(f"Research operation rejected: {error}", file=sys.stderr)
    except (OSError, ValidationError, ValueError, TypeError, KeyError, AttributeError):
        print("Research input or output could not be validated. Check the selected files and schema.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
