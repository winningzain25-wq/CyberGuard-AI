
"""Blinded review workflow and provenance-aware ground-truth reconciliation."""
from collections import Counter, defaultdict
from datetime import datetime
from hashlib import sha256
import re

from .dataset import SourceError, canonical, read_csv

LABELS = {
    "impact": ("Availability", "Confidentiality", "Integrity", "Multiple impacts", "Insufficient evidence", "Uncertain", "Unreviewed"),
    "false_positive": ("Confirmed true positive", "Confirmed false positive", "Insufficient evidence", "Unreviewed"),
    "duplicate": ("Duplicate", "Different finding", "Uncertain"),
    "priority": ("Critical", "High", "Medium", "Low", "Informational", "Insufficient evidence", "Unreviewed"),
}
EXCLUDE = {"Insufficient evidence", "Unreviewed", "Uncertain", "Multiple impacts"}
REASONS = {"evidence_supports", "evidence_contradicts", "evidence_incomplete", "same_issue_and_scope",
           "different_issue_or_scope", "impact_reviewed", "not_reviewed"}
LABEL_REASONS = {
    "Confirmed true positive": {"evidence_supports"}, "Confirmed false positive": {"evidence_contradicts"},
    "Duplicate": {"same_issue_and_scope"}, "Different finding": {"different_issue_or_scope"},
    "Insufficient evidence": {"evidence_incomplete"}, "Uncertain": {"evidence_incomplete"},
    "Multiple impacts": {"impact_reviewed"},
    "Unreviewed": {"not_reviewed"},
}
PAIR_FIELDS = ("left", "right")
REVIEW_FIELDS = ("unit_id", "task", "left", "right", "observation_category", "evidence_available", "case_evidence_ref",
                 "ground_truth_label", "reviewer_id", "review_reason", "evidence_ref", "label_timestamp")
DECISION_FIELDS = REVIEW_FIELDS[:2] + REVIEW_FIELDS[7:]


def pair_id(left, right):
    return sha256(canonical(sorted((left, right))).encode()).hexdigest()


def pairs_from_csv(path, records):
    if path is None:
        return {}
    known = {record.record_id: record for record in records}
    pairs = {}
    for row in read_csv(path, PAIR_FIELDS):
        left, right = sorted((row["left"], row["right"]))
        if left == right or left not in known or right not in known:
            raise SourceError("invalid_pair_members")
        if known[left].source_type != known[right].source_type:
            raise SourceError("pair_mixes_source_kinds")
        unit = pair_id(left, right)
        if unit in pairs:
            raise SourceError("duplicate_pair")
        pairs[unit] = (left, right)
    return pairs


def make_packet(records, pairs, task, *, rehearsal=False):
    if task not in LABELS:
        raise SourceError("unsupported_task")
    allowed = "synthetic" if rehearsal else "approved"
    known = {record.record_id: record for record in records if record.source_type == allowed}
    if task == "duplicate":
        items = ((unit, left, right) for unit, (left, right) in pairs.items() if left in known and right in known)
    else:
        items = ((record_id, record_id, "") for record_id in known)
    for index, (unit, left, right) in enumerate(sorted(items), 1):
        members = [known[item] for item in (left, right) if item]
        yield dict(unit_id=unit, task=task, left=left, right=right,
                   observation_category=" / ".join(item.finding_category for item in members),
                   evidence_available=" / ".join(str(item.evidence_available).lower() for item in members),
                   case_evidence_ref=f"E{index}", ground_truth_label="", reviewer_id="", review_reason="", evidence_ref="", label_timestamp="")


def review_timestamp(value):
    try:
        parsed = datetime.fromisoformat(value)
        return bool(parsed.tzinfo and parsed.utcoffset() is not None and "T" in value)
    except ValueError:
        return False


def checked_decision(row):
    task, label = row["task"], row["ground_truth_label"]
    if (task not in LABELS or label not in LABELS[task] or
            row["review_reason"] not in LABEL_REASONS.get(label, {"impact_reviewed"}) or
            not re.fullmatch(r"R[0-9]{2,8}", row["reviewer_id"]) or not review_timestamp(row["label_timestamp"])):
        raise SourceError("invalid_review_decision")
    # Evidence references name objects in the curator's private evidence index, not raw values.
    if not re.fullmatch(r"E[0-9]{1,12}", row["evidence_ref"]) and not (
        label in EXCLUDE and row["evidence_ref"] == ""
    ):
        raise SourceError("invalid_evidence_reference")
    return {key: row[key] for key in DECISION_FIELDS}


def import_reviews(packet, review_files):
    expected = {(row["unit_id"], row["task"]): row for row in packet}
    decisions = defaultdict(dict)
    for path in review_files:
        for row in read_csv(path, REVIEW_FIELDS):
            key = (row["unit_id"], row["task"])
            if key not in expected or any(row[field] != expected[key][field] for field in REVIEW_FIELDS[:7]):
                raise SourceError("review_packet_mismatch")
            if all(not row[field] for field in REVIEW_FIELDS[7:]):
                continue
            decision = checked_decision(row)
            if decision["evidence_ref"] and decision["evidence_ref"] != expected[key]["case_evidence_ref"]:
                raise SourceError("review_evidence_ref_mismatch")
            reviewer = decision["reviewer_id"]
            if reviewer in decisions[key]:
                raise SourceError("repeated_reviewer_for_unit")
            decisions[key][reviewer] = decision
    return expected, decisions


def adjudications(path, expected, decisions):
    resolved = {}
    if path is None:
        return resolved
    for row in read_csv(path, DECISION_FIELDS):
        decision = checked_decision(row)
        key = (decision["unit_id"], decision["task"])
        prior = decisions.get(key, {})
        if (len({item["ground_truth_label"] for item in prior.values()}) < 2
                or decision["reviewer_id"] in prior or key in resolved
                or decision["evidence_ref"] not in {"", expected[key]["case_evidence_ref"]}):
            raise SourceError("invalid_independent_adjudication")
        resolved[key] = decision
    return resolved


def agreement(decisions, minimum=5):
    # Calculate kappa separately for each fixed pair of independent reviewers.
    tally = defaultdict(list)
    for (_, task), reviewers in decisions.items():
        if len(reviewers) == 2:
            pair = tuple(sorted(reviewers))
            tally[task, pair].append(tuple(reviewers[reviewer]["ground_truth_label"] for reviewer in pair))
    output = {task: [] for task in LABELS}
    for (task, pair), ratings in sorted(tally.items()):
        count = len(ratings)
        result = {"reviewers": pair, "paired_units": count, "agreement": None, "cohen_kappa": None}
        if count >= minimum:
            left = Counter(first for first, _ in ratings)
            right = Counter(second for _, second in ratings)
            observed = sum(a == b for a, b in ratings) / count
            chance = sum(left[label] * right[label] for label in LABELS[task]) / (count * count)
            result.update(agreement=observed, cohen_kappa=(observed - chance) / (1 - chance) if chance < 1 else None)
        output[task].append(result)
    return output


def reconcile(expected, decisions, resolutions, *, rehearsal=False):
    for key, row in sorted(expected.items()):
        reviews = list(dict(sorted(decisions.get(key, {}).items())).values())
        labels = {item["ground_truth_label"] for item in reviews}
        resolution = resolutions.get(key)
        if resolution:
            label, status = resolution["ground_truth_label"], "adjudicated"
        elif len(labels) > 1:
            label, status = None, "conflict"
        elif len(reviews) >= 2:
            label, status = next(iter(labels)), "consensus"
        else:
            label, status = None, "single_review" if reviews else "unreviewed"
        yield {
            "unit_id": key[0], "task": key[1], "left": row["left"], "right": row["right"],
            "ground_truth_label": label, "review_status": status,
            "label_source": "rehearsal" if rehearsal else "reviewer_submissions",
            "eligible_ground_truth": not rehearsal and bool(label) and label not in EXCLUDE,
            "reviews": reviews, "adjudication": resolution,
        }
