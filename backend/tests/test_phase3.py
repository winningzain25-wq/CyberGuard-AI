
import json

import pytest

from backend.app.ml import dataset as data, labeling, phase3, splitting

KEY = b"private fixture identifier key---" * 2


def case(i=1, **changes):
    return {
        "record_id": f"case-{i}", "source_report_id": f"report-{i}", "project_group_id": f"project-{i}",
        "finding_group_id": f"finding-{i}", "finding_category": "  HEADERS ", "reported_severity": " moderate ",
        "evidence_type": "http_metadata", "evidence_available": True, "source_tool": "cyberguard", **changes,
    }


def records(n=1, kind="approved"):
    return [data.normalized(case(i), "fixture", kind, KEY) for i in range(n)]


def decision(packet, reviewer="R01", label="Confirmed true positive", reason="evidence_supports"):
    return {**packet, "ground_truth_label": label, "reviewer_id": reviewer, "review_reason": reason,
            "evidence_ref": packet["case_evidence_ref"], "label_timestamp": "2026-01-01T12:00:00Z"}


def test_prepare_normalizes_and_redacts(tmp_path):
    path = tmp_path / "staging.jsonl"
    raw = case(finding_title="private.example bearer secret-marker", finding_description="api_key=do-not-export")
    data.write_jsonl(path, [raw, raw, case(2, finding_group_id="finding-1"), case(3, reported_severity="unknown"),
                            case(4, evidence_type="none"), case(5, cwe_id="private-secret")])
    rows, issues, total = data.prepare(path, "fixture", "approved", KEY)
    assert (total, len(rows), len(issues)) == (6, 2, 4)
    quality = data.quality(rows, issues, total)
    assert quality["unique_finding_groups"] == 1 and quality["exact_duplicates_excluded"] == 1
    assert quality["rejected"] == 3 and quality["occurrences_in_repeated_finding_groups"] == 1
    assert all(row.reported_severity == "Medium" and row.finding_title == "HTTP header configuration observation" for row in rows)
    joined = data.canonical([row.model_dump() for row in rows]) + data.canonical(issues)
    assert all(marker not in joined for marker in ("private.example", "do-not-export", "secret-marker", "private-secret", "project-1"))
    assert set(data.features(rows[0])) == set(data.FEATURES)
    assert not set(data.FEATURES) & {"reported_severity", "cvss_score", "source_tool", "project_group_id", "cve_id", "review_status"}


def test_invalid_and_conflicting_data_are_reported(tmp_path):
    path = tmp_path / "staging.jsonl"
    with path.open("w") as file:
        file.write(data.canonical(case()) + "\n")
        file.write(data.canonical(case(reported_severity="low")) + "\n")
        file.write('{"a": 1, "a": 2}\n')
        file.write('{"label":"secret"}\n')
        file.write("h" * (data.MAX_ROW_BYTES + 40) + "\n")
        file.write(data.canonical(case(2, cve_id=" cve-2026-1234 ", cvss_score=1)) + "\n")
    rows, issues, total = data.prepare(path, "fixture", "approved", KEY)
    assert total == 6
    assert [item["reason"] for item in issues] == [
        "conflicting_record_id", "conflicting_record_id", "duplicate_json_key", "invalid_record", "row_byte_limit_exceeded",
    ]
    assert rows[0].cve_id == "CVE-2026-1234" and rows[0].cvss_score == 1


def test_seal_and_reproduce_pipeline_without_overwrite(tmp_path):
    source = tmp_path / "input.jsonl"
    data.write_jsonl(source, [case()])
    left, right = tmp_path / "left", tmp_path / "right"
    flags = ["--dataset", "test", "--kind", "synthetic", "--provenance-id", "fixture"]
    for output in (left, right):
        assert phase3.main(["prepare", str(source), str(output), *flags]) == 0
    assert (left / "manifest.json").read_bytes() == (right / "manifest.json").read_bytes()
    assert len(data.load_records(left)) == 1
    assert phase3.main(["prepare", str(source), str(left), *flags]) == 2
    with (left / "records.jsonl").open("a") as file:
        file.write("corruption")
    with pytest.raises(data.SourceError, match="manifest_checksum_mismatch"):
        data.load_records(left)


def test_report_adapter_discards_source_text(tmp_path):
    report, grouping, out = (tmp_path / value for value in ("report.json", "groups.csv", "out.jsonl"))
    data.write_json(report, {"artifact": {"inventory": {"format": "npm audit v2"}}, "findings": [
        {"id": "example", "title": "SECRET", "resource": "SECRET.internal", "evidence": "SECRET",
         "severity": "Medium", "status": "False positive"},
    ]})
    data.write_csv(grouping, phase3.STAGING_COLUMNS, [
        {"finding_id": "example", "finding_group_id": "family_1", "near_duplicate_group_id": ""},
    ])
    assert phase3.main(["stage-report", str(report), str(grouping), str(out), "--project-id", "app", "--report-id", "report1"]) == 0
    raw = json.loads(out.read_text())
    assert raw["finding_category"] == "dependency" and raw["source_tool"] == "npm_audit"
    assert "SECRET" not in out.read_text() and "False positive" not in out.read_text()


def test_blinded_review_conflict_and_adjudication(tmp_path):
    packet = list(labeling.make_packet(records(1), {}, "false_positive"))
    item = packet[0]
    assert set(item).isdisjoint({"reported_severity", "source_tool", "prediction", "review_status", "cvss_score"})
    first, second, adjudicator = (tmp_path / name for name in ("first.csv", "second.csv", "third.csv"))
    data.write_csv(first, labeling.REVIEW_FIELDS, [decision(item)])
    data.write_csv(second, labeling.REVIEW_FIELDS, [
        decision(item, "R02", "Confirmed false positive", "evidence_contradicts"),
    ])
    expected, reviews = labeling.import_reviews(packet, [first, second])
    unresolved, = labeling.reconcile(expected, reviews, {})
    assert not unresolved["eligible_ground_truth"] and unresolved["review_status"] == "conflict"
    third = decision(item, "R03")
    data.write_csv(adjudicator, labeling.DECISION_FIELDS, [{key: third[key] for key in labeling.DECISION_FIELDS}])
    settled, = labeling.reconcile(expected, reviews, labeling.adjudications(adjudicator, expected, reviews))
    assert settled["eligible_ground_truth"] and settled["review_status"] == "adjudicated"
    assert len(settled["reviews"]) == 2 and settled["adjudication"]["reviewer_id"] == "R03"
    with pytest.raises(data.SourceError, match="repeated_reviewer"):
        labeling.import_reviews(packet, [first, first])


@pytest.mark.parametrize("change,reason", [
    ({"ground_truth_label": "High"}, "invalid_review_decision"),
    ({"evidence_ref": "private.example"}, "invalid_evidence_reference"),
    ({"evidence_ref": "E99"}, "review_evidence_ref_mismatch"),
    ({"label_timestamp": "2026-01-01T12:00:00"}, "invalid_review_decision"),
    ({"observation_category": "risk changed"}, "review_packet_mismatch"),
])
def test_invalid_review_has_sanitized_error(tmp_path, change, reason):
    packet = list(labeling.make_packet(records(), {}, "false_positive"))
    path = tmp_path / "invalid.csv"
    data.write_csv(path, labeling.REVIEW_FIELDS, [{**decision(packet[0]), **change}])
    with pytest.raises(data.SourceError, match=reason):
        labeling.import_reviews(packet, [path])


def test_uncertain_synthetic_and_single_review_are_ineligible(tmp_path):
    for rehearsal, source in ((True, "synthetic"), (False, "approved")):
        packet = list(labeling.make_packet(records(kind=source), {}, "false_positive", rehearsal=rehearsal))
        expected = {(packet[0]["unit_id"], "false_positive"): packet[0]}
        row = decision(packet[0], label="Insufficient evidence", reason="evidence_incomplete")
        first_only, = labeling.reconcile(expected, {next(iter(expected)): {"R01": row}}, {}, rehearsal=rehearsal)
        assert first_only["review_status"] == "single_review" and not first_only["eligible_ground_truth"]
        second = {**row, "reviewer_id": "R02"}
        row, = labeling.reconcile(expected, {next(iter(expected)): {"R01": row, "R02": second}}, {}, rehearsal=rehearsal)
        assert row["review_status"] == "consensus" and not row["eligible_ground_truth"]
    assert not list(labeling.make_packet(records(kind="synthetic"), {}, "priority"))


def test_reviewer_agreement_fixed_pair_and_sparse_samples():
    decisions = {}
    for i in range(8):
        left = ["Duplicate", "Different finding"][i % 2]
        right = left if i < 6 else ["Different finding", "Duplicate"][i % 2]
        decisions[str(i), "duplicate"] = {"R01": {"ground_truth_label": left}, "R02": {"ground_truth_label": right}}
    decisions["extra", "duplicate"] = {"R03": {"ground_truth_label": "Duplicate"}, "R04": {"ground_truth_label": "Duplicate"}}
    first, sparse = labeling.agreement(decisions)["duplicate"]
    assert first["agreement"] == 0.75 and first["cohen_kappa"] == 0.5
    assert sparse["agreement"] is None and sparse["cohen_kappa"] is None


def test_split_transitive_groups_pairs_and_leakage(tmp_path):
    rows = records(10)
    rows[1] = rows[1].model_copy(update={"project_group_id": rows[0].project_group_id,
                                         "near_duplicate_group_id": "f" * 64})
    rows[2] = rows[2].model_copy(update={"near_duplicate_group_id": "f" * 64})
    pairs_file = tmp_path / "pairs.csv"
    data.write_csv(pairs_file, labeling.PAIR_FIELDS, [{"left": rows[2].record_id, "right": rows[3].record_id}])
    pairs = labeling.pairs_from_csv(pairs_file, rows)
    assignment, result = splitting.split(rows, pairs)
    assert assignment == splitting.split(list(reversed(rows)), pairs)[0]
    assert len({assignment[row.record_id] for row in rows[:4]}) == 1
    assert set(result["partition_counts"]) == set(splitting.PARTITIONS)
    tampered = dict(assignment)
    tampered[rows[3].record_id] = next(value for value in splitting.PARTITIONS if value != tampered[rows[3].record_id])
    with pytest.raises(data.SourceError, match="group_leakage"):
        splitting.check(rows, pairs, tampered)
    rehearsal, quality = splitting.split([*rows, *records(2, "synthetic")], {}, rehearsal=True)
    assert not rehearsal and quality["status"] == "insufficient_independent_components"


def test_metrics_match_known_binary_counts_and_probability_rankings():
    pytest.importorskip("sklearn")
    from backend.app.ml import metrics

    pos, neg = "Duplicate", "Different finding"
    actual = [pos, pos, neg, neg]
    predicted = [pos, neg, pos, neg]
    output = metrics.measure("duplicate", actual, predicted, scores=[0.99, 0.80, 0.30, 0.10])
    assert output["confusion_matrix"] == [[1, 1], [1, 1]]
    assert output["accuracy"] == output["macro"]["f1"] == output["weighted"]["f1"] == 0.5
    assert output["binary"] == {"precision": 0.5, "recall": 0.5, "f1": 0.5, "support": 2,
                                 "false_positive_rate": 0.5, "false_negative_rate": 0.5}
    assert output["pr_auc_average_precision"] == output["roc_auc"] == 1
    assert metrics.majority([pos, neg]) == neg
    assert metrics.measure("duplicate", [pos], [pos], bootstrap=100, groups=["one"])["accuracy_ci95"] is None
    interval = metrics.measure("duplicate", actual * 2, actual * 2, bootstrap=100,
                               groups=[f"source{i}" for i in range(8)])["accuracy_ci95"]
    assert interval["lower"] == interval["upper"] == 1
    with pytest.raises(data.SourceError, match="invalid_binary_scores"):
        metrics.measure("duplicate", actual, predicted, scores=[float("nan")] * 4)


def test_evaluation_rejects_rehearsal_artifacts(tmp_path, capsys):
    staged = tmp_path / "synthetic.jsonl"
    data.write_jsonl(staged, [case(i) for i in range(4)])
    prepared, packet, reviewed, split = (tmp_path / name for name in ("prepared", "packet", "reviewed", "split"))
    assert phase3.main(["prepare", str(staged), str(prepared), "--dataset", "test",
                       "--kind", "synthetic", "--provenance-id", "fixture"]) == 0
    assert phase3.main(["packet", str(prepared), str(packet), "--task", "false_positive", "--rehearsal"]) == 0
    assert phase3.main(["reviews", str(packet), str(reviewed)]) == 0
    assert phase3.main(["split", str(prepared), str(split), "--rehearsal"]) == 0
    out = tmp_path / "evaluation.json"
    assert phase3.main(["evaluate", str(prepared), str(split), str(reviewed), str(out)]) == 2
    assert not out.exists()
    assert "matching_independent_artifacts" in capsys.readouterr().err


def test_end_to_end_evaluation_of_fixture_with_independent_workflow(tmp_path):
    pytest.importorskip("sklearn")
    key = tmp_path / "key"
    key.write_bytes(bytes(range(32)))
    folders = []
    for part in range(2):
        root = tmp_path / f"prepared-{part}"
        stage = tmp_path / f"input-{part}.jsonl"
        data.write_jsonl(stage, [
            case(group * 2 + index, project_group_id=f"project-{group}")
            for group in range(part * 8, (part + 1) * 8) for index in range(2)
        ])
        assert phase3.main(["prepare", str(stage), str(root), "--dataset", f"fixture{part}", "--kind",
                           "approved", "--key-file", str(key), "--provenance-id", "test_fixture"]) == 0
        folders.append(str(root))
    prepared, packet, reviewed, split = (tmp_path / name for name in ("combined", "packet", "reviewed", "split"))
    assert phase3.main(["combine", str(prepared), *folders]) == 0
    assert phase3.main(["packet", str(prepared), str(packet), "--task", "false_positive"]) == 0
    review_rows = data.read_csv(packet / "review.csv", labeling.REVIEW_FIELDS)
    by_project = {row.record_id: row.project_group_id for row in data.load_records(prepared)}
    seen = set()
    expected = {}
    for row in review_rows:
        group = by_project[row["unit_id"]]
        expected[row["unit_id"]] = "Confirmed false positive" if group in seen else "Confirmed true positive"
        seen.add(group)
    sheets = []
    for reviewer in ("R01", "R02"):
        path = tmp_path / f"{reviewer}.csv"
        data.write_csv(path, labeling.REVIEW_FIELDS, [
            decision(row, reviewer, expected[row["unit_id"]],
                     "evidence_contradicts" if expected[row["unit_id"]] == "Confirmed false positive" else "evidence_supports")
            for row in review_rows
        ])
        sheets.append(str(path))
    assert phase3.main(["reviews", str(packet), str(reviewed), *sheets]) == 0
    assert phase3.main(["split", str(prepared), str(split)]) == 0
    assignments = json.loads((split / "split.json").read_bytes())["assignment"]
    predictions, out = tmp_path / "predictions.csv", tmp_path / "result.json"
    data.write_csv(predictions, ("unit_id", "prediction", "positive_score"), [{
        "unit_id": unit, "prediction": label, "positive_score": 1 if label == "Confirmed false positive" else 0,
    } for unit, label in expected.items() if assignments[unit] == "test"])
    command = ["evaluate", str(prepared), str(split), str(reviewed), str(out), "--partition", "test",
               "--predictions", str(predictions), "--method", "rules"]
    assert phase3.main(command) == 2
    assert phase3.main([*command, "--final-holdout"]) == 0
    comparison = json.loads(out.read_bytes())["comparison"]
    assert comparison["majority"]["accuracy"] == .5 and comparison["rules"]["roc_auc"] == 1
