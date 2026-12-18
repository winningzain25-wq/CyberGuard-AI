
import csv
import json
import sqlite3

import pytest

from backend.app.ml import dataset as data, labeling, phase3b, splitting, study_sources as sources

KEY = b"a" * 32
HISTORICAL_ID = "12345678-aaaa-bbbb-cccc-000000000001"


def fixture_job(**updates):
    target = "https://private-host.example.invalid/private-path"
    return {
        "id": HISTORICAL_ID, "target": target, "project": "private-project", "profile": "private",
        "requests": 1, "status": "Complete", "exclusions": [],
        "responses": [{"url": target, "status": 200, "method": "GET",
                       "headers": {"content-type": "text/html; secret-private-content",
                                   "server": "private-server", "set-cookie": "secret-private-cookie"}}],
        "findings": [{"id": "hsts-legacy", "title": "HSTS policy absent", "category": "Transport",
                      "severity": "Low", "resource": target, "evidence": "secret-private-evidence", "status": "Observed"}],
        **updates,
    }


def sqlite_fixture(tmp_path, jobs):
    path = tmp_path / "read-only.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE assessments(id TEXT PRIMARY KEY, data TEXT)")
        db.executemany("INSERT INTO assessments VALUES (?,?)", [(job["id"], json.dumps(job)) for job in jobs])
    return path


def packet(tmp_path):
    database = sqlite_fixture(tmp_path, [fixture_job()])
    original = database.read_bytes()
    key = tmp_path / "key"
    key.write_bytes(KEY)
    root = tmp_path / "pilot"
    assert phase3b.main(["pilot", str(database), str(key), str(root)]) == 0
    assert database.read_bytes() == original
    return root


def benchmark_file(path, rows):
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["# test name", "category", "real vulnerability", "cwe", "Benchmark version: 1.2"])
        writer.writerows(rows)


def test_benchmark_project_keeps_publisher_labels_separate(tmp_path):
    path = tmp_path / "benchmark.csv"
    benchmark_file(path, [
        ("BenchmarkTest00001", "securecookie", "true", "614"),
        ("BenchmarkTest00002", "securecookie", "false", "614"),
        ("BenchmarkTest00003", "other", "true", "255"),
    ])
    rows, labels, counts = sources.benchmark_rows(path, KEY)
    assert counts == {"original": 3, "normalized": 2, "out_of_scope_category": 1,
                      "publisher_true": 1, "publisher_false": 1}
    assert all(row.source_type == "benchmark" for row in rows)
    assert {row["source_boolean"] for row in labels} == {True, False}
    assert all(row["label_source"] == "published_benchmark" and not row["eligible_ground_truth"] for row in labels)
    assert all(row.reported_severity is None for row in rows)
    assert "BenchmarkTest" not in data.canonical([row.model_dump() for row in rows])
    assert not list(labeling.make_packet(rows, {}, "false_positive"))
    assert splitting.split(rows, {})[1]["eligible_records"] == 0


@pytest.mark.parametrize("rows,reason", [
    ([("BenchmarkTest00001", "securecookie", "confirmed true positive", "614")], "invalid_or_duplicate"),
    ([("BenchmarkTest00001", "securecookie", "true", "123")], "unexpected_benchmark_category_key"),
    ([("BenchmarkTest00001", "securecookie", "true", "614")] * 2, "invalid_or_duplicate"),
    ([("private-data", "securecookie", "true", "614")], "invalid_or_duplicate"),
])
def test_benchmark_rejects_bad_labels_duplicates_and_identifiers(tmp_path, rows, reason):
    path = tmp_path / "input.csv"
    benchmark_file(path, rows)
    with pytest.raises(data.SourceError, match=reason):
        sources.benchmark_rows(path, KEY)


def test_benchmark_blocks_unpinned_acquisition(tmp_path, capsys):
    raw, license, key, out = (tmp_path / name for name in ("case.csv", "license", "key", "out"))
    raw.write_text("untrusted file")
    license.write_text("untrusted license")
    key.write_bytes(KEY)
    assert phase3b.main(["benchmark", str(raw), str(license), str(key), str(out), "--downloaded", "2026-12-18"]) == 2
    assert "checksum_mismatch" in capsys.readouterr().err and not out.exists()


def test_pilot_readonly_redaction_and_reviewer_copy_isolation(tmp_path):
    root = packet(tmp_path)
    left = root / "reviewer_A" / "review.csv"
    right = root / "reviewer_B" / "review.csv"
    assert left.read_bytes() == right.read_bytes()
    assert all(not candidate["ground_truth_label"] for candidate in data.read_csv(left, labeling.REVIEW_FIELDS))
    evidence = (root / "reviewer_A/evidence.csv").read_text(encoding="utf-8")
    assert "Review whether" in evidence and "False" in evidence
    for path in [left, right, *root.glob("reviewer_*/evidence.csv")]:
        text = path.read_text(encoding="utf-8")
        assert all(secret not in text for secret in ("private-host", "secret-private", "private-project",
                                                       HISTORICAL_ID, "Low", "Observed"))
    assert "assessment_id" not in evidence
    assert HISTORICAL_ID in (root / "curator/trace.jsonl").read_text()
    left.write_text("checked by one reviewer", encoding="utf-8")
    assert left.read_bytes() != right.read_bytes()
    assert not (root / "reviewer_A/trace.jsonl").exists()
    assert len(data.load_records(root / "prepared")) == 1


def reviewers(root, temp, same_alias=False, wrong_label=False):
    expected = data.read_csv(root / "curator/review.csv", labeling.REVIEW_FIELDS)[0]
    outputs = []
    for i in range(2):
        filename = temp / f"submission-{i}.csv"
        data.write_csv(filename, labeling.REVIEW_FIELDS, [{
            **expected, "reviewer_id": "R01" if same_alias else f"R0{i+1}",
            "ground_truth_label": "scanner score" if wrong_label else "Confirmed true positive",
            "review_reason": "evidence_supports", "evidence_ref": expected["case_evidence_ref"],
            "label_timestamp": "2026-12-18T10:00:00Z",
        }])
        outputs.append(str(filename))
    return outputs


def test_submit_quarantines_same_reviewer_and_invalid_label(tmp_path, capsys):
    root = packet(tmp_path)
    out = tmp_path / "reviewed"
    a, b = reviewers(root, tmp_path, same_alias=True)
    command = ["submit", str(root), str(out), "--reviewer-a", a, "--reviewer-b", b]
    assert phase3b.main(command) == 2 and "distinct_consistent_aliases" in capsys.readouterr().err
    for path in (a, b):
        from pathlib import Path
        Path(path).unlink()
    reviewers(root, tmp_path, wrong_label=True)
    assert phase3b.main(command) == 2 and "invalid_review_decision" in capsys.readouterr().err
    assert not out.exists()


def test_readiness_when_reviewed_but_one_group(tmp_path):
    root = packet(tmp_path)
    out = tmp_path / "reviewed"
    a, b = reviewers(root, tmp_path)
    assert phase3b.main(["submit", str(root), str(out), "--reviewer-a", a, "--reviewer-b", b]) == 0
    readiness = tmp_path / "readiness.json"
    assert phase3b.main(["readiness", str(root / "prepared"), str(out), str(readiness)]) == 0
    result = json.loads(readiness.read_bytes())
    assert result["independent_class_counts"] == {"Confirmed true positive": 1}
    assert result["decision"] == "NOT READY FOR MODEL TRAINING"
    assert result["split"]["component_count"] == 1 and result["training_eligible"] == 0


def test_pilot_excludes_fixtures_preserves_duplicate_candidates_and_never_overwrites(tmp_path):
    a = fixture_job()
    b = fixture_job(id="12345678-aaaa-bbbb-cccc-000000000002")
    synthetic = fixture_job(id="12345678-aaaa-bbbb-cccc-000000000003", profile="demo")
    database = sqlite_fixture(tmp_path, [a, b, synthetic])
    jobs = sources.historical_jobs(database)
    rows, _, excluded = sources.candidate_records(jobs, KEY)
    assert len(rows) == 2 and len({row.finding_group_id for row in rows}) == 1
    assert excluded == {"fixture_unknown_or_unfinished": 1}
    actual = sources.inventory(jobs)
    assert actual["candidate_duplicate_pairs"] == 3 and actual["unique_rule_resource_keys"] == 1
    key, output = tmp_path / "key", tmp_path / "pilot"
    key.write_bytes(KEY)
    assert phase3b.main(["pilot", str(database), str(key), str(output)]) == 0
    assert phase3b.main(["pilot", str(database), str(key), str(output)]) == 2
    assert data.verify(output, "pilot")["phase"] == "pilot"
