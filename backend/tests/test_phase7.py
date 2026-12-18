"""Offline Phase 7 evaluation and recovery regressions."""
from pathlib import Path
import sqlite3

import pytest

from backend.app import db_backup
from backend.app.evidence_store import EvidenceLibrary, SCHEMA
from backend.app.ml import dataset, labeling, phase7


def packet(tmp_path):
    row = dict.fromkeys(labeling.REVIEW_FIELDS, "")
    row.update(unit_id="synthetic-1", task="impact", left="synthetic-1", case_evidence_ref="E1")
    files = [tmp_path / name for name in ("a.csv", "b.csv")]
    return row, files


def submit(row, alias, label):
    return {**row, "ground_truth_label": label, "reviewer_id": alias, "review_reason": "impact_reviewed",
            "evidence_ref": "E1", "label_timestamp": "2026-01-01T00:00:00+00:00"}


def test_frozen_checksum_and_catalog_arithmetic():
    asset = Path(phase7.__file__).with_name("assets") / "cwe-impact-v1.json"
    result = phase7.catalog(asset)
    assert result["correct"] == 50 and result["count"] == 59
    assert result["macro"]["f1"] == pytest.approx(.7430056)
    assert result["per_class"]["Availability"]["recall"] == pytest.approx(3/7)


@pytest.mark.parametrize("change", ("missing", "duplicate", "same reviewer", "different case", "invalid label"))
def test_review_integrity(tmp_path, change):
    row, (a, b) = packet(tmp_path)
    first = submit(row, "R01", "Integrity")
    second = submit(row, "R02", "Availability")
    examples = {"missing": [], "duplicate": [second, second], "same reviewer": [dict(second, reviewer_id="R01")],
                "different case": [dict(second, left="wrong")], "invalid label": [dict(second, ground_truth_label="Critical")]}
    dataset.write_csv(a, labeling.REVIEW_FIELDS, [first])
    dataset.write_csv(b, labeling.REVIEW_FIELDS, examples[change])
    with pytest.raises(dataset.SourceError):
        phase7.strict_reviews([row], [a, b], None)


def test_conflict_adjudication_does_not_force_one_class(tmp_path):
    row, (a, b) = packet(tmp_path)
    dataset.write_csv(a, labeling.REVIEW_FIELDS, [submit(row, "R01", "Availability")])
    dataset.write_csv(b, labeling.REVIEW_FIELDS, [submit(row, "R02", "Integrity")])
    unresolved, agreement = phase7.strict_reviews([row], [a, b], None)
    assert unresolved[0]["review_status"] == "conflict" and not unresolved[0]["eligible_ground_truth"]
    assert agreement["impact"][0]["agreement"] == 0
    verdict = {field: submit(row, "R03", "Multiple impacts")[field] for field in labeling.DECISION_FIELDS}
    decisions = tmp_path / "adjudication.csv"
    dataset.write_csv(decisions, labeling.DECISION_FIELDS, [verdict])
    resolved, _ = phase7.strict_reviews([row], [a, b], decisions)
    assert resolved[0]["review_status"] == "adjudicated"
    assert resolved[0]["ground_truth_label"] == "Multiple impacts" and not resolved[0]["eligible_ground_truth"]


def test_research_calibration_requires_support_and_disjoint_groups():
    reviews, split, groups, margins = {}, {}, {}, {}
    for part in ("validation", "test"):
        for index, label in enumerate(phase7.IMPACT):
            for number in range(10):
                unit = f"{part}-{index}-{number}"
                reviews[unit] = {"ground_truth_label": label}
                split[unit], groups[unit] = part, unit
                margins[unit] = [3 if i == index else -1 for i in range(3)]
    measured = phase7.calibration(reviews, split, groups, margins)
    assert measured["status"] == "MEASURED" and 0 <= measured["multiclass_brier"] < .05
    assert sum(item["count"] for item in measured["reliability"]) == 30
    margins.pop("test-0-0")
    assert phase7.calibration(reviews, split, groups, margins)["status"] == "INSUFFICIENT DATA"
    groups["test-0-1"] = groups["validation-0-1"]
    with pytest.raises(dataset.SourceError, match="leakage"):
        phase7.calibration(reviews, split, groups, margins)


def test_evidence_migration_repeat_and_recover_from_transaction_failure(tmp_path, monkeypatch):
    file = tmp_path / "prior.sqlite3"
    with sqlite3.connect(file) as db:
        for sql in SCHEMA:
            db.execute(sql)
        db.execute("PRAGMA user_version = 1")
        db.execute("INSERT INTO projects VALUES (?,?)", ("synthetic-project", "Project synthetic"))
    from backend.app import evidence_store
    original = evidence_store.FOLLOWUP_SCHEMA
    monkeypatch.setattr(evidence_store, "FOLLOWUP_SCHEMA", (*original, "INVALID SQL"))
    library = EvidenceLibrary(file)
    with pytest.raises(sqlite3.OperationalError):
        with library.transaction():
            pytest.fail("A failed migration must not open a write transaction")
    with sqlite3.connect(file) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM projects").fetchone() == (1,)
    monkeypatch.setattr(evidence_store, "FOLLOWUP_SCHEMA", original)
    for _ in range(2):
        with library.transaction() as db:
            assert db.execute("PRAGMA user_version").fetchone()[0] == 2
            assert db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
            assert db.execute("SELECT project_key FROM projects").fetchone()[0] == "synthetic-project"
    copied = tmp_path / "restore.sqlite3"
    assert db_backup.snapshot(file, copied, db_backup.EVIDENCE_TABLES)["sqlite_schema_version"] == 2
    with EvidenceLibrary(copied).transaction() as db:
        assert db.execute("SELECT count(*) FROM projects").fetchone()[0] == 1


def test_saved_tls_fields_and_excluded_scope_stay_distinct():
    from backend.app import coverage, reports
    from backend.app.jobs import ActiveJob, create, demo

    job = create("https://training.example/", "demo", "Synthetic Phase 7 scope", ["/excluded"])
    findings, response = demo(ActiveJob(job))
    job.update(status="Complete", findings=findings, responses=[response])
    control_id = "v5.0.0-12.2.2"
    controls = lambda record: {item["id"]: item for item in coverage.coverage(record)["controls"]}
    assert controls(job)[control_id]["status"] == "Not tested"
    saved_response = {**response, "certificate": {"issuer": "Synthetic issuer", "expires": "2027-01-01"}}
    observed = {**job, "profile": "quick", "responses": [saved_response]}
    control = controls(observed)[control_id]
    assert control["status"] != "Not tested" and control["samples"] == 1
    rendered, _ = reports.render(observed, "json")
    import json
    exported = json.loads(rendered)
    assert exported["exclusions"] == ["/excluded"]
    assert exported["responses"][0]["url"] == response["url"]
    assert exported["responses"][0]["certificate"] == saved_response["certificate"]


def test_wrong_project_and_conflicting_revision_cannot_verify():
    from backend.app import finding_workflow as workflow
    from backend.app.jobs import ActiveJob, create, demo

    job = create("https://training.example/", "capture", "Synthetic Phase 7 original", [])
    findings, response = demo(ActiveJob(job))
    old = {**response, "headers": {}, "method": "GET", "collected_at": "2026-01-01T00:00:00+00:00"}
    job.update(status="Complete", responses=[old], findings=findings)
    hsts = next(item for item in findings if item["rule"] == "hsts")
    newer = {**old, "headers": {"strict-transport-security": "max-age=3600"},
             "collected_at": "2026-01-02T00:00:00+00:00"}
    candidate = {**job, "id": "synthetic-later", "responses": [newer]}
    other = {**candidate, "project": "Synthetic Phase 7 different"}
    with pytest.raises(ValueError):
        workflow.retest(hsts, job, other)
    conflicted = candidate
    result, evidence = workflow.retest(hsts, job, conflicted)
    assert result == workflow.Result.INSUFFICIENT
    assert "disagree" in evidence["reason"]
