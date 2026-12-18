import base64
import json
from pathlib import Path
import re
import sqlite3
from uuid import uuid4
import zlib

import pytest

from backend.app.evidence_report import render
from backend.app.evidence_store import EvidenceLibrary, ReviewConflict


def job(**changes):
    return {
        "id": str(uuid4()), "project": "secret-test.internal", "target": "https://secret-test.internal/marker-auth-token",
        "profile": "capture", "status": "Complete", "created": "2026-12-01T10:00:00+00:00",
        "requests": 0, "responses": [{"url": f"https://secret-test.internal/{index}"} for index in range(3)],
        **changes,
    }


@pytest.fixture
def library(tmp_path):
    return EvidenceLibrary(tmp_path / "review.sqlite3")


def code(library, record):
    return {claim["id"]: claim for claim in library.inspect(record["revision_id"])["claims"]}


def pdf_content(content):
    commands = re.findall(rb"\bstream\r?\n(.*?)\s*endstream\b", content, re.S)
    return "\n".join(zlib.decompress(base64.a85decode(value.strip(), adobe=True)).decode() for value in commands)


def test_manifest_reports_and_restart(library):
    manifest = json.loads(Path(__file__).with_name("evidence_expectations.json").read_text())
    record = library.import_job(job(), "Public")
    revision = record["revision_id"]
    for item in manifest["positive"]:
        library.decide(revision, item["id"], 0, "Accepted", "Matched saved value")
    snapshot = library.snapshot(revision)
    assert len(snapshot.conclusions) == len(manifest["positive"])
    assert len(snapshot.unresolved) == len(manifest["unresolved"])
    restarted = EvidenceLibrary(library.path)
    stored = restarted.report(snapshot.id)
    assert len(restarted.inspect(revision)["decisions"]) == 2
    assert stored == snapshot
    for format in ("json", "html", "pdf"):
        data, _ = render(snapshot, format)
        assert render(stored, format)[0] == data
        output = pdf_content(data) if format == "pdf" else data.decode("utf-8")
        assert revision in output and record["assessment_id"] in output
        for expected, claim in zip(manifest["positive"], reversed(snapshot.conclusions)):
            assert claim.id == expected["id"] and claim.value == expected["value"]
            assert claim.locator == expected["locator"] and claim.locator in output
            assert claim.statement_id in output
        for expected, claim in zip(manifest["unresolved"], snapshot.unresolved):
            assert claim.id == expected["id"] and claim.status == expected["status"] and claim.value is None
            assert claim.status in output
        assert "Self-reviewed" in output and "Public" in output
        assert all(value not in output for value in manifest["forbidden"])


def test_superseded_revision_and_concurrent_decisions(library):
    source = job()
    first = library.import_job(source, "Private")
    revision = first["revision_id"]
    library.decide(revision, "request_count", 0, "Accepted", "Matched saved value")
    earlier = library.snapshot(revision)
    with pytest.raises(ReviewConflict):
        library.decide(revision, "request_count", 0, "Returned", "Check recorded value")
    second = library.import_job({**source, "requests": 1}, "Private")
    assert second["supersedes"] == revision and second["revision"] == 2
    assert library.import_job({**source, "requests": 1}, "Private") == second
    with pytest.raises(ReviewConflict):
        library.snapshot(revision)
    assert library.snapshot(second["revision_id"]).conclusions == ()
    assert library.report(earlier.id) == earlier
    restored = library.import_job(source, "Private")
    assert restored["revision"] == 3 and restored["supersedes"] == second["revision_id"]


def test_conflict_date_and_duplicate_source(library):
    original = job(collection_time="2026-12-01T09:00:00+00:00")
    first = library.import_job(original, "Public")
    copy = library.import_job({**original, "id": str(uuid4())}, "Public")
    assert first["source_digest"] == copy["source_digest"]
    assert code(library, first)["request_count"]["status"] == "Supported"
    library.decide(first["revision_id"], "request_count", 0, "Accepted", "Matched saved value")
    assert library.inspect(first["revision_id"], "2026-12-02T00:00:00Z")["claims"][0]["status"] == "Historical only"
    conflict = library.import_job({**original, "id": str(uuid4()), "requests": 1}, "Public")
    claim = code(library, first)["request_count"]
    assert claim["status"] == "Conflicting" and claim["contradicts"] == [conflict["revision_id"]]
    assert library.snapshot(first["revision_id"]).conclusions == ()


def test_cross_scope_and_missing_paths(library):
    first_job = job()
    first = library.import_job(first_job, "Public")
    later = {**first_job, "id": str(uuid4()), "created": "2026-12-02T10:00:00+00:00",
             "responses": first_job["responses"][:2]}
    second = library.import_job(later, "Public")
    report = library.compare(first["revision_id"], second["revision_id"])
    assert report["unavailable_paths"] == 1 and report["new_paths"] == 0
    for project, environment in ((first_job["project"], "Private"), ("Another project", "Public")):
        foreign = library.import_job({**later, "id": str(uuid4()), "project": project}, environment)
        with pytest.raises(ValueError, match="differ"):
            library.compare(first["revision_id"], foreign["revision_id"])
    with pytest.raises(ValueError, match="does not belong"):
        library.decide(first["revision_id"], "invented-claim", 0, "Accepted", "Matched saved value")


def test_provenance_all_inputs_and_backup(library, tmp_path):
    inputs = (
        (job(profile="quick"), None, "Public"), (job(profile="private"), None, "Private"),
        (job(profile="private", local_lab=True), None, "Localhost"),
        (job(profile="npm", artifact={"engine": {"version": "1.0"}, "sha256": "a" * 64}), None, "Undeployed"),
        (job(profile="demo"), None, "Demo"), (job(), None, "Unknown"),
    )
    samples = [library.import_job(item, declaration) for item, declaration, _ in inputs]
    assert [sample["environment"] for sample in samples] == [expected for _, _, expected in inputs]
    for sample in samples:
        assert library.list(sample["environment"]) == [sample]
        assert library.snapshot(sample["revision_id"]).conclusions == ()
    path = tmp_path / "backup.sqlite3"
    with sqlite3.connect(library.path) as db, sqlite3.connect(path) as backup:
        db.backup(backup)
        assert backup.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert EvidenceLibrary(path).list() == library.list()
    assert library.list("Public")[0]["collection_time"] is None


def test_failed_initial_migration_rolls_back(tmp_path, monkeypatch):
    from backend.app import evidence_store
    path = tmp_path / "interrupted.sqlite3"
    schema = evidence_store.SCHEMA
    engine = EvidenceLibrary(path)
    with monkeypatch.context() as patch:
        patch.setattr(evidence_store, "SCHEMA", (*schema[:1], "INVALID DDL"))
        with pytest.raises(sqlite3.OperationalError):
            engine.list()
    with sqlite3.connect(path) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 0
        assert db.execute("SELECT name FROM sqlite_master WHERE name='projects'").fetchone() is None
    assert engine.list() == []


def test_upgrade_and_closure_preserve_review_history(library):
    from backend.app.evidence_store import SCHEMA

    with sqlite3.connect(library.path) as db:
        for statement in SCHEMA:
            db.execute(statement)
        db.execute("PRAGMA user_version=1")
    first_job = job()
    first = library.import_job(first_job, "Private")
    revision = first["revision_id"]
    with sqlite3.connect(library.path) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 2
    event = library.decide(revision, "response_count", 0, "Accepted", "Matched saved value")
    snapshot = library.snapshot(revision)
    task = library.assign(revision, "response_count", "Owner 1", "2026-12-20")
    current_job = {**first_job, "id": str(uuid4()), "created": "2026-12-02T10:00:00+00:00"}
    private = library.import_job(current_job, "Private")
    foreign = library.import_job({**current_job, "id": str(uuid4())}, "Public")
    with pytest.raises(ValueError, match="differ"):
        library.close_followup(task["id"], foreign["revision_id"])
    with pytest.raises(ValueError, match="self-reviewed"):
        library.close_followup(task["id"], private["revision_id"])
    library.decide(private["revision_id"], "response_count", 0, "Accepted", "Matched saved value")
    closed = library.close_followup(task["id"], private["revision_id"])
    assert closed["status"] == "Closed" and closed["closure_revision"] == private["revision_id"]
    latest = EvidenceLibrary(library.path)
    assert latest.followups(revision) == [closed]
    assert latest.inspect(revision)["decisions"] == [event]
    assert [decision["revision_id"] for decision in latest.inspect(private["revision_id"])["decisions"]] == [private["revision_id"]]
    assert latest.report(snapshot.id).followups == ()
    assert latest.snapshot(revision).followups[0].status == "Closed"


def test_saved_assessment_to_matching_downloads_via_api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from backend.app import store
    from backend.app.main import app

    engine = create_engine("sqlite:///" + (tmp_path / "existing.sqlite3").as_posix())
    monkeypatch.setattr(store, "engine", engine)
    monkeypatch.setenv("CYBERGUARD_EVIDENCE_DB", str(tmp_path / "review.sqlite3"))
    source = job()
    try:
        with TestClient(app, base_url="http://localhost:8765") as client:
            store.save(source)
            selected = {"assessment_id": source["id"], "environment": "Public"}
            batch = client.post("/api/evidence/batch", json={"records": [selected, selected, {"assessment_id": str(uuid4())}]})
            assert [record["status"] for record in batch.json()["items"]] == ["Preview", "Duplicate selection", "Unavailable"]
            assert client.get("/api/evidence/records").json() == []
            imported = client.post("/api/evidence/records", json={"assessment_id": source["id"], "environment": "Public"})
            assert imported.status_code == 201
            revision = imported.json()["revision_id"]
            endpoint = f"/api/evidence/records/{revision}"
            supported = client.get(endpoint + "/claims/response_count/explanation").json()
            assert supported["fact"]["field"] == "/responses" and supported["fact"]["value"] == 3
            assert supported["guidance"] and all(article["version"] for article in supported["guidance"])
            withheld = client.get(endpoint + "/claims/observation_count/explanation").json()
            assert withheld["fact"] is None and withheld["unknowns"]
            assert client.get(endpoint + "/claims/invented/explanation").status_code == 404
            assert client.post(endpoint + "/decisions", json={
                "claim": "response_count", "version": 0, "decision": "Accepted", "reason": "Matched saved value",
            }).status_code == 201
            report = client.post(endpoint + "/reports", json={})
            assert report.status_code == 201
            pathname = "/api/evidence/reports/" + report.json()["id"]
            assert client.get(pathname + "/json").json() == report.json()
            assert client.get(pathname + "/pdf").content.startswith(b"%PDF")
            assert client.get(pathname + "/html").status_code == 200
            assert client.get(pathname + "/exe").status_code == 422
            assert client.get(pathname + "/json").json() == report.json()
            assert store.get(source["id"]) == source
    finally:
        engine.dispose()

