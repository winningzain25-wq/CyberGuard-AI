"""An append-only SQLite library for saved evidence. The assessment DB is read separately."""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date
import json
import os
from pathlib import Path
import re
import sqlite3
from uuid import uuid4

from . import evidence_review as rules

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "runtime" / "evidence-review.sqlite3"
DECISIONS = {"Accepted", "Returned"}
REASONS = {"Matched saved value", "Clarify scope", "Provide supporting field", "Check recorded value"}


class ReviewConflict(ValueError):
    pass


@dataclass(frozen=True)
class EvidenceLibrary:
    path: Path

    @contextmanager
    def transaction(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("BEGIN IMMEDIATE")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                for statement in SCHEMA:
                    connection.execute(statement)
                connection.execute("PRAGMA user_version = 1")
                version = 1
            if version == 1:
                for statement in FOLLOWUP_SCHEMA:
                    connection.execute(statement)
                connection.execute("PRAGMA user_version = 2")
            elif version != 2:
                raise ValueError("Unsupported evidence library schema version.")
            yield connection
            connection.commit()
        finally:
            connection.close()

    def import_job(self, job, environment=None):
        sample = rules.summarize(job, environment)
        assessment = sample["assessment_id"]
        source_digest = rules.digest({key: sample[key] for key in (
            "fields", "applicable", "collection_time", "sample_complete", "source_limited", "engine_version",
        )})
        revision_digest = rules.digest(sample)
        with self.transaction() as db:
            old = db.execute(
                "SELECT payload,fingerprint FROM revisions WHERE assessment=? ORDER BY version DESC LIMIT 1", (assessment,),
            ).fetchone()
            if old and old["fingerprint"] == revision_digest:
                return public_record(json.loads(old["payload"]))
            prior = json.loads(old["payload"]) if old else None
            if prior and prior["environment"] not in ("Unknown", sample["environment"]):
                raise ValueError("An existing evidence record belongs to another environment.")
            project = db.execute("SELECT alias FROM projects WHERE project_key=?", (sample["project_key"],)).fetchone()
            if project is None:
                alias = "Project " + uuid4().hex[:12]
                db.execute("INSERT INTO projects VALUES (?,?)", (sample["project_key"], alias))
            else:
                alias = project["alias"]
            payload = {
                **sample, "project_alias": alias, "revision_id": str(uuid4()), "source_digest": source_digest,
                "revision": 1 if prior is None else prior["revision"] + 1, "imported_at": rules.now(),
                "supersedes": prior["revision_id"] if prior else None,
            }
            db.execute("INSERT INTO revisions VALUES (?,?,?,?,?,?,?,?)", (
                payload["revision_id"], assessment, payload["revision"], revision_digest, sample["project_key"],
                sample["environment"], payload["imported_at"], rules.canonical(payload),
            ))
            return public_record(payload)

    def list(self, environment=None):
        with self.transaction() as db:
            sql = "SELECT payload FROM revisions"
            parameters = ()
            if environment:
                sql += " WHERE environment=?"
                parameters = (environment,)
            rows = db.execute(sql + " ORDER BY imported DESC", parameters).fetchall()
            return [public_record(json.loads(row["payload"])) for row in rows]

    def inspect(self, revision, earliest=None):
        earliest = checked_date(earliest)
        with self.transaction() as db:
            record = find_record(db, revision)
            return {
                "record": public_record(record), "current": is_current(db, record),
                "claims": evaluated(db, record, earliest), "decisions": decisions(db, revision),
            }

    def decide(self, revision, claim, version, decision, reason):
        if decision not in DECISIONS or reason not in REASONS:
            raise ValueError("Choose a supported personal decision and reason.")
        if decision == "Accepted" and reason != "Matched saved value":
            raise ValueError("Acceptance requires checking the matching saved value.")
        with self.transaction() as db:
            record = find_record(db, revision)
            if not is_current(db, record):
                raise ReviewConflict("The saved revision has been superseded. Review the latest revision.")
            current_claims = {item["id"]: item for item in evaluated(db, record)}
            if claim not in current_claims:
                raise ValueError("The claim does not belong to this evidence revision.")
            if decision == "Accepted" and current_claims[claim]["status"] != "Supported":
                raise ValueError("Acceptance requires a supported claim.")
            history = [event for event in decisions(db, revision) if event["claim"] == claim]
            if version != len(history):
                raise ReviewConflict("The review decision changed. Reload the current history.")
            event = {
                "revision_id": revision, "claim": claim, "version": version + 1, "decision": decision,
                "previous": history[-1]["decision"] if history else "Pending", "reason": reason,
                "time": rules.now(), "identity_source": "Local operator", "review_kind": "Self-reviewed",
            }
            db.execute("INSERT INTO decisions VALUES (?,?,?,?)", (revision, claim, version + 1, rules.canonical(event)))
            return event

    def compare(self, baseline, current):
        with self.transaction() as db:
            return rules.compare_records(find_record(db, baseline), find_record(db, current))

    def assign(self, revision, claim, owner, due):
        if not re.fullmatch(r"Owner [1-9][0-9]{0,5}", owner):
            raise ValueError("Use a local owner alias such as Owner 1.")
        try:
            due = date.fromisoformat(due).isoformat()
        except ValueError as error:
            raise ValueError("Use an ISO calendar date for the follow-up deadline.") from error
        with self.transaction() as db:
            record = find_record(db, revision)
            accepted = {event["claim"]: event["decision"] for event in decisions(db, revision)}
            supported = {item["id"] for item in evaluated(db, record) if item["status"] == "Supported"}
            if not is_current(db, record) or accepted.get(claim) != "Accepted" or claim not in supported:
                raise ValueError("An assigned follow-up requires a currently supported, self-reviewed claim.")
            existing = db.execute(
                "SELECT payload FROM followups WHERE revision=? AND claim=?", (revision, claim),
            ).fetchone()
            if existing:
                task = json.loads(existing["payload"])
                if (task["owner"], task["due"]) != (owner, due):
                    raise ReviewConflict("This claim already has a follow-up. Reopen its task history.")
                return task
            task = {"id": str(uuid4()), "claim": claim, "revision_id": revision,
                    "owner": owner, "due": due, "status": "Open", "closure_revision": None,
                    "assigned_at": rules.now(), "closed_at": None,
                    "version": 0, "history": []}
            db.execute("INSERT INTO followups VALUES (?,?,?,?)", (task["id"], revision, claim, rules.canonical(task)))
            return task

    def close_followup(self, task_id, closure_revision, version=None):
        with self.transaction() as db:
            task = find_task(db, task_id)
            check_task_version(task, version)
            if task["status"] == "Closed":
                if task["closure_revision"] != closure_revision:
                    raise ReviewConflict("A different closure revision was already recorded.")
                return task
            baseline = find_record(db, task["revision_id"])
            current = find_record(db, closure_revision)
            comparison = rules.compare_records(baseline, current)
            if baseline["assessment_id"] == current["assessment_id"] or comparison["coverage"] != "Recorded path sets match":
                raise ValueError("Closure requires a separate assessment with matching recorded path coverage.")
            earlier_collection = baseline["collection_time"]
            later_collection = current["collection_time"]
            if earlier_collection and later_collection and later_collection <= earlier_collection:
                raise ValueError("Closure needs later collected evidence when both collection times are recorded.")
            if not is_current(db, current):
                raise ReviewConflict("Use the current closure evidence revision.")
            if task["claim"].startswith("observation-"):
                raise ValueError("An observation's row position cannot establish its identity across assessments.")
            decisions_by_claim = {event["claim"]: event["decision"] for event in decisions(db, closure_revision)}
            supported = {claim["id"] for claim in evaluated(db, current) if claim["status"] == "Supported"}
            if task["claim"] not in supported or decisions_by_claim.get(task["claim"]) != "Accepted":
                raise ValueError("Closure requires the same supported claim to be self-reviewed in the later revision.")
            task.update(status="Closed", closure_revision=closure_revision, closed_at=rules.now())
            return save_task(db, task, "Closed after reviewing a comparable saved field. Remediation was not verified.")

    def reopen_followup(self, task_id, version, reason):
        if reason not in {"Evidence recheck needed", "Closure evidence superseded"}:
            raise ValueError("Choose a supported reopening reason.")
        with self.transaction() as db:
            task = find_task(db, task_id)
            check_task_version(task, version)
            if task["status"] != "Closed":
                raise ReviewConflict("Only a closed follow-up can be reopened.")
            previous_revision = task["closure_revision"]
            task.update(status="Open", closure_revision=None, closed_at=None)
            return save_task(db, task, reason, previous_revision)

    def followups(self, revision):
        with self.transaction() as db:
            find_record(db, revision)
            return tasks(db, revision)

    def snapshot(self, revision, earliest=None):
        from .evidence_report import assemble
        earliest = checked_date(earliest)
        with self.transaction() as db:
            record = find_record(db, revision)
            if not is_current(db, record):
                raise ReviewConflict("Use an archived report for a superseded revision.")
            report = assemble(public_record(record), evaluated(db, record, earliest), decisions(db, revision), earliest,
                              tasks(db, revision))
            db.execute("INSERT INTO snapshots VALUES (?,?,?)", (
                report.id, revision, rules.canonical(report.model_dump(mode="json", exclude_unset=True)),
            ))
            return report

    def report(self, snapshot_id):
        from .evidence_report import ReviewReport
        with self.transaction() as db:
            row = db.execute("SELECT payload FROM snapshots WHERE id=?", (snapshot_id,)).fetchone()
            if not row:
                raise KeyError("Report snapshot is unavailable.")
            return ReviewReport.model_validate_json(row["payload"])


def library():
    return EvidenceLibrary(Path(os.getenv("CYBERGUARD_EVIDENCE_DB", str(DEFAULT_PATH))))


def public_record(record):
    return {key: record[key] for key in (
        "assessment_id", "project_alias", "environment", "input_method", "profile", "created_at", "collection_time",
        "engine_version", "revision_id", "revision", "source_digest", "imported_at", "supersedes", "sample_complete",
        "source_limited",
    )}


def checked_date(value):
    if value is None:
        return None
    output = rules.utc(value)
    if output is None:
        raise ValueError("Use a timezone-aware ISO date for the review window.")
    return output


def find_record(db, revision):
    row = db.execute("SELECT payload FROM revisions WHERE id=?", (revision,)).fetchone()
    if row is None:
        raise KeyError("Evidence revision is unavailable.")
    return json.loads(row["payload"])


def is_current(db, record):
    return db.execute("SELECT MAX(version) FROM revisions WHERE assessment=?", (
        record["assessment_id"],
    )).fetchone()[0] == record["revision"]


def decisions(db, revision):
    return [json.loads(row["payload"]) for row in db.execute(
        "SELECT payload FROM decisions WHERE revision=? ORDER BY rowid", (revision,),
    )]


def find_task(db, task_id):
    row = db.execute("SELECT payload FROM followups WHERE id=?", (task_id,)).fetchone()
    if row is None:
        raise KeyError("Follow-up is unavailable.")
    return json.loads(row["payload"])


def check_task_version(task, version):
    if version is not None and task.get("version", 0) != version:
        raise ReviewConflict("The follow-up changed. Reload its history.")


def save_task(db, task, reason, previous_revision=None):
    task["version"] = task.get("version", 0) + 1
    task.setdefault("history", []).append({"version": task["version"], "status": task["status"], "time": rules.now(),
                                          "reason": reason, "revision": previous_revision or task["closure_revision"]})
    db.execute("UPDATE followups SET payload=? WHERE id=?", (rules.canonical(task), task["id"]))
    return task


def tasks(db, revision):
    return [json.loads(row["payload"]) for row in db.execute(
        "SELECT payload FROM followups WHERE revision=? ORDER BY rowid", (revision,),
    )]


def evaluated(db, record, earliest=None):
    peers = db.execute(
        "SELECT r.payload FROM revisions r WHERE r.project=? AND r.environment=? AND r.assessment<>? "
        "AND r.version=(SELECT MAX(other.version) FROM revisions other WHERE other.assessment=r.assessment)",
        (record["project_key"], record["environment"], record["assessment_id"]),
    )
    rivals = [json.loads(row["payload"]) for row in peers]
    eligible = [peer for peer in rivals if all(peer[key] == record[key] for key in (
        "scope_key", "profile", "input_method", "engine_version",
    ))]
    return list(rules.claims(record, eligible, earliest))


SCHEMA = (
    "CREATE TABLE projects (project_key TEXT PRIMARY KEY, alias TEXT NOT NULL UNIQUE)",
    "CREATE TABLE revisions (id TEXT PRIMARY KEY, assessment TEXT NOT NULL, version INTEGER NOT NULL, "
    "fingerprint TEXT NOT NULL, project TEXT NOT NULL REFERENCES projects(project_key), environment TEXT NOT NULL, "
    "imported TEXT NOT NULL, payload TEXT NOT NULL, UNIQUE(assessment,version))",
    "CREATE INDEX revisions_history ON revisions(project,environment,imported)",
    "CREATE TABLE decisions (revision TEXT NOT NULL REFERENCES revisions(id), claim TEXT NOT NULL, "
    "version INTEGER NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(revision,claim,version))",
    "CREATE TABLE snapshots (id TEXT PRIMARY KEY, revision TEXT NOT NULL REFERENCES revisions(id), payload TEXT NOT NULL)",
)

FOLLOWUP_SCHEMA = (
    "CREATE TABLE followups (id TEXT PRIMARY KEY, revision TEXT NOT NULL REFERENCES revisions(id), claim TEXT NOT NULL, "
    "payload TEXT NOT NULL, UNIQUE(revision,claim))",
)

