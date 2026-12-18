
"""Create and validate read-only online SQLite backup copies."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory

ASSESSMENT_TABLES = {"assessments"}
EVIDENCE_TABLES = {"projects", "revisions", "decisions", "snapshots"}


def snapshot(source, target, required):
    if not source.is_file():
        raise ValueError("A selected source database does not exist.")
    with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as live, closing(
        sqlite3.connect(target)
    ) as copy:
        live.execute("PRAGMA query_only=ON")
        live.backup(copy)
        if copy.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise ValueError("A backup failed the SQLite integrity check.")
        tables = {name for (name,) in copy.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= tables:
            raise ValueError("A source file does not match the selected CyberGuard database.")
        if copy.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("A backup failed the SQLite reference check.")
        return {"sqlite_schema_version": copy.execute("PRAGMA user_version").fetchone()[0],
                "integrity": "ok"}


def backup(output, assessments, evidence=None):
    if output.exists():
        raise ValueError("Use a new backup output folder.")
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent, prefix="cyberguard-backup-") as staging:
        staging = Path(staging)
        manifest = {"assessments.sqlite3": snapshot(assessments, staging / "assessments.sqlite3", ASSESSMENT_TABLES)}
        if evidence is not None:
            manifest["evidence.sqlite3"] = snapshot(evidence, staging / "evidence.sqlite3", EVIDENCE_TABLES)
        (staging / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        output.mkdir()
        for path in staging.iterdir():
            path.replace(output / path.name)
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--assessments", type=Path, required=True)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args(argv)
    try:
        backup(args.output, args.assessments, args.evidence)
    except ValueError as error:
        parser.exit(2, str(error) + "\n")
    except (OSError, sqlite3.Error):
        parser.exit(2, "Backup could not complete. Check permissions and SQLite availability.\n")
    print("Backup copies passed the SQLite checks.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
