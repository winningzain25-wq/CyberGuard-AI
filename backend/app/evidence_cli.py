"""Manage saved-evidence reviews offline, without starting the web application."""
import argparse
import json
from pathlib import Path

from .evidence_report import render
from .evidence_store import library


def export(report, output):
    output.mkdir(parents=True, exist_ok=True)
    for format in ("pdf", "json", "html"):
        data, _ = render(report, format)
        (output / f"review-{report.id}.{format}").write_bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    importer = commands.add_parser("import")
    importer.add_argument("assessment_id")
    importer.add_argument("--environment", choices=("Public", "Private", "Localhost", "Undeployed", "Unknown"))
    inspect = commands.add_parser("inspect")
    inspect.add_argument("revision")
    decide = commands.add_parser("decide")
    decide.add_argument("revision")
    decide.add_argument("claim")
    decide.add_argument("version", type=int)
    decide.add_argument("--return-for-clarification", action="store_true")
    snapshot = commands.add_parser("snapshot")
    snapshot.add_argument("revision")
    snapshot.add_argument("output", type=Path)
    reprint = commands.add_parser("export")
    reprint.add_argument("snapshot")
    reprint.add_argument("output", type=Path)
    demo = commands.add_parser("sample")
    demo.add_argument("output", type=Path)
    args = parser.parse_args()
    evidence = library()
    try:
        match args.command:
            case "import":
                from . import store
                job = store.get(args.assessment_id)
                if not job:
                    raise ValueError("Saved assessment is unavailable.")
                result = evidence.import_job(job, args.environment)
            case "inspect":
                result = evidence.inspect(args.revision)
            case "decide":
                result = evidence.decide(
                    args.revision, args.claim, args.version,
                    "Returned" if args.return_for_clarification else "Accepted",
                    "Provide supporting field" if args.return_for_clarification else "Matched saved value",
                )
            case "snapshot":
                report = evidence.snapshot(args.revision)
                export(report, args.output)
                result = {"report_id": report.id, "output": str(args.output)}
            case "export":
                report = evidence.report(args.snapshot)
                export(report, args.output)
                result = {"report_id": report.id, "output": str(args.output)}
            case "sample":
                record = evidence.import_job({
                    "id": "901c6634-9907-4e1b-ac24-f1e8960f937d", "project": "Synthetic example",
                    "target": "https://example.test/", "profile": "demo", "status": "Complete",
                    "created": "2026-12-01T10:00:00+00:00", "requests": 0, "responses": [{}, {}, {}],
                })
                revision = record["revision_id"]
                existing = {event["claim"]: event for event in evidence.inspect(revision)["decisions"]}
                if "response_count" not in existing:
                    evidence.decide(revision, "response_count", 0, "Accepted", "Matched saved value")
                report = evidence.snapshot(revision)
                export(report, args.output)
                result = {"report_id": report.id, "conclusions": len(report.conclusions), "unresolved": len(report.unresolved)}
        print(json.dumps(result, indent=2))
    except (KeyError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

