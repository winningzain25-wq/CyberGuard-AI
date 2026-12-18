# Saved evidence review on Windows

From the checkout root:

```powershell
cd .
$env:CYBERGUARD_EVIDENCE_DB = "$PWD\runtime\my-evidence-review.sqlite3"
& .\.venv\Scripts\python.exe -m backend.app.evidence_cli sample docs\samples
& .\.venv\Scripts\python.exe -m pytest backend/tests -q
& .\.venv\Scripts\python.exe -m backend.app.evidence_pilot
```

For an existing assessment, use `python -m backend.app.evidence_cli import ASSESSMENT_ID`, then `inspect REVISION_ID`. Review the exact saved field before running `decide REVISION_ID response_count 0` for a pending response-count claim. Run `snapshot REVISION_ID runtime/review-exports` to get PDF, HTML and JSON. Use `export SNAPSHOT_ID runtime/review-exports` to reproduce a saved report. Substituting real IDs is required. The local API exposes the same steps under `/api/evidence`. To reveal the collapsed panel in Reports for an installed UI, set `VITE_SAVED_EVIDENCE_REVIEW=1` before the frontend build.

## Environment guide

| Environment | Accepted offline evidence | Running site | Example and export |
| --- | --- | --- | --- |
| Public | Finished saved public assessment or explicitly classified offline capture | Needed only for the existing live public profiles | Import a synthetic saved HAR capture and declare Public. Open its pinned review snapshot |
| Private | Finished registered private assessment or a sanitized offline capture declared Private | Needed only for the existing registered private profile | Import a sanitized private-scope fixture. Open its pinned review snapshot |
| Localhost | Finished registered loopback assessment or a sanitized capture declared Localhost | Needed only for the existing loopback profile, on the machine running the backend | Import a synthetic localhost fixture or use the separate offline demo. Open its pinned review snapshot |
| Undeployed | Saved results from the existing offline artifact engines for OpenAPI, npm lockfile, Python, container configuration or sanitized SARIF | No | Import the result of a local synthetic artifact. Open its pinned review snapshot. Runtime is unobserved |

The existing profile selector lists all four evidence environments. Selecting one clears the URL and open result and leaves the audit button inactive until a URL profile is explicitly selected. Use the Offline Engines and Review Workspaces or HTTP Workbench links for input. Capture provenance is recorded when an existing capture is imported into the evidence library. Artifact origin is derived from the saved offline engine. Missing historical provenance remains Unknown, and demo evidence remains Demo. The new review exports support all environments. The legacy exports keep their previous contracts.

## Relationships and scope

The existing SQLAlchemy `Assessment` supplies the saved JSON read by the import route. The review library stores an opaque project alias and revision rows in a separate SQLite file. A revision includes the original assessment ID, local scope key, environment, collection and import times, input method, source-reported engine version where available, and a digest of allowlisted fields. Its findings use typed facts such as a response count or a source-reported severity. Source fields from the original assessment remain separate from review decisions. User-entered hostnames, paths, free text, request bodies and credential fields are excluded from reviewed exports.

Each revision has append-only decision events. Accepting requires a supported current claim and the expected decision version. Snapshot creation pins the sanitized projection, applicable count, review history and supporting field locators. The same model renders all three reviewed formats. New revisions and newly conflicting records affect new reviews. Old snapshots remain reproducible. For a previously captured path with no entry in the next sample, the comparison records unavailable coverage.

The local claim explanation endpoint is `GET /api/evidence/records/{revision}/claims/{claim}/explanation`. The exact saved-field citation and the versioned local article guidance have separate fields. Unsupported facts return an abstention.

The library records current personal decisions as Self-reviewed. Use the batch API to preview up to 20 saved records before import and discard the preview to cancel. Committed items are idempotent per current revision and item errors are reported individually. The follow-up API assigns a numbered local owner alias and due date to a supported, self-reviewed claim. Closure requires a later compatible evidence revision and leaves both review histories intact. Team identity, reviewer-defined requirement mapping, recurrence, and reminders remain pending. Scope limits and assessment engines continue to be handled by the existing code. The evidence commands have no target or provider calls.

## Migration and recovery

The review database initializes lazily with transactional SQLite migrations through schema version 2. Existing assessment tables require no migration. Back up the two SQLite files independently while the application is stopped or use SQLite's online backup API. Verify the copies with `PRAGMA integrity_check` and retain the old versions together if the backup must preserve links to saved assessments. Roll back with the previous application version and keep the evidence sidecar for future export. Preserve all databases when reverting. Unset `CYBERGUARD_EVIDENCE_DB` to return to the default sidecar path. Tests cover clean initialization, rollback of interrupted DDL, repeat startup, version 1 upgrade and restoration from a disposable copy.

PostgreSQL and Docker are optional. Existing compose verification uses `docker compose up --build` on an isolated instance. The new review sidecar uses SQLite even when the legacy engine points to a disposable PostgreSQL instance. Both optional integration checks remain unverified in this run.

## Six-minute offline walkthrough

1. Minute 1. Open an existing offline demo in CyberGuard, or generate the synthetic sample above. Identify the environment, input method and original saved assessment.
2. Minute 2. Inspect the original revision. Find the response count and corresponding field locator.
3. Minute 3. Inspect the accepted response-count claim and the withheld observation-count claim. Note the missing saved field.
4. Minute 4. Open the PDF and JSON side by side. Compare the report and revision IDs, coverage, edition and review decision.
5. Minute 5. Export the same snapshot again. Compare SHA-256 on the two files of the same format.
6. Minute 6. Inspect the fixture comparison test for a path absent from the later capture. Describe it as unavailable evidence.

