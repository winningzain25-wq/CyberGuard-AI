# CyberGuard AI v1.4 | Final engineering report

Engineering acceptance was performed locally on Windows 10 Pro using Edge, Python 3.11, and the installed OWASP ZAP 2.17.1. The phase worked from a preexisting modified checkout. Changes were kept local and original assessment records were preserved.

## Implemented improvements

| Original problem | Root cause and implemented fix |
| --- | --- |
| ZAP child failed to start when port 8091 was occupied | The managed service used one fixed port and one shared Java profile. The backend now uses a private per-instance profile and an authenticated port, selects an available loopback port when necessary, and verifies version before publishing readiness. |
| Restart and service ownership | The launcher now blocks a second local backend sharing its database. Managed processes are supervised and scoped to Windows Job Objects. Service startup runs independently of backend startup. |
| Assessment history loaded full JSON records | The summary endpoint now projects needed fields in SQL. Startup recovery selects only interrupted rows and updates them transactionally. |
| Mobile findings table needed horizontal scrolling | The compact layout shows the finding and every cell with its label. Larger layouts keep table columns and column headers. |
| Remediation priority ignored completion and overdue status | Deterministic guidance now shows operator false positives, linked duplicates, verified retests and overdue assignments without overwriting original evidence or review decisions. |
| PDFs lacked consistent navigation | Technical PDFs use a branded cover and page footers, section headings stay with content, and long text wraps. Advisory impact lines display abstention once. |
| Ollama malformed or interrupted replies | The free-form stream and preset answer paths validate returned content types. The preset bounds its overall duration and asks Ollama for answer text with thinking disabled. Rule-based fallback remains available. |

## ZAP lifecycle and controlled acceptance

- Startup and shutdown passed 10 controlled real cycles. Authenticated ZAP responded as 2.17.1. Startup median was 63.0 s and shutdown median was 0.30 s. These timings include contention from other local engineering activity and vary by run.
- An older listener occupied port 8091, reproducing the previous conflict. The runtime also left a deliberately occupied unrelated port listening while starting on an alternate port.
- Closing an owned child triggered a newly authenticated replacement. Passed same-port and same-database duplicate checks. The first instance remained connected, and Windows reaped its Java child after a forced backend exit.
- The first lifecycle iteration completed six starts before a readiness timeout. The installation can take over sixty-five seconds to initialize, so the supervisor now allows up to 120 seconds while keeping the frontend available. The full ten-cycle rerun used that final policy.
- Each controlled HTTPS run issued one request per case. The verified configuration review used sanitized response metadata, including Windows-1252 HTML and known cookie flags. Corrected samples can produce zero retained ZAP observations after successful processing. Prior compatibility tests also cover JSON, redirects, repeated headers, redaction and unsupported types; body-dependent and authenticated checks remain outside the verified coverage.

| Demo | Native findings | Genuine ZAP observations | Corrected native / ZAP | Retest | Automatic PDF | Backend after restart |
| --- | ---: | ---: | ---: | --- | --- | ---: |
| 1 | 6 | 5 | 0 / 0 | Verified | 8 pages | 11.36 s |
| 2 | 6 | 5 | 0 / 0 | Verified | 8 pages | 9.96 s |
| 3 | 6 | 5 | 0 / 0 | Verified | 8 pages | 8.52 s |

The demonstration used the documented Windows CLI in local-only mode, Edge for approval-scoped assessment start and PDF download, and the application API for remediation transitions. The installed shortcut target was also inspected and its desktop open command successfully handed off to a browser backed by an isolated database. The presentation guide provides the normal shortcut workflow.

## Custom model and independent evaluation

The frozen baseline was already class-weighted. The v2 experiment compared that approach with an unweighted SVM, a broader word representation and balanced logistic regression. Macro F1 and accuracy on the frozen validation partition selected the weighted SVM, which reproduced the shipped result on both holdouts. Runtime inference and its abstention thresholds remain unchanged. The experimental artifact has a separate ID and no runtime activation.

| Model and population | Cases | Forced accuracy | Macro P | Macro R | Macro F1 | Availability recall | Coverage | Accepted accuracy | Median inference µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CWE holdout, v1 | 59 | 84.7% | 0.742 | 0.763 | 0.743 | 42.9% | 100.0% | 84.7% | 208.8 |
| CWE holdout, v2 candidate | 59 | 84.7% | 0.742 | 0.763 | 0.743 | 42.9% | 100.0% | 84.7% | 213.4 |
| NVD holdout, v1 | 175 | 57.1% | 0.534 | 0.521 | 0.522 | 58.9% | 77.7% | 60.3% | 395.5 |
| NVD holdout, v2 candidate | 175 | 57.1% | 0.534 | 0.521 | 0.522 | 58.9% | 77.7% | 60.3% | 340.1 |

The six configuration findings had one or two recognized words each. The model requires at least three and at least 20% vocabulary overlap. Neither model had enough usable text. NVD case descriptions and primary CVSS 3.1 single-impact labels were used for evaluation only. The 175 records are an independent source, with related product groups and near-duplicate filtering, but CVSS impact is a proxy for the catalog task. Accepted accuracy excludes abstentions. Full confusion matrices, per-class F1, group bootstrap intervals, p95 latency and dataset hashes are in the machine-readable evaluation.

## Database, security and deployment

- SQLite backup and restore preserved all 500 benchmark assessments. All 30 threaded updates were present after restoration.
- PASS on PostgreSQL 17.12 for fresh schema, offline assessment and PDF route, 20 concurrent locked updates, restart, pg_dump and pg_restore.
- Windows workspace approval, ZAP Safe mode, bounded report parsing, evidence redaction and source correlation remain enforced. No external target was assessed.
- Docker and external deployment remain unverified. A production launch still needs verified remote access controls, an operational backup procedure across both stores, deployment acceptance and monitored recovery. The verified Windows use is loopback-only.
- Gemini verification found no configured credential, so no live Gemini request was sent. The approval review rejected starting Ollama because the prior instruction against starting it still applied. Offline analyst behavior and mocked provider behavior were exercised. Live Ollama verification requires explicit permission to start the local service.

## Before and after performance

The SQLite comparison uses 500 duplicate copies of one sanitized fixture in a disposable store. Medians use repeated alternating calls on the same machine. Python allocation peaks come from tracemalloc. They are not process RSS.

| Measurement | Before | After |
| --- | ---: | ---: |
| Full history summary, median | 896.44 ms | 253.50 ms |
| History Python allocation peak | 34,172,929 B | 387,456 B |
| Database startup recovery, median | 546.38 ms | 91.39 ms |
| Technical PDF, median | 203.37 ms | 193.69 ms |
| Frontend entry JS, raw bytes | 328,379 | 328,538 |

Vite passed and still flags the lazy Monaco editor chunk above 500 kB minified. A matched browser cold-start benchmark and end-to-end RSS series were not taken. Real demo startup, history and PDF timings are recorded separately.

## Regression, reports and artifacts

| Run | Pass | Fail | Skip |
| --- | ---: | ---: | ---: |
| Initial | 351 | 0 | 0 |
| First complete engineering rerun | 356 | 1 | 0 |
| Final | 358 | 0 | 0 |

Seven new tests cover real socket conflict behavior, authenticated readiness, cleanup, restart/summary consistency, evaluation provenance, provider fallback, PDF impact formatting and review priority. The third browser demo needed retries after detecting that CycloneDX applies to npm inventory and a 730 px legacy dashboard table width conflicted with mobile display. The harness now runs scope-appropriate exports and the CSS minimum is removed. The first regression rerun exposed a fault-injection test still mocking the old history method. It was updated to keep testing sanitized HTTP 503s on the new history path. TypeScript and Vite production build passed. A repository-wide diff check also flagged preexisting Markdown trailing whitespace in `docs/project-report.md`; existing edits to that file were left in place.

The final 390 px dashboard and ASVS panels fit the viewport. Some narrow ASVS cells still wrap long words. The submission includes 36 actual application screenshots and 12 report files, including 7 PDFs. Technical and executive PDFs were parsed and rendered for visual inspection. CycloneDX uses a controlled npm inventory assessment because it does not apply to HTTP-only records. Playwright downloaded actual prepared PDFs. A managed native file picker was outside this browser download test.

## Original roadmap and scoring

The original 72 rows were reconciled using the Phase 8 source checklist and existing criteria. Historical totals were 50 verified, 12 partial, four missing and six unverified. The latest reliable baseline already included the two named offline adapters, giving 52 verified, 12 partial, two missing and six unverified. Current totals remain **52 verified, 12 partial, two missing and six unverified**. Independent labels for learned prioritization and deployable confidence calibration remain outstanding. The external proxy evaluation does not complete the two-reviewer requirement for real configuration findings.

Original A–H readiness is **8.79/10**. It equally weights the eight area scores, awards 1 for Verified and 0.5 for Partial, excludes Unverified items from the denominator, and excludes X rows. Area scores are A 8.57, B 10.00, C 10.00, D 5.71, E 8.75, F 9.38, G 9.00, H 8.89.

The separate ten-area rating is **8.44/10**. The areas are equally weighted. Local functionality and reproducible evidence support the higher component scores. Partial scope, limited independent field labels and missing deployment acceptance reduce the relevant areas.

| Area | Score | Evidence |
| --- | ---: | --- |
| Frontend and usability | 8.8 | Four viewport checks and labelled mobile finding rows. Formal accessibility audit remains open. |
| Backend architecture | 8.9 | Bounded API routes, serialized updates and projected history responses tested locally. |
| Security assessment capabilities | 8.5 | Approved, bounded configuration capture and scoped ASVS verification with real fixture evidence. |
| ZAP integration | 9.0 | Real passive results, occupied-port fallback and supervised restart. Cold start can be slow. |
| Custom AI and machine learning | 7.0 | 175 independent NVD cases, 60.3% accepted accuracy and six fixture abstentions. |
| Evidence management | 9.0 | Native and ZAP sources, digests, evidence receipts and operator state remain traceable. |
| Professional reporting | 9.0 | PDF visual inspection, evidence-source content checks and all applicable export formats. |
| Automation | 8.7 | 3 complete local demo cycles plus automated evidence collection. |
| Testing and reliability | 9.1 | 358 automated tests plus installed-service and isolated database checks. |
| Production readiness | 6.4 | Docker, remote access and deployment controls lack a verified operational environment. |

## Reproduction

See the repository README for local Windows startup and the approved controlled fixture workflow in the test suite. The public Vercel preview serves the bundled synthetic demo and downloadable sample reports.

- **UNIVERSITY DEMO READY: YES** for the approved Windows loopback workflow.
- **FINAL YEAR PROJECT SUBMISSION READY: YES** with the research and deployment limits stated above.
- **PRODUCTION DEPLOYMENT READY: NO** pending deployment and operational acceptance.
