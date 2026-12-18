# CyberGuard AI Complete Project Report

**Project scope:** Phases 1–6, including Phase 3B, and submission release v1.3

**Verification checkpoint:** 18 December 2026

**System:** Local defensive web configuration, findings, and evidence workbench

## Abstract

CyberGuard AI brings defensive configuration reviews, offline report import, evidence traceability, remediation tracking, and technical and executive reporting into a single local workspace. It combines deterministic checks, optional evidence-grounded Analyst providers, and a trained offline Linear SVM that suggests whether a saved finding description concerns Availability, Confidentiality, or Integrity. At the Phase 6 checkpoint, the project recorded 285 passing backend tests and a readiness score of 8.43/10 under its original eight-area rubric. The trained classifier achieved 84.7% accuracy on 59 held-out MITRE CWE catalog entries. An independent review of model accuracy on real saved findings remains outstanding. The Vercel submission demonstrates the same React interface using only the bundled synthetic record.

## 1. Objectives and scope

- Review authorized web configurations and existing artifacts through bounded workflows.
- Preserve the origin, scope, and limitations of each observation and keep human decisions traceable.
- Support remediation assignment, verification against later evidence, and repeatable reports.
- Train a reproducible local model on published labels and integrate it as an advisory feature.
- Provide an offline demonstration using documented fixtures and zero requests to a target.

The application covers sampled configuration and imported evidence. A completed assessment describes the checked scope. Findings, remediation receipts, and model suggestions each carry their own evidence limits.

## 2. System architecture

| Layer | Implementation |
|---|---|
| Presentation | React, TypeScript, Vite, and the existing CyberGuard dashboard. Findings, Assessment History, Reports, and Analyst share the saved assessment context. |
| Application | FastAPI and Uvicorn provide assessment control, findings and remediation actions, evidence APIs, report generation, and opt-in ML inference. |
| Review and ingestion | Deterministic HTTP configuration checks and offline artifact parsers normalize observations and retain source pointers where available. |
| Data | Assessment records use SQLAlchemy. The standard local installation uses SQLite. A separate SQLite evidence library records revisions, operator decisions, and frozen reviewed-report snapshots. |
| Analyst | Local rule-based guidance is the fallback. Optional Gemini and Ollama paths retain separate source labels and evidence rules. |
| ML | A portable JSON artifact contains trained Linear SVM coefficients, a vocabulary, and TF-IDF weights. Python standard-library inference runs locally. |
| Delivery | A Windows GUI-mode shortcut opens the browser after the local service is ready. Optional Gemini configuration uses the current user's Windows Credential Manager. |

**Data flow.** A scoped response or supplied report becomes a saved assessment. Findings link to stored evidence or imported report pointers. Operators can record reviews and assign remediation. A later comparable response can supply a verification receipt. Reports export the saved record and may include a separate ML advisory when enabled.

## 3. Implemented workflows

| Workflow | Delivered capability |
|---|---|
| Assessments | Quick and comprehensive configuration modes, registered private and loopback scopes, sanitized HAR import, and an offline demonstration. |
| Offline artifacts | OpenAPI JSON, npm lockfiles, Python source checks, Dockerfile and Compose review, SARIF, npm audit v2, CycloneDX, and named Gitleaks, OSV-Scanner, Trivy v2 vulnerability, and Semgrep CE JSON intake. |
| Findings and evidence | Findings Inspector, saved locators, source-tool provenance where available, reviewed evidence snapshots, flat reversible duplicate links, and separate false-positive decisions. |
| Remediation | Owner aliases, due dates, overdue tracking, versioned lifecycle changes, reopening, and persistent retest history. Positive retest checks currently cover HSTS, CSP, and nosniff on supported saved HTTP samples. |
| Historical comparison | Comparable assessment trends and a distinction between findings absent from comparable samples and findings outside the current sample. |
| Reporting | Technical PDF, HTML, JSON, CSV and SARIF; executive PDF/HTML; CycloneDX export for applicable inventory; optional AI impact suggestions in PDF, HTML and JSON. |
| Recovery | Read-only SQLite backup copies with schema, integrity, and foreign-key validation. |
| Desktop | Branded Windows shortcut restored to the main checkout, local port 8770, separate configure and stop actions, and checkout-specific repair. |

## 4. Development milestones

| Phase | Main result |
|---|---|
| 1 | Original 72-feature audit and evidence-based baseline of 6.32/10. |
| 2 | Report import, evidence validation, review conflicts, follow-up history, executive reporting, and 227 passing tests. |
| 3 | Versioned research preparation, blind review and adjudication, leakage-aware data splits, and reproducible evaluation tools. 243 tests passed. |
| 3B | Read-only inventory of 17 assessments and 54 findings; two blank 12-case review packets; 67 normalized OWASP benchmark cookie-policy cases kept separate from independent labels. 253 tests passed. |
| 4 | A trained Linear SVM for curated CWE impact classes, portable inference artifact, and opt-in FastAPI endpoint. 261 tests passed. |
| 5 | Automatic advisory predictions in Findings, optional report inclusion, and read-only coverage and latency measurement. 265 tests passed. |
| 6 | Finding remediation lifecycle, verification receipts, historical trends, four named report adapters, validated SQLite backups, and Desktop shortcut repair. 285 tests passed. |

## 5. Machine learning methodology and results

The catalog classifier was selected because the historical pilot had zero independent false-positive labels. MITRE CWE 5.1 supplied curated consequence labels. The study used 204 single-impact entries and grouped related and near-duplicate descriptions before splitting them into 106 training, 39 validation, and 59 test entries. The model uses short descriptions with TF-IDF unigrams and bigrams. Identifiers, catalog names, direct class terms, and severity metadata were excluded from training inputs. Logistic regression and Linear SVM were compared on validation, then the selected SVM was refit before final testing.

| Held-out model | Accuracy | Macro precision | Macro recall | Macro F1 |
|---|---:|---:|---:|---:|
| Majority baseline | 27.1% | 0.090 | 0.333 | 0.142 |
| Linear SVM | 84.7% | 0.742 | 0.763 | 0.743 |

**Confusion matrix.** Rows are actual and columns are predicted.

| Class | Availability | Confidentiality | Integrity |
|---|---:|---:|---:|
| Availability | 3 | 0 | 4 |
| Confidentiality | 3 | 31 | 2 |
| Integrity | 0 | 0 | 16 |

Availability had the weakest recall, with three of seven catalog cases classified correctly. On 54 saved findings, the local model made 42 suggestions (77.8% coverage) and abstained on 12 (22.2%). It suggested Confidentiality 21 times, Integrity 21 times, and Availability zero times. Warm inference took 0.20 ms median and 0.48 ms p95 in the recorded pass. These saved findings lack independent impact labels. The catalog score measures catalog classification, while the saved-record run measures coverage and latency. SVM margins are kept out of the user-facing confidence display. The deployed local artifact retained its frozen checksum through Phase 6.

## 6. Final assessment and test evidence

| Evidence | Latest verified result |
|---|---|
| Backend regression | 285 passed, 0 failed, 0 skipped. |
| Frontend build | TypeScript and production build passed. Feature-flag build passed. Vite retained its existing large-chunk warning. |
| Browser workflows | Edge verified finding assignment, overdue tracking, retest evidence, duplicate links, trends, and native JSON saving. Saved workflow state was reopened at tablet and mobile sizes. |
| Report delivery | PDF content and response checks passed. Managed Edge canceled the native save for the flagged evidence PDF. |
| Local transport and persistence | A real loopback TLS fixture verified handshake metadata and hostname mismatch rejection. Disposable SQLite backups retained assessment and evidence records. |
| Hosted/provider verification | Live Gemini remained unverified in the isolated harness. Local Ollama listed its installed model, but inference timed out. Docker and PostgreSQL were unavailable for runtime verification. |

| Feature status | Phase 1 | Phase 6 |
|---|---:|---:|
| Verified | 34 | 50 |
| Partial | 17 | 12 |
| Missing | 13 | 4 |
| Unverified | 8 | 6 |
| Broken | 0 | 0 |
| Stub | 0 | 0 |
| Total | 72 | 72 |

The readiness score progressed from **6.32/10 to 8.43/10**. Phase 6 assessed 58 of 63 scored capabilities. The original rubric weights the eight scored areas equally. Verified earns 1, Partial 0.5, and Missing, Broken, or Stub 0. Unverified items are excluded from each area's denominator. The nine supplemental X items remain in the inventory and outside the weighted score.

The counts and readiness rating record the Phase 6 checkpoint under the original rubric. The submission release adds verified evidence for the static public demo. The full production runtime item (X06), including hosted backend and persistence, retains its Phase 6 status.

## 7. Local demonstration

1. Double-click **CyberGuard AI** on the Windows Desktop, or open the browser at http://127.0.0.1:8770/ after launching the app.
2. Use **Run offline demo** to create a synthetic record with four Low observations, one saved response, and zero target requests, or reopen an existing completed assessment from **Assessment History**.
3. Open **Findings** to inspect evidence. Use **Remediation** to assign an owner and due date. Verification requires a comparable later saved response for a supported check.
4. Open **Reports** to export the record. When ML is enabled, select **Include AI impact suggestions in PDF, HTML and JSON** before exporting.

To start an opt-in local ML session, run this from the CyberGuard-AI folder using an available port.

```powershell
.\Start-CyberGuard.ps1 -Port 8770 -LocalOnly -ImpactML
```

## 8. Public submission and video walkthrough

- [Public CyberGuard demo](https://cyberguard-ai-henna.vercel.app/) and [frozen source at submission-v1.3](https://github.com/winningzain25-wq/CyberGuard-AI/tree/submission-v1.3).
- The submission commit is 1181b50a2d135217821428b6b26026d5ea16cf9e. Vercel built and deployed this commit automatically after a push to GitHub main.
- Fresh signed-out desktop and mobile Edge sessions verified the Dashboard, Offline Demonstration, all four Low observations, evidence details, JSON saving, PDF delivery, route refresh, and the HTML, CSV, SARIF, and executive PDF assets.
- Vercel serves the existing React interface in a read-only mode backed by the bundled synthetic sample and pre-generated reports. Editable workflows, private data, and local ML inference run in the local installation.
- The 4 min 23 sec English walkthrough shows the offline demo, an actual local model suggestion, rule-based Analyst guidance, a synthetic remediation assignment, review history, actual exported PDFs, and the public release. The final 1080p MP4 passed audio and video decoding checks and contains visible English captions.

## 9. Conclusion and remaining limits

CyberGuard delivers a working local defensive evidence workflow from collection or import through review, remediation tracking, and reporting. The advisory classifier is trained and usable inside the existing application. Finding-specific proof is bounded to supported checks and comparable saved evidence. The remaining original missing features are named ZAP and Nmap intake, learned prioritization, and calibrated confidence. Independent real-finding labels and broader provider and deployment verification remain open release gates.

## 10. Source records

- [Architecture](architecture.md) and [security architecture](security-architecture.md)
- [AI architecture and provider boundaries](ai-architecture.md) and [saved evidence design](saved-evidence-upgrade.md)
- [Trained model methodology, metrics, and reproducibility](ml-impact.md)
- [Installation, verification commands, and release operations](../README.md)
- [MITRE CWE schema](https://cwe.mitre.org/documents/schema/index.html)

The Phase 1–6 checklist and checkpoint figures come from the historical phase audits. The original local report supplied the checklist.

## Appendix A. Original feature checklist

| ID | Original feature | Phase 6 status |
|---|---|---|
| A01 | Public quick review | Unverified |
| A02 | Comprehensive review | Unverified |
| A03 | Private configuration | Unverified |
| A04 | Registered localhost review | Verified |
| A05 | Offline demo | Verified |
| A06 | HTTP and header/cookie rules | Verified |
| A07 | TLS and connection metadata | Partial |
| A08 | HAR metadata intake | Verified |
| A09 | Saved environments and undeployed selection | Verified |
| A10 | Endpoint and technology views | Partial |
| B01 | OpenAPI contract review | Verified |
| B02 | npm lock inventory | Verified |
| B03 | Python source review | Verified |
| B04 | Dockerfile review | Verified |
| B05 | Compose review | Verified |
| B06 | Generic SARIF import | Verified |
| B07 | CycloneDX import | Verified |
| C01 | Gitleaks report intake | Verified |
| C02 | OSV-Scanner report intake | Verified |
| C03 | Trivy report intake | Verified |
| C04 | Semgrep CE report intake | Verified |
| C05 | npm audit report intake | Verified |
| C06 | OWASP ZAP report intake | Missing |
| C07 | Nmap report intake | Missing |
| D01 | Deterministic evaluation | Verified |
| D02 | Reviewed educational knowledge | Verified |
| D03 | Live Gemini inference | Unverified |
| D04 | Live Ollama inference | Unverified |
| D05 | Research evaluation runner | Partial |
| D06 | Learned runtime classification | Verified |
| D07 | Learned prioritization | Missing |
| D08 | Confidence calibration | Missing |
| D09 | Duplicate matching evaluation | Partial |
| E01 | Scope and references | Verified |
| E02 | Public Gemini educational routing | Verified |
| E03 | Explicit counts and long unrestricted output | Verified |
| E04 | Urdu and follow-up interpretation | Verified |
| E05 | Stream and controls | Partial |
| E06 | Provider and source labeling | Partial |
| E07 | Guided review | Verified |
| E08 | Conversation persistence and scoped clear | Verified |
| F01 | Source IDs and evidence locators | Verified |
| F02 | Input redaction and privacy boundaries | Verified |
| F03 | Revision isolation | Verified |
| F04 | Manual review decisions | Verified |
| F05 | Dedup rules | Verified |
| F06 | Abstention and support | Verified |
| F07 | Severity and confidence | Partial |
| F08 | ASVS scoped coverage | Verified |
| G01 | Defensive remediation guidance | Verified |
| G02 | Owner and follow-up closure | Verified |
| G03 | Before/after analysis | Verified |
| G04 | Status notes and persistence | Verified |
| G05 | Resolution evidence | Partial |
| H01 | Technical report exports | Verified |
| H02 | Executive report | Verified |
| H03 | CycloneDX SBOM export | Verified |
| H04 | Disclosure drafting | Verified |
| H05 | Training materials | Verified |
| H06 | Flagged evidence reports | Partial |
| H07 | Responsive verification | Verified |
| H08 | Isolated Windows build | Verified |
| H09 | Database readiness | Partial |
| X01 | Threat map simulation | Verified |
| X02 | Workspace settings and logs | Partial |
| X03 | Assessment controls and reconnect | Verified |
| X04 | Accessibility | Partial |
| X05 | Engine inventory | Verified |
| X06 | Production deployment | Unverified |
| X07 | Evidence CLI | Verified |
| X08 | Notebook/experimental artifacts | Verified |
| X09 | Technology hints | Verified |
