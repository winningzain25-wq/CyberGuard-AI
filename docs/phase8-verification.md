# Phase 8 security verification

CyberGuard evaluates nine mapped ASVS 5.0.0 configuration signals using saved evidence. Results include expected configuration, observed signals, evidence pointers, recommendations, and scope limits. The existing coverage panel shows up to ten comparable earlier records with results recalculated under the current verification rules. Pass describes the sampled check. CSP directive quality, cookie purpose and prefixes, public TLS trust, and full application coverage need separate evidence. [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en)

Imported Security Evidence accepts Traditional ZAP JSON/XML and Nmap XML. The adapters validate the supported fields and reject custom XML declarations. Input is capped at 700,000 UTF-8 bytes, XML depth at 24, XML elements at 12,000, and accepted source observations at 400. Imports retain producer, source locator, report digest, and duplicate counts. ZAP severity remains source-reported. Nmap records open-service inventory with Info severity. Host identifiers, URLs, raw payloads, commands and script output are excluded. [ZAP Traditional JSON](https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/) · [ZAP Traditional XML](https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-xml/) · [Nmap XML format](https://nmap.org/book/output-formats-xml-output.html)

Cookie Secure, HttpOnly and explicit SameSite retests require later comparable saved samples, matching positive cookie counts, and affirmative flag evidence. Receipts link the original and corrected samples. The retest verifies the aggregate flag change. Cookie identity and policy values remain outside saved evidence. Findings show source, response correlation, exact-match duplicate candidates and deterministic prioritization guidance. Human decisions, original severity and the existing Linear SVM remain intact.

## Run the offline demonstration

From the project folder in PowerShell, choose a new output directory.

```powershell
& .\.venv\Scripts\python.exe -m backend.app.phase8_lab .\runtime\phase8-demo
```

The demo exports before and after executive PDF, technical PDF, HTML and JSON reports. It evaluates saved fixtures, runs the local advisory model, assigns remediation and verifies the corrected evidence. The recorded result was five baseline findings, zero after correction, five verified remediation checks, four impact suggestions, and zero target requests. The JSON report has opt-in verification evidence. Existing JSON exports retain their default shape.

## Verification

- Full regression suite: 312 passed, zero failed, zero skipped. An intermediate regression exposed a default JSON compatibility break. Verification data is now opt-in and the original regression checks passed.
- Controlled fixtures: nine detector cases with 12 true positives, 16 true negatives, zero false positives and zero false negatives. Precision and recall were 100% on these fixture decisions. Dependency inventory and application permission checks ran separately. The results do not estimate real-world accuracy.
- Edge verified the ASVS table at mobile, tablet and desktop widths, including keyboard focus and evidence disclosure. The ZAP import was exercised through the existing UI.
- PDF HTTP attachment and rendered output were verified. Managed Edge canceled the native PDF download in the final run.
- SQLite concurrency conflicts, backup, recovery and migration tests passed. PostgreSQL and Docker runtime verification, end-user RBAC and manual assistive technology checks remain open.
- Roadmap: 52 verified, 12 partial, 2 missing and 6 unverified. C06 and C07 advance for the tested offline formats. A–H readiness is 8.79/10 under the existing rubric. [Full feature checklist](phase8-feature-checklist.csv)
