# Phase 7 verification

Phase 7 adds a local, offline workflow for independent human review, a sealed manifest, a research-only calibration check, and a reproducible browser demonstration. The CyberGuard interface and the frozen impact model are preserved.

| Check | Result |
|---|---|
| Backend regression | 285 baseline tests passed; 296 after Phase 7. No failures or skips in either completed suite. |
| Frontend | TypeScript and default/feature-flag production builds passed. |
| Offline workflow | Two fresh Edge runs agreed on four Low observations, one saved response, zero target requests, persisted decisions, Analyst controls and source labels, and recovery of both disposable stores. Two Chrome runs agreed. Gemini behavior was mocked. |
| Reviewed PDF | Verified the endpoint, response headers, snapshot identity, and rendering. Edge and Chrome canceled the native save. This remains blocked. |
| Visual comparison | Two captures of the same frontend build at three viewport sizes produced 15 flagged differences in 75 images. Mobile ASVS Coverage overflow and manual assistive technology coverage remain open. |
| Frozen model | Matching SHA-256. Arithmetic from the stored catalog matrix reproduces 50/59 correct and macro F1 0.743. Independent saved-finding metrics remain unmeasured. |
| Independent review | Two matching blank packets cover 12 unique cases. There are zero completed human reviews in those packets. |
| Roadmap | 50 verified, 12 partial, 4 missing, 6 unverified. Original A–H rubric remains 8.43/10 across 58 of 63 scored items; X items are tracked separately. |

Run the local walkthrough in Windows PowerShell from the project root. Expect a blocked exit status on browsers that cancel the reviewed PDF save.

```powershell
.\submission\Check-Phase7.ps1
```

The static public submission keeps assessments offline and uses only the bundled sample. Editable workflows, mock provider tests, human review and recovery run locally. The next research step is to have two people independently annotate approved sanitized cases and adjudicate conflicts. [Independent review guide](phase7-independent-review.md)
