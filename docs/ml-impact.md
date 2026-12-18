
# Experimental offline CWE impact classifier

CyberGuard’s local model suggests **Availability**, **Confidentiality** or **Integrity** from a short software weakness description. The local pilot had no independently reviewed false-positive labels. This model uses the publisher's [CWE 5.1](https://cwe.mitre.org/data/xml/cwec_v5.1.xml.zip) annotations for a narrower research task. Only entries with exactly one documented consequence scope among these three classes were eligible. CWE scope describes a catalog weakness and is insufficient to establish a specific finding's impact or severity. [CWE schema](https://cwe.mitre.org/documents/schema/index.html) · [MITRE terms](https://cwe.mitre.org/about/termsofuse.html)

## Measured results

The frozen split contains 106 training, 39 validation and 59 test entries. 95 connected groups were formed from catalog relationships among admitted entries, exact normalized descriptions and token-set Jaccard similarity of at least 0.65. No group crosses a partition. Undetected semantic overlap and generalization beyond this catalog remain open. Only short descriptions enter TF-IDF. Catalog IDs, names, scope annotations, direct class terms, links and taxonomy relationships are excluded from the feature vector.

Linear SVM was selected on validation macro F1 (0.629 against 0.620 for logistic regression and 0.240 for the majority baseline). The selected model was refit on train plus validation, then scored against the frozen holdout alongside the equally refit baseline.

| Held-out model | Accuracy | Macro precision | Macro recall | Macro F1 |
|---|---:|---:|---:|---:|
| Most frequent | 27.1% | 0.090 | 0.333 | 0.142 |
| Linear SVM | 84.7% | 0.742 | 0.763 | 0.743 |

Rows are actual and columns predicted, in Availability, Confidentiality, Integrity order. Availability has seven held-out cases.

```text
 3  0  4
 3 31  2
 0  0 16
```

A group bootstrap over 17 test components gave an approximate 95% accuracy interval of 70.0%–93.3%. The training-mode parity check compared all held-out decision scores with the exported runtime. The inference vocabulary gate answered all 59 catalog test items and abstained on an unrelated text example. The gate is an input coverage heuristic.

[Model artifact](../backend/app/ml/assets/cwe-impact-v1.json) · [Metrics](../backend/app/ml/assets/metrics.json) · [Split manifest](../backend/app/ml/assets/splits.json) · [Attribution and license](../backend/app/ml/assets/LICENSE-CWE.txt)

## Use in CyberGuard

The advisory is disabled by default. From the project directory, start an opt-in local session.

```powershell
.\Start-CyberGuard.ps1 -Port 8770 -LocalOnly -ImpactML
```

1. Open [the local Dashboard](http://127.0.0.1:8770/). In Assessment History, reopen a completed assessment with findings. The existing **Run offline demo** button can create a demonstration record without a target request.
2. Open **Findings**, select an observation and read **AI Predicted Impact** in **Overview**. Suggestions run automatically against the saved description, or the title and evidence text when an explicit description is absent. The panel shows the category, model and status. Missing evidence and unknown model vocabulary have separate statuses.
3. Open **Reports** and select **Include AI impact suggestions in PDF, HTML and JSON** before choosing an export. The JSON report adds a separate advisory field. PDF and HTML add an advisory section. Existing severity, confidence, and operator decisions retain their original values.

For a manual server or disposable development session, set CYBERGUARD_EXPERIMENTAL_ML=1 before launch. The existing POST /api/ml/impact endpoint remains available for explicit description input. Saved Findings and reports use the same model locally and do not send the saved text to a provider.

## Saved-finding check

Read-only evaluation on the local SQLite store found 17 assessments with 54 findings. The model suggested a category for 42 findings (77.8%) and abstained on 12 (22.2%). Among suggestions, 21 were Confidentiality, 21 Integrity and zero Availability. For recorded-network findings alone, 15 of 23 received a suggestion and 8 abstained. Warm model inference measured 0.20 ms median and 0.48 ms p95 in one pass. Artifact load took 9.46 ms. Times exclude API, rendering and database overhead.

Availability was the weakest held-out catalog class. Three of seven were correct, and the other four were classified as Integrity. Five of 36 Confidentiality entries were misclassified, three as Availability and two as Integrity. The saved findings lack independent impact labels, so these measurements describe coverage and latency only.

Production runtime uses the original portable JSON model artifact. No model fitting or calibration was performed during practical integration.

## Rebuild from the catalog

The acquired archive SHA-256 is `e04ddb2205652ad60d85116333e20b88f136229b9207b34b6b43dcff15257a56`. Verify it before fitting. Use Python 3.11 and scikit-learn 1.9.1 to reproduce the checked-in output. Use a fresh output directory for each run.

```powershell
New-Item -ItemType Directory -Path datasets/local/phase4 -Force | Out-Null
Invoke-WebRequest -UseBasicParsing 'https://cwe.mitre.org/data/xml/cwec_v5.1.xml.zip' -OutFile 'datasets/local/phase4/cwe-catalog.zip'
Get-FileHash -Algorithm SHA256 'datasets/local/phase4/cwe-catalog.zip'
& .\.venv\Scripts\python.exe -m backend.app.ml.train_impact datasets/local/phase4/cwe-catalog.zip runtime/phase4/rebuild-v1
```
