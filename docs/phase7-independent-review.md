# Phase 7 independent review

Use the existing prepared and sealed Phase 3 dataset as input. A curator must supply matching approved sanitized descriptions and evidence dossiers indexed by the opaque evidence references in the packet. Keep private data, adjudications and prediction files off GitHub. Give one packet to each human independently. The packet excludes scanner category, model output and rule labels. Use separate pseudonymous aliases, and do not share either reviewer’s completed answers with the other.

For impact, mark Availability when service operation or access is affected, Confidentiality when unauthorized disclosure is supported, and Integrity when unauthorized modification or loss of correctness is supported. Record Multiple impacts, Uncertain, Insufficient evidence, or Unreviewed if the evidence calls for it. These cases stay visible and outside single-class scores. Use impact_reviewed for supported decisions, evidence_incomplete for uncertain cases and not_reviewed for unreviewed cases. Use the assigned evidence reference and a timezone-qualified ISO 8601 timestamp. A third independent reviewer settles disagreements in the adjudication sheet. Alias validation is a workflow safeguard. The curator is responsible for confirming that aliases represent different people.

For duplicates, use a separate set of reviewed Duplicate and Different finding pairs, including related but distinct examples. Group both endpoints and any overlapping pair chains before splitting. The fixed baseline always predicts Different finding. For priority, independently rate severity of business consequences, likelihood, prerequisites, exposure, affected asset importance and urgency, with Insufficient evidence available. Define Critical through Informational against the asset and use a fixed Medium baseline. Keep priority separate from impact and model margins.

Predict on the sealed population before opening holdout labels. Use one JSON object mapping every case ID to a task label, or null for abstention. Coverage uses the complete population. Correctness metrics use only labeled, non-abstained holdout predictions and disclose the denominator. Class support comes from eligible review decisions. The optional calibration input is a JSON object mapping an ID to three frozen margins in Availability, Confidentiality, Integrity order. Calibration fits on validation groups and uses separate test groups. It requires at least ten cases per class in each partition. It reports a multiclass Brier score and ten confidence bins and does not modify runtime behavior.

```powershell
& .\.venv\Scripts\python.exe -m backend.app.ml.phase7 catalog
& .\.venv\Scripts\python.exe -m backend.app.ml.phase7 prepare '<sealed-prepared-folder>' '<fresh-bundle>' --task impact
& .\.venv\Scripts\python.exe -m backend.app.ml.phase7 dry-run '<bundle>' '<reviewer-a.csv>' '<reviewer-b.csv>' --adjudication '<adjudication.csv>'
```

Add --predictions and --margins to the dry run when the corresponding frozen research outputs exist. For duplicate review pass --task duplicate --pairs '<pairs.csv>' at preparation. For a synthetic rehearsal pass --rehearsal. Dry-run does not write or modify submissions. No performance claim is possible without adequate independent human labels.
