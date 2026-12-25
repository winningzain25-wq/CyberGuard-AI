"""Train a separate impact candidate and score two frozen evaluation sources."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import statistics
from time import perf_counter_ns

import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.svm import LinearSVC

from . import dataset, impact, metrics, train_impact as training

ASSETS = Path(__file__).with_name("assets")
NVD_LIMIT = 40 * 1024 * 1024
DIMENSIONS = ("availabilityImpact", "confidentialityImpact", "integrityImpact")
REFERENCE = "https://nvd.nist.gov/vuln/data-feeds"


def jaccard(left, right):
    return len(left & right) / len(left | right)


def nvd_project(record):
    for configuration in record.get("configurations", []):
        pending = list(configuration.get("nodes", []))
        while pending:
            node = pending.pop()
            pending.extend(node.get("children", []))
            for match in node.get("cpeMatch", []):
                parts = match.get("criteria", "").split(":")
                if match.get("vulnerable") and len(parts) > 4 and all(
                        value and value not in {"*", "-"} and "\\" not in value for value in parts[3:5]):
                    yield ":".join(parts[3:5])


def nvd_records(path, metadata, catalog_text):
    opener = gzip.open if metadata else open
    with opener(path, "rb") as source:
        raw = source.read(NVD_LIMIT + 1)
    if len(raw) > NVD_LIMIT:
        raise ValueError("NVD evaluation input exceeds the size limit.")
    digest = hashlib.sha256(raw).hexdigest()
    content = json.loads(raw)
    if metadata:
        fields = dict(line.split(":", 1) for line in metadata.read_text(encoding="utf-8").splitlines() if ":" in line)
        if len(raw) != int(fields["size"]) or digest != fields["sha256"].lower():
            raise ValueError("The NVD feed does not match its published metadata.")
        source_url, timestamp = REFERENCE, fields["lastModifiedDate"]
    else:
        if content["startIndex"] != 0 or content["totalResults"] != len(content["vulnerabilities"]):
            raise ValueError("Use a complete, fixed NVD API window in one response.")
        source_url, timestamp = "https://services.nvd.nist.gov/rest/json/cves/2.0", content["timestamp"]

    eligible, excluded, seen = [], Counter(), set()
    catalog_tokens = [set(impact.words(text)) for text in catalog_text]
    for item in sorted(content["vulnerabilities"], key=lambda row: row["cve"]["id"]):
        record = item["cve"]
        if record["id"] in seen:
            raise ValueError("Duplicate NVD record ID.")
        seen.add(record["id"])
        vectors = [row["cvssData"] for row in record.get("metrics", {}).get("cvssMetricV31", [])
                   if row["source"] == "nvd@nist.gov" and row["type"] == "Primary"]
        if len(vectors) != 1:
            excluded["no_unique_primary_nvd_v31_label"] += 1
            continue
        values = [vectors[0].get(key) for key in DIMENSIONS]
        if any(value not in {"HIGH", "LOW", "NONE"} for value in values) or values.count("NONE") != 2:
            excluded["not_single_cia"] += 1
            continue
        description = next((row["value"] for row in record["descriptions"] if row["lang"] == "en"), "").strip()
        projects = tuple(sorted(set(nvd_project(record))))
        tokens = set(impact.words(description))
        if not projects or not 25 <= len(description) <= impact.MAX_DESCRIPTION or len(tokens) < 3:
            excluded["missing_project_or_usable_description"] += 1
            continue
        if any(jaccard(tokens, existing) >= training.NEAR_JACCARD for existing in catalog_tokens):
            excluded["catalog_text_overlap"] += 1
            continue
        eligible.append((record["id"], description, impact.LABELS[next(i for i, value in enumerate(values)
                                                                      if value != "NONE")], projects, tokens))

    # Keep connected product families and similar-text cases together for cluster uncertainty.
    parents = list(range(len(eligible)))

    def root(index):
        while parents[index] != index:
            index = parents[index]
        return index

    project_first = {}
    representatives = []
    for i, (_, _, _, projects, tokens) in enumerate(eligible):
        for project in projects:
            parents[root(i)] = root(project_first.setdefault(project, i))
        duplicate = False
        for j, other in representatives:
            if jaccard(tokens, other) >= training.NEAR_JACCARD:
                parents[root(i)] = root(j)
                duplicate = True
        if duplicate:
            excluded["near_duplicate_nvd_text"] += 1
        else:
            representatives.append((i, tokens))
    records = [{"id": eligible[i][0], "description": eligible[i][1], "label": eligible[i][2],
                "group": f"product-{root(i)}"} for i, _ in representatives]
    return records, {"source": source_url, "uncompressed_sha256": digest, "timestamp": timestamp,
                     "raw_count": len(seen), "exclusions": dict(excluded),
                     "label_definition": "One non-None CIA field in the primary NVD CVSS 3.1 assessment."}


def selective(model, rows):
    timings = []
    reported = []
    forced = []
    for _ in range(6):
        for row in rows:
            start = perf_counter_ns()
            model.suggest(row["description"])
            timings.append((perf_counter_ns() - start) / 1000)
    for row in rows:
        values = model.margins(row["description"])
        forced.append(impact.LABELS[max(range(len(values)), key=values.__getitem__)])
        reported.append(model.suggest(row["description"]))

    def score(subset, predicted):
        return metrics.measure_labels(impact.LABELS, [row["label"] for row in subset], predicted,
                                      groups=[row["group"] for row in subset], bootstrap=1000, seed=training.SEED)

    accepted = [(row, guess) for row, guess in zip(rows, reported) if guess is not None]
    ordered = sorted(timings)
    return {"forced_metrics": score(rows, forced), "accepted_metrics": score(*zip(*accepted)) if accepted else None,
            "answered": len(accepted), "total": len(rows), "coverage": len(accepted) / len(rows),
            "abstention_rate": 1 - len(accepted) / len(rows),
            "latency_us": {"median": statistics.median(ordered), "p95": ordered[int(.95 * (len(ordered) - 1))]}}


def run(catalog_path, nvd_path, nvd_metadata, output, fixture_export=None):
    catalog, source = training.read_catalog(catalog_path)
    frozen_metrics = json.loads((ASSETS / "metrics.json").read_bytes())
    if source["archive_sha256"] != frozen_metrics["source"]["archive_sha256"]:
        raise ValueError("The catalog differs from the frozen training source.")
    groups, _, _ = training.make_groups(catalog)
    frozen = json.loads((ASSETS / "splits.json").read_bytes())
    by_id = {row.id: (row, group) for row, group in zip(catalog, groups)}
    partition = {}
    for name, rows in frozen.items():
        partition[name] = []
        for entry in rows:
            item, group = by_id[entry["cwe_id"]]
            if group != entry["group"]:
                raise ValueError("A frozen group assignment changed.")
            partition[name].append({"description": item.description, "label": item.label, "group": group})

    def fit(model, rows):
        model.fit([row["description"] for row in rows], [row["label"] for row in rows])
        return model

    def candidate(estimator, min_df):
        return make_pipeline(TfidfVectorizer(analyzer=impact.terms, min_df=min_df,
                                               max_features=impact.MAX_FEATURES), estimator)

    candidates = {
        "linear_svm_unweighted": candidate(LinearSVC(random_state=training.SEED), 2),
        "linear_svm_weighted": candidate(LinearSVC(class_weight="balanced", random_state=training.SEED), 2),
        "linear_svm_weighted_expanded": candidate(LinearSVC(class_weight="balanced", random_state=training.SEED), 1),
        "logistic_regression_weighted": candidate(LogisticRegression(class_weight="balanced", max_iter=1200,
                                                                     random_state=training.SEED), 2),
    }
    validation = {}
    for name, model in candidates.items():
        fitted = fit(model, partition["train"])
        rows = partition["validation"]
        validation[name] = metrics.measure_labels(impact.LABELS, [row["label"] for row in rows],
                                                   fitted.predict([row["description"] for row in rows]).tolist())
    chosen = max(candidates, key=lambda name: (validation[name]["macro"]["f1"], validation[name]["accuracy"]))
    fitted = fit(candidates[chosen], partition["train"] + partition["validation"])
    artifact = training.artifact(fitted, chosen, source)
    artifact["model_id"] = f"cwe-impact-5.1-{chosen}-v2-experimental"
    experimental = impact.ImpactModel(artifact)
    current = impact.load()
    test = partition["test"]
    assert np.allclose([experimental.margins(row["description"]) for row in test],
                       fitted.decision_function([row["description"] for row in test]), atol=1e-9)
    catalog_scores = {"baseline": selective(current, test), "experimental": selective(experimental, test)}
    outside, provenance = nvd_records(nvd_path, nvd_metadata, [row.description for row in catalog])
    nvd_scores = ({"baseline": selective(current, outside), "experimental": selective(experimental, outside)}
                  if outside else None)
    fixture = []
    if fixture_export:
        for finding in json.loads(fixture_export.read_bytes())["findings"]:
            description = impact.finding_description(finding)
            tokens = set(impact.words(description))
            fixture.append({"finding": finding["title"], "word_count": len(tokens),
                            "baseline_known": len(tokens & current.vocab.keys()),
                            "experimental_known": len(tokens & experimental.vocab.keys()),
                            "baseline_prediction": current.suggest(description),
                            "experimental_prediction": experimental.suggest(description)})
    output.mkdir(parents=True, exist_ok=False)
    dataset.write_json(output / "cwe-impact-v2-experimental.json", artifact)
    dataset.write_json(output / "model-evaluation.json", {
        "seed": training.SEED, "sklearn_version": sklearn.__version__, "numpy_version": np.__version__,
        "validation_selection": "macro F1, then accuracy on frozen CWE validation only",
        "chosen": chosen, "validation": validation, "catalog_holdout": catalog_scores,
        "catalog_sha256": source["archive_sha256"], "catalog_distribution": dict(Counter(row.label for row in catalog)),
        "baseline_artifact_sha256": dataset.checksum(impact.ASSET), "nvd_external": nvd_scores,
        "experimental_artifact_sha256": dataset.checksum(output / "cwe-impact-v2-experimental.json"),
        "nvd_provenance": provenance, "nvd_distribution": dict(Counter(row["label"] for row in outside)),
        "nvd_groups": len({row["group"] for row in outside}), "fixture_coverage_without_labels": fixture,
    })
    dataset.write_json(output / "nvd-holdout-manifest.json", [
        {key: row[key] for key in ("id", "label", "group")} for row in outside
    ])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("catalog", "nvd_feed", "output"):
        parser.add_argument(field, type=Path)
    parser.add_argument("--nvd-metadata", type=Path)
    parser.add_argument("--fixture-export", type=Path)
    args = parser.parse_args()
    run(args.catalog, args.nvd_feed, args.nvd_metadata, args.output, args.fixture_export)
