
"""Fit and validate a single-impact classifier on MITRE's curated CWE fields."""
import argparse
from collections import Counter
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
from zipfile import ZipFile

import numpy as np
import sklearn
from sklearn.dummy import DummyClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.svm import LinearSVC

from . import dataset, impact, metrics

SEED = 42
NEAR_JACCARD = 0.65
ARCHIVE_LIMIT = 32 * 1024 * 1024
FAMILY_LINKS = {"ChildOf", "ParentOf", "PeerOf"}


@dataclass(frozen=True)
class Entry:
    id: str
    description: str
    label: str
    related: tuple[str, ...]


def read_catalog(path):
    with ZipFile(path) as archive:
        (member,) = archive.infolist()
        if not member.filename.endswith(".xml") or member.file_size > ARCHIVE_LIMIT:
            raise ValueError("Unexpected CWE release archive")
        raw = archive.read(member)
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValueError("Unexpected XML declaration")
    root = ET.fromstring(raw)
    if root.tag.split("}")[-1] != "Weakness_Catalog":
        raise ValueError("Unexpected CWE catalog root")
    rows = []
    excluded = Counter()
    all_rows = root.findall("./{*}Weaknesses/{*}Weakness")
    ids = set()
    for item in all_rows:
        ident = item.attrib["ID"]
        if not ident.isascii() or not ident.isdigit() or ident in ids:
            raise ValueError("CWE IDs must be distinct decimal identifiers")
        ids.add(ident)
        if item.get("Status") == "Deprecated":
            excluded["deprecated"] += 1
            continue
        scopes = {value.text for value in item.findall("./{*}Common_Consequences/{*}Consequence/{*}Scope")}
        if len(scopes) != 1 or not scopes <= set(impact.LABELS):
            excluded["not_single_cia_scope"] += 1
            continue
        description = item.findtext("./{*}Description", "")
        description = " ".join(description.split())
        if not 25 <= len(description) <= impact.MAX_DESCRIPTION or len(set(impact.words(description))) < 3:
            excluded["description_not_usable"] += 1
            continue
        related = tuple(sorted({node.attrib["CWE_ID"]
                                for node in item.findall("./{*}Related_Weaknesses/{*}Related_Weakness")
                                if node.get("Nature") in FAMILY_LINKS and node.get("CWE_ID")}))
        rows.append(Entry(ident, description, next(iter(scopes)), related))
    return sorted(rows, key=lambda item: int(item.id)), {
        "catalog_version": root.attrib["Version"], "catalog_date": root.attrib["Date"],
        "catalog_weakness_count": len(all_rows), "excluded": dict(excluded), "archive_sha256": dataset.checksum(path),
        "label_source": "MITRE CWE Common_Consequences/Consequence/Scope",
    }


def near_duplicate_pairs(rows):
    variants = [(item.id, tuple(impact.words(item.description))) for item in rows]
    tokens = {ident: set(tokenized) for ident, tokenized in variants}
    token_seq = dict(variants)
    for a, b in combinations(tokens, 2):
        left, right = tokens[a], tokens[b]
        if token_seq[a] == token_seq[b] or len(left & right) / len(left | right) >= NEAR_JACCARD:
            yield a, b


def make_groups(rows):
    parent = {row.id: row.id for row in rows}

    def root(ident):
        while parent[ident] != ident:
            parent[ident] = parent[parent[ident]]
            ident = parent[ident]
        return ident

    def link(a, b):
        left, right = sorted((root(a), root(b)))
        parent[right] = left

    relationships = {(min(row.id, other), max(row.id, other)) for row in rows for other in row.related
                     if other in parent and other != row.id}
    duplicates = set(near_duplicate_pairs(rows))
    for a, b in sorted(relationships | duplicates):
        link(a, b)
    return [root(row.id) for row in rows], relationships, duplicates


def freeze_split(rows, groups):
    y = np.array([row.label for row in rows])
    groups = np.array(groups)
    dummy = np.zeros(len(rows))
    fit, test = next(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(dummy, y, groups))
    train, validation = next(StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=SEED)
                             .split(dummy[fit], y[fit], groups[fit]))
    indexes = {"train": fit[train], "validation": fit[validation], "test": test}
    for indices in indexes.values():
        if set(y[indices]) != set(impact.LABELS):
            raise ValueError("Frozen split lacks one or more impact classes")
    membership = [set(groups[indices]) for indices in indexes.values()]
    if any(a & b for a, b in combinations(membership, 2)) or sum(map(len, indexes.values())) != len(rows):
        raise ValueError("Group leakage in frozen split")
    return indexes


def pipeline(estimator):
    return make_pipeline(TfidfVectorizer(analyzer=impact.terms, min_df=2, max_features=impact.MAX_FEATURES), estimator)


def artifact(model, method, metadata):
    vectorizer, classifier = model.steps[0][1], model.steps[1][1]
    if tuple(classifier.classes_) != impact.LABELS:
        raise ValueError("Unexpected class order")
    return {
        "schema_version": impact.METADATA_VERSION,
        "model_id": f"cwe-impact-{metadata['catalog_version']}-{method}-v1",
        "dataset_version": metadata["catalog_version"], "class_order": list(classifier.classes_),
        "vocabulary": vectorizer.get_feature_names_out().tolist(),
        "idf": vectorizer.idf_.tolist(), "intercept": classifier.intercept_.tolist(),
        "coefficients": classifier.coef_.tolist(), "source_sha256": metadata["archive_sha256"],
    }


def train(path, output):
    rows, metadata = read_catalog(path)
    groups, relations, duplicate_pairs = make_groups(rows)
    split = freeze_split(rows, groups)
    descriptions = np.array([row.description for row in rows], dtype=object)
    labels = np.array([row.label for row in rows])
    train_set, valid_set, test_set = (split[part] for part in ("train", "validation", "test"))
    candidates = {
        "logistic_regression": pipeline(LogisticRegression(class_weight="balanced", max_iter=1200, random_state=SEED)),
        "linear_svm": pipeline(LinearSVC(class_weight="balanced", random_state=SEED)),
    }

    def fit_and_predict(model, training, target):
        fitted = model.fit(descriptions[training], labels[training])
        return fitted.predict(descriptions[target]).tolist()

    def score(partition, predictions):
        return metrics.measure_labels(impact.LABELS, labels[partition].tolist(), predictions,
                                      groups=[groups[i] for i in partition], bootstrap=1000, seed=SEED)

    baseline = DummyClassifier(strategy="most_frequent")
    validation = {"most_frequent": score(valid_set, fit_and_predict(baseline, train_set, valid_set))}
    for method, model in candidates.items():
        validation[method] = score(valid_set, fit_and_predict(model, train_set, valid_set))
    selected = max(candidates, key=lambda method: (validation[method]["macro"]["f1"],
                                                  validation[method]["accuracy"]))
    training_final = np.concatenate((train_set, valid_set))
    reference = score(test_set, fit_and_predict(baseline, training_final, test_set))
    model = candidates[selected]
    heldout_labels = fit_and_predict(model, training_final, test_set)
    heldout = score(test_set, heldout_labels)
    exported = artifact(model, selected, metadata)
    local = impact.ImpactModel(exported)
    margins = [local.margins(text) for text in descriptions[test_set]]
    if not np.allclose(margins, model.decision_function(descriptions[test_set]), atol=1e-9, rtol=1e-9):
        raise ValueError("Exported model differs from scikit-learn")
    returned = [(index, local.suggest(descriptions[index])) for index in test_set]
    answered = [(index, category) for index, category in returned if category is not None]
    selective = (score([index for index, _ in answered], [category for _, category in answered]) if answered else None)

    output.mkdir(parents=True, exist_ok=False)
    dataset.write_json(output / "cwe-impact-v1.json", exported)
    dataset.write_json(output / "splits.json", {
        part: [{"cwe_id": rows[index].id, "group": groups[index]} for index in indexes]
        for part, indexes in split.items()
    })
    dataset.write_json(output / "metrics.json", {
        "source": metadata, "model": exported["model_id"], "sklearn_version": sklearn.__version__,
        "seed": SEED, "target": "mutually exclusive CIA scope in the CWE catalog",
        "features": "short Description only; class-name, ID and URL masking; TF-IDF unigrams and bigrams",
        "class_distribution": dict(Counter(labels)), "catalog_rows": len(rows),
        "grouping": {"groups": len(set(groups)), "related_edges": len(relations),
                     "similar_pairs": len(duplicate_pairs), "jaccard_threshold": NEAR_JACCARD,
                     "cross_partition_groups": 0},
        "splits": {part: {"rows": len(indexes), "groups": len({groups[i] for i in indexes}),
                          "class_support": dict(Counter(labels[indexes]))} for part, indexes in split.items()},
        "validation": validation, "selected": selected, "holdout": {"most_frequent": reference, selected: heldout},
        "inference_with_abstention": {"answered": len(answered), "total": len(returned), "metrics": selective},
        "export_parity": True, "artifact_sha256": dataset.checksum(output / "cwe-impact-v1.json"),
    })


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog_archive", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        train(args.catalog_archive, args.output)
    except (ValueError, OSError, ET.ParseError) as error:
        parser.exit(2, f"Impact training failed: {error}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

