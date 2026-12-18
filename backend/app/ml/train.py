"""Run group-isolated evaluation against a researcher-supplied labeled CSV."""
import argparse
from collections import Counter
import csv
import json
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path

from sklearn.dummy import DummyClassifier
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline

TASKS = ("severity", "confidence", "false_positive", "priority")
FEATURES = ("category", "method", "https", "status_code", "evidence_count", "header_present")
SEED = 42
TEST_FRACTION = 0.25


def load_dataset(path):
    with open(path, encoding="utf-8-sig", newline="") as source:
        rows = list(csv.DictReader(source))
    required = {*FEATURES, *TASKS, "source_group"}
    if not rows or not required.issubset(rows[0]):
        raise ValueError("Dataset must include: " + ", ".join(sorted(required)))
    if any(any(not row.get(key, "").strip() for key in required) for row in rows):
        raise ValueError("Every feature, label and source group requires a value.")
    if len(rows) < 20 or len({row["source_group"] for row in rows}) < 4:
        raise ValueError("Supply at least 20 labeled rows from four or more independent sources.")
    try:
        features = [{key: int(row[key]) if key in {"status_code", "evidence_count"} else row[key]
                     for key in FEATURES} for row in rows]
    except ValueError as error:
        raise ValueError("status_code and evidence_count must contain integers.") from error
    return rows, features


def group_split(rows, features):
    train, test = next(GroupShuffleSplit(n_splits=1, test_size=TEST_FRACTION, random_state=SEED)
                       .split(features, groups=[row["source_group"] for row in rows]))
    training_groups = {rows[index]["source_group"] for index in train}
    test_groups = {rows[index]["source_group"] for index in test}
    if training_groups & test_groups:
        raise ValueError("Source groups overlap between training and test.")
    return train, test, training_groups, test_groups


def manifest(path, rows, features):
    train, test, training_groups, test_groups = group_split(rows, features)
    return {
        "dataset_sha256": sha256(Path(path).read_bytes()).hexdigest(),
        "split_seed": SEED, "test_fraction": TEST_FRACTION, "features": FEATURES,
        "libraries": {name: version(name) for name in ("scikit-learn", "numpy", "scipy")},
        "train_rows": len(train), "test_rows": len(test),
        "training_group_count": len(training_groups), "test_group_count": len(test_groups),
        "split_assignment_sha256": sha256(json.dumps(
            [sorted(training_groups), sorted(test_groups)], ensure_ascii=True).encode()).hexdigest(),
        "label_support": {
            task: {"train": dict(Counter(rows[index][task] for index in train)),
                   "test": dict(Counter(rows[index][task] for index in test))}
            for task in TASKS
        },
    }


def evaluate(rows, features):
    train, test, training_groups, test_groups = group_split(rows, features)
    scores = {}
    for task in TASKS:
        training = [rows[index][task] for index in train]
        expected = [rows[index][task] for index in test]
        labels = sorted(set(training) | set(expected))
        if len(labels) < 2 or set(training) != set(labels) or set(expected) != set(labels):
            scores[task] = {"status": "Insufficient independent class coverage in the group-held-out split"}
            continue
        scores[task] = {}
        for model in (DummyClassifier(strategy="most_frequent"), RandomForestClassifier(random_state=SEED), LogisticRegression(max_iter=2000),
                      GradientBoostingClassifier(random_state=SEED)):
            pipeline = make_pipeline(DictVectorizer(sparse=False), model)
            pipeline.fit([features[index] for index in train], training)
            prediction = pipeline.predict([features[index] for index in test])
            precision, recall, f1, _ = precision_recall_fscore_support(expected, prediction, labels=labels, average="macro", zero_division=0)
            per_precision, per_recall, _, support = precision_recall_fscore_support(
                expected, prediction, labels=labels, zero_division=0,
            )
            scores[task][type(model).__name__] = {
                "accuracy": accuracy_score(expected, prediction), "precision_macro": precision,
                "recall_macro": recall, "f1_macro": f1, "labels": labels,
                "confusion_matrix": confusion_matrix(expected, prediction, labels=labels).tolist(),
                "training_rows": len(train), "test_rows": len(test),
                "training_groups": len(training_groups), "test_groups": len(test_groups), "group_overlap": 0,
                "per_class": {label: {"precision": float(p), "recall": float(r), "support": int(n)}
                              for label, p, r, n in zip(labels, per_precision, per_recall, support)},
            }
    return scores


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset")
    parser.add_argument("--manifest-only", action="store_true", help="Record the split and class support without fitting models.")
    args = parser.parse_args()
    try:
        rows, features = load_dataset(args.dataset)
        metadata = manifest(args.dataset, rows, features)
        scores = {} if args.manifest_only else evaluate(rows, features)
        print(json.dumps({**scores, "_registry": metadata}, indent=2))
    except ValueError as error:
        parser.error(str(error))
    except OSError:
        parser.error('The evaluation dataset could not be read.')

