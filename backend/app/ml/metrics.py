
"""Evaluation metrics for frozen, independently reviewed cases."""
from collections import Counter, defaultdict
import random
from math import isfinite

from sklearn.metrics import average_precision_score, confusion_matrix, precision_recall_fscore_support, roc_auc_score

from .dataset import SourceError
from .labeling import EXCLUDE, LABELS


def measure(task, actual, predicted, *, scores=None, groups=None, bootstrap=0, seed=42):
    if task not in LABELS:
        raise SourceError("unsupported_task")
    labels = tuple(label for label in LABELS[task] if label not in EXCLUDE)
    positive = {"false_positive": "Confirmed false positive", "duplicate": "Duplicate"}.get(task)
    return measure_labels(labels, actual, predicted, positive=positive, scores=scores,
                          groups=groups, bootstrap=bootstrap, seed=seed)


def measure_labels(labels, actual, predicted, *, positive=None, scores=None, groups=None, bootstrap=0, seed=42):
    if not actual or len(actual) != len(predicted) or (set(actual) | set(predicted)) - set(labels):
        raise SourceError("invalid_metric_labels_or_lengths")
    if scores is not None and (len(labels) != 2 or positive not in labels or len(scores) != len(actual)
                               or any(not isfinite(val) or not 0 <= val <= 1 for val in scores)):
        raise SourceError("invalid_binary_scores")
    matrix = confusion_matrix(actual, predicted, labels=labels).tolist()
    evaluated = [label for label in labels if label in actual or label in predicted]
    values = {}
    for average in ("macro", "weighted"):
        p, r, f, _ = precision_recall_fscore_support(actual, predicted, labels=evaluated,
                                                    average=average, zero_division=0)
        values[average] = {"precision": float(p), "recall": float(r), "f1": float(f)}
    precision, recall, f1, support = precision_recall_fscore_support(
        actual, predicted, labels=labels, zero_division=0,
    )

    def rate(numerator, denominator):
        return numerator / denominator if denominator else None

    per_class = {}
    for i, label in enumerate(labels):
        tp = matrix[i][i]
        fn = sum(matrix[i]) - tp
        fp = sum(row[i] for row in matrix) - tp
        tn = len(actual) - tp - fn - fp
        per_class[label] = {
            "precision": float(precision[i]) if tp + fp else None,
            "recall": float(recall[i]) if tp + fn else None,
            "f1": float(f1[i]) if tp + fn + fp else None, "support": int(support[i]),
            "false_positive_rate": rate(fp, fp + tn), "false_negative_rate": rate(fn, fn + tp),
        }
    output = {
        "count": len(actual), "accuracy": sum(a == p for a, p in zip(actual, predicted)) / len(actual),
        "label_order": labels, "confusion_matrix": matrix, "per_class": per_class, **values,
        "positive_label": None, "pr_auc_average_precision": None, "roc_auc": None, "accuracy_ci95": None,
    }
    if len(labels) == 2 and positive in labels:
        output["positive_label"] = positive
        output["binary"] = per_class[positive]
        if scores is not None and len(set(actual)) == 2:
            binary = [int(value == positive) for value in actual]
            output["pr_auc_average_precision"] = float(average_precision_score(binary, scores))
            output["roc_auc"] = float(roc_auc_score(binary, scores))
    if bootstrap:
        output["accuracy_ci95"] = cluster_interval(actual, predicted, groups, bootstrap, seed)
    return output


def cluster_interval(actual, predicted, groups, iterations, seed):
    if groups is None or len(groups) != len(actual) or not 100 <= iterations <= 10_000:
        raise SourceError("invalid_cluster_bootstrap_input")
    by_group = defaultdict(list)
    for a, p, group in zip(actual, predicted, groups):
        by_group[group].append(a == p)
    if len(by_group) < 5:
        return None
    rng = random.Random(seed)
    clusters = [by_group[key] for key in sorted(by_group)]
    estimates = []
    for _ in range(iterations):
        draws = rng.choices(clusters, k=len(clusters))
        estimates.append(sum(sum(draw) for draw in draws) / sum(map(len, draws)))
    estimates.sort()
    return {"lower": estimates[int(0.025 * iterations)], "upper": estimates[min(iterations - 1, int(0.975 * iterations))],
            "clusters": len(clusters), "iterations": iterations, "seed": seed}


def majority(labels):
    if not labels:
        raise SourceError("training_partition_has_no_labels")
    counts = Counter(labels)
    return min(counts, key=lambda label: (-counts[label], label))
