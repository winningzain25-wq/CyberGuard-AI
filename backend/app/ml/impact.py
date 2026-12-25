
"""Small, dependency-free inference runtime for the experimental CWE impact model."""
from collections import Counter
from functools import lru_cache
import json
import math
import os
from pathlib import Path
import re
import unicodedata

LABELS = ("Availability", "Confidentiality", "Integrity")
METADATA_VERSION = 1
ASSET = Path(__file__).with_name("assets") / "cwe-impact-v1.json"
MAX_DESCRIPTION = 2400
MAX_FEATURES = 1800
MIN_KNOWN_WORDS = 3
MIN_KNOWN_FRACTION = 0.20
WORD = re.compile(r"[a-z]{2,}")
MASKS = re.compile(r"https?://\S+|(?:\b(?:cve|cwe|ghsa)[-\s][\w-]+)|\b[\w.+-]+@[\w.-]+\.\w+\b", re.I)
# Category names and close grammatical variants are not predictive features.
STOP = frozenset("""
availability available unavailable confidentiality confidential confidentially integrity cia
the a an and of in on at or as for by with is are to be that this it from may can not its
when which these those some if into their they such allows allow could would
""".split())


def words(text):
    cleaned = MASKS.sub(" ", unicodedata.normalize("NFKC", text).lower())
    return [word for word in WORD.findall(cleaned) if word not in STOP]


def terms(text):
    tokens = words(text)
    return [*tokens, *(a + " " + b for a, b in zip(tokens, tokens[1:]))]


class ImpactModel:
    def __init__(self, payload):
        vocab = payload["vocabulary"]
        intercept = payload["intercept"]
        idf = payload["idf"]
        coef = payload["coefficients"]
        n = len(vocab)
        if (payload["schema_version"] != METADATA_VERSION or tuple(payload["class_order"]) != LABELS
                or not 1 <= n <= MAX_FEATURES or len(set(vocab)) != n or len(idf) != n
                or len(coef) != len(LABELS) or len(intercept) != len(LABELS)
                or any(len(row) != n for row in coef)
                or any(not isinstance(term, str) or not term.isascii() or not 2 <= len(term) <= 120 for term in vocab)
                or any(type(value) not in (int, float) or not math.isfinite(value)
                       for value in [*intercept, *idf, *(value for row in coef for value in row)])
                or any(value <= 0 for value in idf)):
            raise ValueError("Invalid impact model artifact")
        self.vocab = {term: index for index, term in enumerate(vocab)}
        self.idf = idf
        self.coefficients = coef
        self.intercept = intercept
        self.model_id = payload["model_id"]
        self.dataset_version = payload["dataset_version"]

    def margins(self, text):
        frequency = Counter(self.vocab[term] for term in terms(text) if term in self.vocab)
        weights = {idx: count * self.idf[idx] for idx, count in frequency.items()}
        norm = math.sqrt(sum(weight * weight for weight in weights.values()))
        if not norm:
            return list(self.intercept)
        return [base + sum(row[idx] * weight / norm for idx, weight in weights.items())
                for row, base in zip(self.coefficients, self.intercept)]

    def suggest(self, text):
        tokens = set(words(text))
        known = tokens.intersection(self.vocab)
        if len(known) < MIN_KNOWN_WORDS or len(known) / len(tokens) < MIN_KNOWN_FRACTION:
            return None
        margins = self.margins(text)
        return LABELS[max(range(len(LABELS)), key=margins.__getitem__)]


@lru_cache(maxsize=1)
def load():
    if ASSET.stat().st_size > 512 * 1024:
        raise ValueError("Oversized model artifact")
    return ImpactModel(json.loads(ASSET.read_bytes()))


ADVISORY = "Catalog-based impact suggestion. It does not verify findings, severity, or real-world applicability."
STATUS_LABELS = {
    "suggested": "Suggested",
    "insufficient_vocabulary": "Abstained (insufficient model vocabulary)",
    "insufficient_evidence": "Insufficient evidence",
    "model_unavailable": "Model unavailable",
    "disabled": "Disabled",
}


def enabled():
    return os.getenv("CYBERGUARD_EXPERIMENTAL_ML") == "1"


def available_model():
    try:
        return load()
    except (OSError, ValueError, KeyError, TypeError):
        return None


def prediction(status, category=None, model=None):
    model_id = model.model_id if model else None
    identity = model_id.rsplit("-", 2) if model_id else []
    algorithm = identity[-2] if len(identity) == 3 else None
    return {
        "task": "cwe_single_impact_triage", "category": category, "status": status,
        "status_label": STATUS_LABELS[status], "model_id": model_id,
        "model_name": {"linear_svm": "Linear SVM", "logistic_regression": "Logistic Regression"}.get(algorithm),
        "model_version": identity[-1] if len(identity) == 3 else None,
        "dataset": f"MITRE CWE {model.dataset_version}" if model else None,
        "experimental": True, "limitation": ADVISORY,
    }


def classify(description, model):
    category = model.suggest(description)
    return prediction("suggested" if category else "insufficient_vocabulary", category, model)


def finding_description(finding):
    # Source text only. Review status, scanner severity, taxonomy and confidence are metadata.
    description = finding.get("description")
    if isinstance(description, str) and description.strip():
        text = description.strip()
    else:
        evidence = finding.get("evidence")
        if not isinstance(evidence, str) or not evidence.strip():
            return None
        title = finding.get("title")
        text = " ".join(part.strip() for part in (title, evidence) if isinstance(part, str) and part.strip())
    if len(text) < 25:
        return None
    return text[:MAX_DESCRIPTION]


def finding_prediction(finding, model):
    description = finding_description(finding)
    if description is None:
        return prediction("insufficient_evidence", model=model)
    if model is None:
        return prediction("model_unavailable")
    return classify(description, model)


def report_predictions(job):
    if not enabled():
        return None
    if job["status"] != "Complete":
        return {"status": "insufficient_evidence", "status_label": "Saved assessment is not complete",
                "findings": {}, "limitation": ADVISORY}
    return assessment_predictions(job)


def assessment_predictions(job):
    if not enabled():
        return {**prediction("disabled"), "findings": {}}
    model = available_model()
    if model is None:
        return {**prediction("model_unavailable"), "findings": {}}
    return {"status": "included", "status_label": "Advisory suggestions included", "limitation": ADVISORY,
            "findings": {item["id"]: finding_prediction(item, model) for item in job["findings"]}}
