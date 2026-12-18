
"""Regression coverage for saved-finding ML and optional advisory reports."""
from copy import deepcopy

import pytest

from backend.app import jobs, store
from backend.app.ml import impact
from test_app import client
from test_evidence_review import pdf_content


@pytest.fixture
def assessment(client):
    item = jobs.create("https://training.example/", "demo", "Phase 5 test", [])
    original, response = jobs.demo(jobs.ActiveJob(item))
    item.update(status="Complete", findings=original[:3], responses=[response])
    item["findings"][0].update(
        description="The application includes sensitive information in diagnostic messages that can be read by an unauthorized user.",
        status="False positive", history=[{"from": "Observed", "to": "False positive", "time": item["created"]}],
    )
    item["findings"][1]["description"] = "Tulips and dahlias compete with marigolds near a ceramic vase on a veranda."
    item["findings"][2].update(description="", evidence="")
    store.save(item)
    return item


def endpoint(job, index=0):
    return f"/api/jobs/{job['id']}/findings/{job['findings'][index]['id']}/impact"


def test_automatic_advisory_statuses_preserve_saved_finding(client, assessment, monkeypatch):
    monkeypatch.setenv("CYBERGUARD_EXPERIMENTAL_ML", "1")
    assert client.get("/api/status").json()["impact_ml"] is True
    expected = [("suggested", "Confidentiality"), ("insufficient_vocabulary", None), ("insufficient_evidence", None)]
    for index, (status, category) in enumerate(expected):
        response = client.get(endpoint(assessment, index))
        assert response.status_code == 200
        result = response.json()
        assert (result["status"], result["category"]) == (status, category)
        assert result["model_name"] == "Linear SVM" and result["model_version"] == "v1"
        assert not {"confidence", "score", "margins"} & set(result)
    assert store.get(assessment["id"]) == assessment
    assert client.get(endpoint(assessment).rsplit("/", 2)[0] + "/invented/impact").status_code == 404


def test_feature_projection_never_uses_review_or_scanner_metadata(assessment):
    item = assessment["findings"][0]
    changed = deepcopy(item)
    for key in ("id", "status", "severity", "confidence", "cvss", "cwe", "cve", "resource", "category", "remediation"):
        changed[key] = "FIELD MUST NOT REACH THE MODEL"
    changed["history"] = [{"reason": "FIELD MUST NOT REACH THE MODEL"}]
    assert impact.finding_description(changed) == item["description"]
    del changed["description"]
    assert impact.finding_description(changed) == item["title"] + " " + item["evidence"]
    assert impact.finding_description({"title": "A long title alone is not sufficient to model a finding"}) is None


def test_disabled_unavailable_and_incomplete_keep_reports_available(client, assessment, monkeypatch):
    root = f"/api/jobs/{assessment['id']}"
    monkeypatch.delenv("CYBERGUARD_EXPERIMENTAL_ML", raising=False)
    assert client.get(endpoint(assessment)).json()["status"] == "disabled"
    assert client.get(root + "/reports/json?include_impact=true").json() == assessment
    monkeypatch.setenv("CYBERGUARD_EXPERIMENTAL_ML", "1")

    def broken():
        raise OSError("private error marker")

    monkeypatch.setattr(impact, "load", broken)
    assert client.get(endpoint(assessment)).json()["status"] == "model_unavailable"
    document = client.get(root + "/reports/json?include_impact=true")
    assert document.status_code == 200 and "private error marker" not in document.text
    assert document.json()["ai_impact"]["status"] == "model_unavailable"
    assert client.get(root).json() == assessment
    store.save({**assessment, "status": "Failed"})
    assert client.get(endpoint(assessment)).json()["status"] == "insufficient_evidence"


def test_opt_in_formats_share_the_saved_finding_advisory(client, assessment, monkeypatch):
    monkeypatch.setenv("CYBERGUARD_EXPERIMENTAL_ML", "1")
    base = f"/api/jobs/{assessment['id']}/reports/"
    expected = client.get(endpoint(assessment)).json()
    assert client.get(base + "json").json() == assessment
    result = client.get(base + "json?include_impact=true").json()
    advisory = result.pop("ai_impact")
    assert result == assessment
    assert advisory["findings"][assessment["findings"][0]["id"]] == expected
    assert client.get(base + "csv?include_impact=true").content == client.get(base + "csv").content
    for format in ("html", "pdf"):
        requested = client.get(base + f"{format}?include_impact=true")
        assert requested.status_code == 200
        contents = pdf_content(requested.content) if format == "pdf" else requested.text
        for term in ("AI Predicted Impact", "Confidentiality", "cwe-impact-5.1-linear_svm-v1", "Insufficient evidence"):
            assert term in contents
        default = client.get(base + format)
        contents = pdf_content(default.content) if format == "pdf" else default.text
        assert "AI Predicted Impact" not in contents
    summary = client.get(base + "html?view=executive&include_impact=true")
    assert "Confidentiality: 1" in summary.text and "AI Predicted Impact" in summary.text
    assert store.get(assessment["id"]) == assessment
