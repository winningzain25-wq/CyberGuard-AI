
"""Retest, duplicate and third-party intake regressions using offline evidence."""
from datetime import date
import json

import pytest

from backend.app import finding_workflow as workflow, store
from test_app import client
from test_evidence_review import pdf_content

URL = "https://phase-six.example/"


def capture(client, day=1, headers=(), url=URL, *, timestamp=True, method="GET"):
    item = {"url": url, "method": method, "status": 200, "html": True, "headers": list(headers), "cookies": []}
    if timestamp:
        item["collected_at"] = f"2026-12-{day:02d}T10:00:00+00:00"
    response = client.post("/api/captures", json={"project": "Phase six fixture", "responses": [item]})
    assert response.status_code == 201
    return response.json()


def finding(job, rule="hsts"):
    return next(item for item in job["findings"] if item["rule"] == rule)


def path(job, rule="hsts"):
    return f"/api/jobs/{job['id']}/findings/{finding(job, rule)['id']}"


def task(response, rule="hsts"):
    assert response.status_code == 200
    return finding(response.json(), rule)["remediation_task"]


def ready(client, job):
    url = path(job) + "/remediation"
    assert task(client.post(url, json={"version": 0, "owner": "Owner 1", "due": "2026-01-01"}))["state"] == "Open"
    assert client.post(url + "/state", json={"version": 1, "state": "Ready for verification"}).status_code == 409
    task(client.post(url + "/state", json={"version": 1, "state": "In progress"}))
    assert task(client.post(url + "/state", json={"version": 2, "state": "Ready for verification"}))["state"] == "Ready for verification"
    return url


def test_assign_overdue_verify_reopen_and_preserve_review(client):
    baseline = capture(client)
    current = capture(client, 2, ["strict-transport-security"])
    old = finding(baseline)
    endpoint = ready(client, baseline)
    assert client.post(endpoint, json={"version": 1, "owner": "Owner 2", "due": "2026-03-01"}).status_code == 409
    trends = client.get(f"/api/jobs/{baseline['id']}/trends").json()["assessments"]
    summary = next(row for row in trends if row["id"] == baseline["id"])
    assert (summary["open_tasks"], summary["overdue_tasks"]) == (1, 1)
    result = task(client.post(endpoint + "/retest", json={"version": 3, "assessment_id": current["id"]}))
    assert result["state"] == "Verified" and result["history"][-1]["evidence"]["expected_header_observed"]
    assert result["history"][-1]["evidence"]["retest_pointer"] == "/responses/0/headers/strict-transport-security"
    assert not workflow.overdue(result, date(2026, 12, 3))
    item = finding(store.get(baseline["id"]))
    assert {key: value for key, value in item.items() if key != "remediation_task"} == old
    report = f"/api/jobs/{baseline['id']}/reports/"
    assert "Verified in retest" in client.get(report + "html").text
    pdf = pdf_content(client.get(report + "pdf").content)
    assert "Retest evidence" in pdf and "Owner 1" in pdf
    assert "0 overdue" in client.get(report + "html?view=executive").text
    reopened = task(client.post(endpoint + "/state", json={"version": 4, "state": "In progress"}))
    assert reopened["state"] == "In progress" and len(reopened["history"]) == 5
    assert reopened["history"][3]["retest_id"] == current["id"]
    task(client.post(endpoint + "/state", json={"version": 5, "state": "Ready for verification"}))
    assert client.post(endpoint + "/retest", json={"version": 6, "assessment_id": current["id"]}).status_code == 409
    fresh = capture(client, 3, ["strict-transport-security"])
    assert task(client.post(endpoint + "/retest", json={"version": 6, "assessment_id": fresh["id"]}))["state"] == "Verified"


@pytest.mark.parametrize("kind,expected", [
    ("persists", "Observation persists"), ("old", None), ("no_timestamp", "Insufficient retest evidence"),
    ("scope_changed", None), ("method_changed", "Insufficient retest evidence"),
])
def test_retest_requires_affirmative_later_comparable_evidence(client, kind, expected):
    baseline = capture(client)
    options = {"day": 2, "headers": ["strict-transport-security"]}
    if kind == "persists":
        options["headers"] = []
    elif kind == "old":
        options["day"] = 1
    elif kind == "no_timestamp":
        options["timestamp"] = False
    elif kind == "scope_changed":
        options["url"] = "https://different.example/"
    else:
        options["method"] = "HEAD"
    retest = capture(client, **options)
    endpoint = ready(client, baseline)
    response = client.post(endpoint + "/retest", json={"version": 3, "assessment_id": retest["id"]})
    if expected:
        value = task(response)
        assert value["state"] == "Ready for verification" and value["history"][-1]["result"] == expected
    else:
        assert response.status_code == 422
        assert finding(store.get(baseline["id"]))["remediation_task"]["version"] == 3


def test_later_import_does_not_mask_older_collection_and_trends_preserve_source_time(client):
    newer_capture = capture(client, 11)
    older_capture = capture(client, 10, ["strict-transport-security"])
    endpoint = ready(client, newer_capture)
    response = client.post(endpoint + "/retest", json={"version": 3, "assessment_id": older_capture["id"]})
    assert response.status_code == 422
    trends = client.get(f"/api/jobs/{newer_capture['id']}/trends?limit=2").json()["assessments"]
    assert [row["collection_time"][:10] for row in trends] == ["2026-12-10", "2026-12-11"]


def test_manual_duplicate_is_reversible_and_does_not_set_false_positive(client):
    job = capture(client)
    primary, secondary, third = job["findings"]
    url = f"/api/jobs/{job['id']}/findings"
    link = client.post(f"{url}/{secondary['id']}/duplicate", json={"version": 0, "primary_id": primary["id"]})
    assert link.status_code == 200
    assert link.json()["findings"][1]["status"] == secondary["status"]
    assert link.json()["findings"][1]["duplicate_review"]["primary_id"] == primary["id"]
    assert client.post(f"{url}/{primary['id']}/duplicate", json={"version": 0, "primary_id": third["id"]}).status_code == 409
    assert client.post(f"{url}/{third['id']}/duplicate", json={"version": 0, "primary_id": secondary["id"]}).status_code == 409
    assert client.post(f"{url}/{third['id']}/duplicate", json={"version": 0, "primary_id": "invented"}).status_code == 422
    cleared = client.post(f"{url}/{secondary['id']}/duplicate", json={"version": 1, "primary_id": None})
    value = cleared.json()["findings"][1]["duplicate_review"]
    assert value["primary_id"] is None and len(value["history"]) == 2


REPORTS = {
    "gitleaks": [{"RuleID": "marker-secret", "File": "marker-private", "Secret": "marker-secret"}],
    "osv": {"results": [{"source": {"path": "marker-private"}, "packages": [
        {"package": {"name": "marker-secret"}, "vulnerabilities": [{"id": "CVE-2025-12345", "details": "marker-secret"}]},
    ]}]},
    "trivy": {"SchemaVersion": 2, "Results": [{"Target": "marker-private", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2025-12345", "Severity": "HIGH", "PkgName": "marker-secret"},
    ]}]},
    "semgrep": {"version": "1.0", "results": [{"check_id": "marker-secret", "path": "marker-private",
                                             "extra": {"severity": "WARNING", "message": "marker-secret"}}]},
}


@pytest.mark.parametrize("kind,locator", [
    ("gitleaks", "/0"), ("osv", "/results/0/packages/0/vulnerabilities/0"),
    ("trivy", "/Results/0/Vulnerabilities/0"), ("semgrep", "/results/0"),
])
def test_named_imports_omit_secrets_and_keep_provenance(client, kind, locator):
    response = client.post("/api/artifacts", json={
        "mode": "artifact", "asset": "Named fixture", "authorized": True,
        "report_format": kind, "content": json.dumps(REPORTS[kind]),
    })
    assert response.status_code == 201
    record = response.json()
    assert record["requests"] == 0 and not record["responses"]
    item, = record["findings"]
    assert item["confidence"] == "Unverified" and item["source_locator"] == locator and item["source_tool"]
    report = client.get(f"/api/jobs/{record['id']}/reports/json")
    assert all(marker not in response.text and marker not in report.text for marker in ("marker-private", "marker-secret"))


@pytest.mark.parametrize("kind,value", [
    ("trivy", {"SchemaVersion": 2, "Results": {}}),
    ("gitleaks", [{"RuleID": "missing path"}]),
    ("semgrep", {"version": "1.2", "results": [{"extra": {}}]}),
    ("osv", {"results": [{"source": {}, "packages": [False]}]}),
])
def test_bad_named_reports_leave_no_record(client, kind, value):
    answer = client.post("/api/artifacts", json={
        "mode": "artifact", "asset": "Bad fixture", "authorized": True,
        "report_format": kind, "content": json.dumps(value),
    })
    assert answer.status_code == 422
    assert client.get("/api/jobs").json() == []


def test_validated_sqlite_backup_preserves_records_and_refuses_bad_source(client, tmp_path):
    from contextlib import closing
    import sqlite3
    from pathlib import Path

    from backend.app.db_backup import backup
    from backend.app.evidence_store import EvidenceLibrary

    row = capture(client)
    source = Path(store.engine.url.database)
    evidence = tmp_path / "review.sqlite3"
    record = EvidenceLibrary(evidence).import_job(row, "Public")
    output = tmp_path / "backup"
    manifest = backup(output, source, evidence)
    assert set(manifest) == {"assessments.sqlite3", "evidence.sqlite3"}
    with closing(sqlite3.connect(output / "assessments.sqlite3")) as conn:
        copied = json.loads(conn.execute("SELECT data FROM assessments").fetchone()[0])
    assert copied == row == store.get(row["id"])
    assert EvidenceLibrary(output / "evidence.sqlite3").list()[0]["revision_id"] == record["revision_id"]
    with pytest.raises(ValueError, match="new backup output"):
        backup(output, source)
    with pytest.raises(ValueError, match="source file"):
        backup(tmp_path / "invalid-backup", evidence)
    assert not (tmp_path / "invalid-backup").exists()


@pytest.mark.parametrize("rule,header", [
    ("csp", "content-security-policy"), ("mime", "x-content-type-options"),
])
def test_csp_and_nosniff_retest_keeps_positive_saved_signal(client, rule, header):
    original = capture(client)
    retest = capture(client, day=2, headers=[header])
    route = path(original, rule) + "/remediation"
    for suffix, body in (
        ("", {"version": 0, "owner": "Owner 1", "due": "2027-01-01"}),
        ("/state", {"version": 1, "state": "In progress"}),
        ("/state", {"version": 2, "state": "Ready for verification"}),
    ):
        assert client.post(route + suffix, json=body).status_code == 200
    result = task(client.post(route + "/retest", json={"version": 3, "assessment_id": retest["id"]}), rule)
    assert result["state"] == "Verified"
    assert result["history"][-1]["evidence"]["header"] == header


def test_hsts_disable_directive_does_not_verify_retest():
    response = {"url": URL, "status": 200, "headers": {"strict-transport-security": "max-age=0"}}
    assert workflow.signal(response, "hsts", "strict-transport-security") is False
