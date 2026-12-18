
"""Tests for the bundled CPU-only CWE impact model and its offline route."""
import json
from zipfile import ZipFile

import pytest

from backend.app.ml import dataset, impact
from test_app import client


CASES = [
    ("The service does not release acquired resources when an operation fails. Repeated requests exhaust memory and prevent the service from processing further requests.", "Availability"),
    ("The application includes sensitive information in diagnostic messages that can be read by an unauthorized user.", "Confidentiality"),
    ("The application does not ensure that a received message is authentic and can accept changes to protected data.", "Integrity"),
    ("Tulips and dahlias compete with marigolds near a ceramic vase on a veranda.", None),
]


@pytest.mark.parametrize("description,expected", CASES)
def test_real_model_through_fastapi(client, monkeypatch, description, expected):
    monkeypatch.setenv("CYBERGUARD_EXPERIMENTAL_ML", "1")
    output = client.post("/api/ml/impact", json={"description": description})
    assert output.status_code == 200 and output.json()["category"] == expected
    assert output.json()["experimental"] is True and output.json()["dataset"] == "MITRE CWE 5.1"
    assert description not in output.text
    assert output.json()["status"] == ("suggested" if expected else "insufficient_vocabulary")


def test_endpoint_disabled_and_input_locked(client, monkeypatch):
    monkeypatch.delenv("CYBERGUARD_EXPERIMENTAL_ML", raising=False)
    description = CASES[0][0]
    assert client.post("/api/ml/impact", json={"description": description}).status_code == 404
    monkeypatch.setenv("CYBERGUARD_EXPERIMENTAL_ML", "1")
    for payload in ({"description": "too short"}, {"description": "x" * 2401},
                    {"description": description, "cwe_id": "CWE-123"}, {"description": 2}):
        response = client.post("/api/ml/impact", json=payload)
        assert response.status_code == 422 and description not in response.text


def test_artifact_unavailable_error_is_sanitized(client, monkeypatch):
    monkeypatch.setenv("CYBERGUARD_EXPERIMENTAL_ML", "1")

    def broken():
        raise ValueError("private internal exception")

    monkeypatch.setattr(impact, "load", broken)
    response = client.post("/api/ml/impact", json={"description": CASES[0][0]})
    assert response.status_code == 503 and "private internal exception" not in response.text


def test_artifact_and_group_manifest_are_consistent():
    root = impact.ASSET.parent
    summary = json.loads((root / "metrics.json").read_bytes())
    groups = json.loads((root / "splits.json").read_bytes())
    assert summary["artifact_sha256"] == dataset.checksum(impact.ASSET) and summary["export_parity"]
    assert sum(len(rows) for rows in groups.values()) == summary["catalog_rows"] == 204
    assignment = {}
    for part, items in groups.items():
        for item in items:
            assert assignment.setdefault(item["group"], part) == part
    encoded = json.loads(impact.ASSET.read_bytes())
    assert not set(encoded["vocabulary"]) & {"availability", "confidentiality", "integrity"}
    encoded["idf"][0] = float("nan")
    with pytest.raises(ValueError, match="Invalid impact model"):
        impact.ImpactModel(encoded)


def test_catalog_extraction_masks_label_fields_and_links_close_descriptions(tmp_path):
    pytest.importorskip("sklearn")
    from backend.app.ml.train_impact import make_groups, read_catalog

    xml = b"""<Weakness_Catalog Version="test" Date="2026-01-01">
      <Weaknesses>
        <Weakness ID="1" Status="Draft" Name="Confidentiality CWE-900">
          <Description>Unsigned snapshots can replace verified saved records.</Description>
          <Extended_Description>Label leakage example that must be omitted.</Extended_Description>
          <Related_Weaknesses><Related_Weakness CWE_ID="3" Nature="ChildOf"/></Related_Weaknesses>
          <Common_Consequences><Consequence><Scope>Integrity</Scope></Consequence></Common_Consequences>
        </Weakness>
        <Weakness ID="2" Status="Draft">
          <Description>Unsigned snapshots can replace verified saved records, CWE-900.</Description>
          <Common_Consequences><Consequence><Scope>Integrity</Scope></Consequence></Common_Consequences>
        </Weakness>
        <Weakness ID="3" Status="Stable">
          <Description>Stored messages may be visible to unintended recipients.</Description>
          <Common_Consequences><Consequence><Scope>Confidentiality</Scope></Consequence></Common_Consequences>
        </Weakness>
        <Weakness ID="4" Status="Stable">
          <Description>Changes affect multiple independent properties.</Description>
          <Common_Consequences><Consequence><Scope>Integrity</Scope><Scope>Availability</Scope></Consequence></Common_Consequences>
        </Weakness>
      </Weaknesses>
    </Weakness_Catalog>"""
    archive = tmp_path / "catalog.zip"
    with ZipFile(archive, "w") as file:
        file.writestr("catalog.xml", xml)
    rows, metadata = read_catalog(archive)
    groups, related, repeats = make_groups(rows)
    assert len(set(groups)) == 1 and related == {("1", "3")} and repeats == {("1", "2")}
    assert metadata["excluded"] == {"not_single_cia_scope": 1}
    assert "omitted" not in rows[0].description and "confidentiality" not in impact.words("CWE-123 Confidentiality")
