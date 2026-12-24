"""Defensive verification and saved-report regressions."""
from concurrent.futures import ThreadPoolExecutor
import json

import pytest

from backend.app import finding_workflow, phase8_lab, store
from backend.app.artifact_engines import ArtifactInput, review_artifact
from backend.app.coverage import coverage
from backend.app.finding_guidance import review_context
from test_app import client


ZAP_JSON = json.dumps({"site": [{"@name": "https://private.example", "alerts": [{
    "pluginid": "10001", "riskcode": "2", "desc": "Synthetic secret marker",
    "instances": [{"uri": "https://private.example/secret", "method": "GET", "param": "synthetic"}] * 2,
}]}]})
ZAP_XML = """<?xml version="1.0"?>
<OWASPZAPReport><site name="https://private.example"><alerts><alertitem>
<pluginid>10001</pluginid><riskcode>2</riskcode><desc>Synthetic secret marker</desc>
<instances><instance><uri>https://private.example/secret</uri><method>GET</method></instance>
<instance><uri>https://private.example/secret</uri><method>GET</method></instance></instances>
</alertitem></alerts></site></OWASPZAPReport>"""
NMAP_XML = """<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="Synthetic secret marker">
<host><address addr="192.0.2.8" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
<port protocol="tcp" portid="443"><state state="open"/><script output="Synthetic secret marker"/></port>
<port protocol="udp" portid="123"><state state="open|filtered"/></port>
</ports></host></nmaprun>"""


def artifact(format_name, content):
    return review_artifact(ArtifactInput(mode="artifact", report_format=format_name, asset="Synthetic fixture",
                                         authorized=True, content=content))


@pytest.mark.parametrize(("format_name", "source", "tool", "severity"), [
    ("zap-json", ZAP_JSON, "OWASP ZAP", "Medium"),
    ("zap-xml", ZAP_XML, "OWASP ZAP", "Medium"),
    ("nmap-xml", NMAP_XML, "Nmap", "Info"),
])
def test_named_saved_report_is_redacted_deduplicated_and_traceable(format_name, source, tool, severity):
    result = artifact(format_name, source)
    assert result["requests"] == 0
    assert len(result["findings"]) == 1
    found = result["findings"][0]
    assert found["source_tool"] == tool and found["severity"] == severity
    assert found["confidence"] == "Unverified" and found["source_locator"].startswith("/")
    assert found["source_occurrences"] == 2 and found["evidence_id"]
    assert ("TCP port 443" if tool == "Nmap" else "ZAP rule 10001") in found["evidence"]
    assert result["artifact"]["inventory"]["duplicates_collapsed"] == 1
    assert len(result["artifact"]["sha256"]) == 64
    encoded = json.dumps(result)
    for marker in ("private.example", "192.0.2.8", "Synthetic secret marker"):
        assert marker not in encoded


@pytest.mark.parametrize(("format_name", "source"), [
    ("zap-xml", '<!DOCTYPE OWASPZAPReport SYSTEM "https://example.invalid/report.dtd"><OWASPZAPReport/>'),
    ("nmap-xml", '<!DOCTYPE nmaprun [<!ENTITY x "synthetic">]><nmaprun scanner="nmap"/>'),
    ("nmap-xml", '<nmaprun scanner="nmap">' + "<node>" * 30 + "</node>" * 30 + '</nmaprun>'),
    ("nmap-xml", '<nmaprun scanner="other"/>'),
    ("nmap-xml", '<nmaprun scanner="nmap"><host><ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host></nmaprun>'),
    ("zap-json", '{"site":[{"@name":"fixture","alerts":[{"pluginid": "100", "riskcode": "9"}]}]}'),
    ("zap-json", '{"site":[],"site":[]}'),
])
def test_saved_report_rejects_unsupported_or_unsafe_input(format_name, source):
    with pytest.raises(ValueError):
        artifact(format_name, source)


def test_saved_report_byte_limit():
    with pytest.raises(ValueError, match="byte review limit"):
        artifact("zap-json", "é" * 350001)


def test_scope_states_retest_evidence_and_model_advisory():
    baseline, corrected, suggestions = phase8_lab.demonstrate()
    earlier = {row["id"]: row["verification"] for row in coverage(baseline)["controls"]}
    later = {row["id"]: row["verification"] for row in coverage(corrected)["controls"]}
    assert earlier["v5.0.0-3.3.1"]["state"] == "fail"
    assert later["v5.0.0-3.3.1"]["state"] == "inconclusive"
    assert later["v5.0.0-3.4.4"]["state"] == "pass"
    assert later["v5.0.0-12.2.2"]["state"] == "not-tested"
    assert all(row["remediation_task"]["state"] == "Verified" for row in baseline["findings"])
    cookie = next(row for row in baseline["findings"] if row["rule"] == "cookie-secure")
    evidence = cookie["remediation_task"]["history"][-1]["evidence"]
    assert evidence["retest_pointer"] == "/responses/0/cookie_policy/secure"
    assert "Cookie identity" in evidence["limitation"] and suggestions[cookie["id"]]["experimental"]
    assert all(item["status"] == "Observed" for item in baseline["findings"])


def test_cookie_retesting_cannot_use_disappeared_or_legacy_evidence():
    baseline, corrected = phase8_lab.captures()
    finding = next(row for row in baseline["findings"] if row["rule"] == "cookie-secure")
    evidence = corrected["responses"][0]
    counts = evidence.pop("cookie_policy")
    verdict, _ = finding_workflow.retest(finding, baseline, corrected)
    assert verdict == finding_workflow.Result.INSUFFICIENT
    evidence["cookie_policy"] = counts
    evidence["cookies"] = 2
    verdict, _ = finding_workflow.retest(finding, baseline, corrected)
    assert verdict == finding_workflow.Result.INSUFFICIENT


def test_history_and_finding_guidance_preserve_operator_choice(client):
    before, after = phase8_lab.captures()
    before["created"] = "2025-01-01T12:00:00+00:00"
    after["created"] = "2025-01-02T12:00:00+00:00"
    store.save(before)
    store.save(after)
    response = client.get(f"/api/jobs/{after['id']}/coverage")
    assert response.status_code == 200
    assert response.json()["verification_history"][0]["assessment_id"] == before["id"]
    export = f"/api/jobs/{before['id']}/reports/json"
    assert client.get(export).json() == before
    enriched = client.get(export + "?include_verification=true").json()
    assert enriched["control_verification"]["verification_version"] == "saved-configuration-1"
    assert len(enriched["review_guidance"]) == len(before["findings"])
    row = before["findings"][0]
    url = f"/api/jobs/{before['id']}/findings/{row['id']}/review-context"
    assert client.get(url).json()["evidence_refs"] == ["/responses/0"]
    row["status"] = "False positive"
    assert review_context(before, row)["priority"] == "Operator decision recorded"
    assert client.get(url + "-invalid").status_code == 404


def test_offline_permission_and_concurrent_decisions(client):
    request = {"asset": "Saved report", "mode": "artifact", "content": ZAP_JSON,
               "report_format": "zap-json", "authorized": False}
    assert client.post("/api/artifacts", json=request).status_code == 422
    assert client.post("/api/artifacts", json={**request, "authorized": True},
                       headers={"Origin": "https://untrusted.example"}).status_code == 403
    before, _ = phase8_lab.captures()
    store.save(before)
    url = f"/api/jobs/{before['id']}/findings/review"
    finding_id = before["findings"][0]["id"]
    def post(status):
        return client.post(url, json={"finding": finding_id, "expected_version": 0, "status": status})
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(post, ("Under review", "False positive")))
    assert sorted(response.status_code for response in responses) == [200, 409]
    assert len(store.get(before["id"])["findings"][0]["history"]) == 1


def test_fixture_metrics_keep_ground_truth_separate_from_runtime():
    result = phase8_lab.fixture_metrics()
    assert result["population"] == "controlled synthetic fixtures only"
    assert result["counts"]["tp"] > 0 and result["counts"]["tn"] > 0
    assert result["counts"]["fp"] == result["counts"]["fn"] == 0
    assert result["inventory_matches"]
