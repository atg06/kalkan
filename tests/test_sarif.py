"""SARIF 2.1.0 testleri (OZ-009)."""
import json

from kalkan.models import Finding, ScanResult
from kalkan.reporters import ReportOptions, get_reporter
from tests._sample import sample_result


def sarif(res=None):
    return json.loads(get_reporter("sarif")(res or sample_result(), ReportOptions(tool_version="0.1.0")))


def test_top_level():
    d = sarif()
    assert d["version"] == "2.1.0" and d["$schema"].endswith("sarif-2.1.0.json")
    drv = d["runs"][0]["tool"]["driver"]
    assert drv["name"] == "KALKAN" and drv["version"] == "0.1.0" and drv["informationUri"].startswith("https://")


def test_rules_fields():
    rules = sarif()["runs"][0]["tool"]["driver"]["rules"]
    assert len(rules) == 3
    for r in rules:
        for k in ("id", "name", "shortDescription", "fullDescription", "help", "properties", "defaultConfiguration"):
            assert k in r
        assert r["help"]["text"] and r["help"]["markdown"]
        assert "tags" in r["properties"] and "security-severity" in r["properties"]
    by = {r["id"]: r for r in rules}
    assert by["SEC-AWS-001"]["properties"]["security-severity"] == "9.5"
    assert by["SEC-AWS-001"]["defaultConfiguration"]["level"] == "error"
    assert by["IAC-DOCK-001"]["properties"]["security-severity"] == "5.5"
    assert by["CFG-001"]["properties"]["security-severity"] == "3.0"
    assert by["CFG-001"]["defaultConfiguration"]["level"] == "note"


def test_results_structure_and_relative_uri():
    run = sarif()["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert len(run["results"]) == 3
    for r in run["results"]:
        assert rules[r["ruleIndex"]]["id"] == r["ruleId"]
        assert r["level"] in ("error", "warning", "note") and r["message"]["text"]
        loc = r["locations"][0]["physicalLocation"]
        uri = loc["artifactLocation"]["uri"]
        assert not uri.startswith("/") and ":" not in uri and "\\" not in uri
        assert loc["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
        assert loc["region"]["startLine"] >= 1 and loc["region"]["startColumn"] >= 1
        assert r["partialFingerprints"]["kalkanFingerprint/v1"]


def test_windows_path_normalised():
    f = Finding("A-B-001", "t", "high", "iac", "\\x\\y.py", 2)
    d = sarif(ScanResult([f]))
    assert d["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "x/y.py"


def test_empty():
    d = sarif(ScanResult([]))
    assert d["runs"][0]["results"] == [] and d["runs"][0]["tool"]["driver"]["rules"] == []
