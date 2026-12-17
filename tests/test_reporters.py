"""OZ-011: raporlayici kayit defteri, json ve terminal ciktisi."""
import json

import pytest

from kalkan.models import Finding, ScanResult, ScanStats
from kalkan.reporters import ReportOptions, get_reporter, list_reporters, register_reporter


def sample():
    f = [Finding("SEC-X-001", "Sir bulundu", "critical", "secrets", "a/b.py", 3, 5, snippet="k = AKIA***",
                 match="AKIA***", remediation="Doner.\nIkinci satir"),
         Finding("DEMO-TODO-001", "TODO", "info", "demo", "c.py", 1)]
    return ScanResult(f, ScanStats(files_scanned=2, rules_loaded=2), "/x")


def test_registry_lists_core_reporters():
    assert {"json", "terminal"} <= set(list_reporters())


def test_unknown_reporter():
    with pytest.raises(KeyError):
        get_reporter("yok")


def test_register_custom_and_duplicate():
    @register_reporter("test-csv")
    def csv(result, options):
        return "\n".join(f.rule_id for f in result.findings)

    assert get_reporter("test-csv")(sample(), ReportOptions()) == "SEC-X-001\nDEMO-TODO-001"
    with pytest.raises(ValueError):
        register_reporter("test-csv")(lambda r, o: "")


def test_json_reporter_schema():
    doc = json.loads(get_reporter("json")(sample(), ReportOptions(tool_version="9.9")))
    assert doc["tool"] == {"name": "kalkan", "version": "9.9"}
    assert doc["summary"]["critical"] == 1 and doc["findings"][0]["severity"] == "critical"
    assert set(doc["stats"]) >= {"files_scanned", "files_skipped", "rules_loaded", "duration"}


def test_terminal_reporter_plain_and_color():
    plain = get_reporter("terminal")(sample(), ReportOptions())
    assert "\x1b[" not in plain and "SEC-X-001" in plain and "a/b.py:3:5" in plain
    assert "CRITICAL" in plain and "TOPLAM" in plain and "Doner." in plain and "Ikinci" not in plain
    colored = get_reporter("terminal")(sample(), ReportOptions(color=True))
    assert "\x1b[" in colored


def test_terminal_reporter_empty():
    out = get_reporter("terminal")(ScanResult(), ReportOptions())
    assert "Bulgu yok" in out
