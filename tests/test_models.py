"""OZ-001: Severity, Finding, ScanResult testleri."""
import pytest

from kalkan.models import Finding, ScanResult, Severity, compute_fingerprint


def test_severity_ordering():
    assert Severity.INFO < Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL
    assert max([Severity.LOW, Severity.CRITICAL, Severity.INFO]) is Severity.CRITICAL


def test_severity_parse():
    assert Severity.parse("High") is Severity.HIGH
    assert Severity.parse(0) is Severity.INFO
    with pytest.raises(ValueError):
        Severity.parse("korkunc")


def test_fingerprint_stable_and_whitespace_insensitive():
    a = compute_fingerprint("R-1", "a.py", "foo   bar")
    assert a == compute_fingerprint("R-1", "a.py", " foo bar ")
    assert a != compute_fingerprint("R-1", "b.py", "foo bar")
    assert len(a) == 64


def test_finding_defaults_and_roundtrip():
    f = Finding("R-1", "t", "high", "cat", "a.py", 3, match="x")
    assert f.severity is Severity.HIGH and f.end_line == 3 and f.fingerprint
    d = f.to_dict()
    assert d["severity"] == "high"
    assert Finding.from_dict(d) == f


def test_scanresult_counts_and_filter():
    fs = [Finding("R-1", "t", s, "c", "a", 1) for s in ("low", "high", "high")]
    r = ScanResult(fs)
    assert r.counts_by_severity()["high"] == 2
    assert len(r.filtered(Severity.HIGH).findings) == 2
    assert r.exceeds(Severity.HIGH) and not r.exceeds(Severity.CRITICAL)
    assert not r.exceeds(None)
