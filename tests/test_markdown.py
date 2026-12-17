"""Markdown raporlayici testleri (OZ-009)."""
from kalkan.models import ScanResult
from kalkan.reporters import ReportOptions, get_reporter
from tests._sample import sample_result


def md(res=None):
    return get_reporter("markdown")(res or sample_result(), ReportOptions(tool_version="0.1.0"))


def test_sections_and_score():
    t = md()
    assert "# KALKAN" in t and "**Skor:**" in t and "**Not:**" in t
    assert "| Siddet | Adet |" in t and "| Kritik | 1 |" in t
    assert "### Kritik (1)" in t and "### Orta (1)" in t and "### Dusuk (1)" in t
    assert t.index("### Kritik") < t.index("### Orta") < t.index("### Dusuk")


def test_remediation_and_location():
    t = md()
    assert "`src/app.py:12`" in t and "Duzeltme onerisi" in t and "Anahtari dondurun." in t
    assert "CWE-798" in t


def test_empty_clean():
    t = md(ScanResult([]))
    assert "100/100" in t and "Bulgu yok" in t


def test_registered_via_cli_name():
    from kalkan.reporters import list_reporters
    assert {"markdown", "html", "sarif"} <= set(list_reporters())
