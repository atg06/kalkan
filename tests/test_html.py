"""HTML raporlayici testleri (OZ-009): XSS kacisi, filtre ogeleri, dis kaynak yok."""
import re

from kalkan.models import Finding, ScanResult
from kalkan.reporters import ReportOptions, get_reporter
from tests._sample import sample_result


def html(res=None):
    return get_reporter("html")(res or sample_result(), ReportOptions(tool_version="0.1.0", root="/proj"))


def test_xss_escaped_everywhere():
    evil = "<script>alert(1)</script>"
    f = Finding("X-EVIL-001", evil, "high", "cat<b>", "a/<img src=x onerror=1>.py", 1,
                snippet=f"x = '{evil}'", match="m", description=evil, remediation=evil,
                references=[evil], tags=[evil])
    out = html(ScanResult([f], root=evil))
    assert evil not in out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in out
    assert "<img src=x" not in out
    # tek gercek script blogu: raporun kendi JS'i
    assert out.count("<script>") == 1


def test_filter_elements_present():
    out = html()
    for needle in ('id="q"', 'id="fs"', 'id="fc"', 'data-k="sev"', 'data-k="file"', "tbody class=\"f\"", "class=\"detail\"", "@media print"):
        assert needle in out
    assert "Güvenlik Raporu" in out and "Düzeltme önerisi" in out and 'lang="tr"' in out


def test_score_ring_and_bars():
    out = html()
    assert "<svg" in out and "stroke-dasharray" in out and "Not " in out and "s-critical" in out


def test_no_external_resources():
    out = html()
    assert not re.search(r'(src|href)\s*=\s*["\']?(https?:)?//', out)
    assert "url(http" not in out and "@import" not in out
    assert "<link" not in out
    # referanslar yalnizca duz metin
    assert "<a href" not in out


def test_empty_report():
    out = html(ScanResult([]))
    assert "Bulgu yok" in out and ">100<" in out
