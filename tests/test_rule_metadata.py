"""G-09: her yerlesik kuralin meta verisi eksiksiz olmali (kural kalitesi denetimi)."""
import re

import pytest

from kalkan.engine.loader import load_rules

RULES = load_rules()
URL = re.compile(r"^https?://\S+$")
CWE = re.compile(r"^CWE-\d+$")


def test_kural_sayisi_alt_sinir():
    assert len(RULES) >= 140
    by = {}
    for r in RULES:
        by[r.category] = by.get(r.category, 0) + 1
    assert by["secrets"] >= 30 and by["iac"] >= 30 and by["config"] >= 15


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_meta_dolu(rule):
    assert rule.name.strip() and len(rule.name) <= 120
    assert rule.severity is not None
    assert len(rule.description) >= 20, "description eksik/kisa"
    assert len(rule.remediation) >= 15, "remediation eksik/kisa"
    assert rule.references, "references bos"
    assert all(URL.match(u) for u in rule.references), rule.references
    assert rule.cwe, "cwe bos"
    assert all(CWE.match(c) for c in rule.cwe), rule.cwe
    assert rule.tags, "tags bos"
    assert rule.category in {"secrets", "iac", "deps", "config", "demo"}


def test_kimlikler_benzersiz_ve_kategori_oneki_tutarli():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))
    prefix = {"secrets": "SEC-", "iac": "IAC-", "deps": "DEP-", "config": "CFG-", "demo": "DEMO-"}
    for r in RULES:
        assert r.id.startswith(prefix[r.category]), r.id
