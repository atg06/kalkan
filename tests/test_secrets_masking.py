"""OZ-004: secret modulu - maskeleme, meta veri kalitesi ve yanlis pozitif guvencesi.

Her pozitif fixture'daki HAM sir, hicbir raporlayici ciktisinda (json/sarif/markdown/html/terminal)
ve Finding alanlarinda tam olarak gorunmemeli.
"""
from __future__ import annotations

import json

import pytest

from kalkan.engine.context import FileContext
from kalkan.engine.loader import load_rules
from kalkan.engine.matcher import evaluate_rule
from kalkan.engine.ruletest import _fixture_files, find_tests_dir
from kalkan.engine.scanner import scan_file
from kalkan.models import ScanResult, ScanStats
from kalkan.reporters import ReportOptions, get_reporter

SECRET_RULES = [r for r in load_rules() if r.category == "secrets"]
IDS = [r.id for r in SECRET_RULES]


def _pos_files(rule):
    tdir = find_tests_dir(rule)
    assert tdir is not None, rule.id
    for entry in sorted(tdir.iterdir()):
        if not entry.name.startswith("pos"):
            continue
        yield from _fixture_files(entry)


def test_secret_rule_count():
    assert len(SECRET_RULES) >= 35


@pytest.mark.parametrize("rule", SECRET_RULES, ids=IDS)
def test_secret_rule_metadata(rule):
    assert rule.id.startswith("SEC-")
    assert rule.mask is True, f"{rule.id}: mask: true zorunlu"
    assert "CWE-798" in rule.cwe
    assert rule.severity.name.lower() in {"medium", "high", "critical"}
    assert rule.references, f"{rule.id}: references zorunlu"
    assert len(rule.remediation) > 60
    assert any(ch in rule.remediation for ch in "çğıöşüÇĞİÖŞÜ"), f"{rule.id}: remediation Turkce olmali"


@pytest.mark.parametrize("rule", SECRET_RULES, ids=IDS)
def test_raw_secret_never_in_output(rule):
    seen = 0
    for path, rel in _pos_files(rule):
        ctx = FileContext.from_path(path, rel)
        raw_hits = [h.match for h in evaluate_rule(rule, ctx)]
        outcome = scan_file(path, rel, [rule])
        for raw in raw_hits:
            assert len(raw) >= 8
        findings = [f for f in outcome.findings if f.rule_id == rule.id]
        assert len(findings) == len(raw_hits)
        for f in findings:
            blob = json.dumps(f.to_dict(), ensure_ascii=False, default=str)
            for raw in raw_hits:
                assert raw not in blob, f"{rule.id}: ham sir Finding icinde gorunuyor"
                assert raw not in f.snippet and raw not in f.match
            assert f.match.endswith("***")
            assert "***" in f.snippet
            assert len(f.match) <= 8
        # raporlayicilar
        res = ScanResult(findings=findings, stats=ScanStats(), root="/tmp")
        for fmt in ("json", "sarif", "markdown", "html", "terminal"):
            try:
                out = get_reporter(fmt)(res, ReportOptions(root="/tmp", tool_version="test"))
            except KeyError:
                continue
            for raw in raw_hits:
                assert raw not in out, f"{rule.id}: ham sir {fmt} ciktisinda"
        seen += len(findings)
    assert seen >= 1


def test_fingerprint_stable_and_not_secret():
    rule = next(r for r in SECRET_RULES if r.id == "SEC-AWS-001")
    path, rel = next(_pos_files(rule))
    a = scan_file(path, rel, [rule]).findings[0]
    b = scan_file(path, rel, [rule]).findings[0]
    assert a.fingerprint == b.fingerprint and len(a.fingerprint) >= 32
    raw = evaluate_rule(rule, FileContext.from_path(path, rel))[0].match
    assert raw not in a.fingerprint
