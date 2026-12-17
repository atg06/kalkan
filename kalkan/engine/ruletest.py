"""Kural test sistemi (OZ-003).

Duzen:  <kategori>/tests/<RULE-ID>/pos*  ->  kural >=1 bulgu vermeli
                                     neg*  ->  kural 0 bulgu vermeli
`pos*`/`neg*` bir DOSYA ya da bir DIZIN olabilir. Dizin formu gercekci dosya adi gerektiren
kurallar icindir (ornegin pos1/Dockerfile): dizin icindeki goreli yol relpath olur.
Yalnizca test edilen kural calistirilir.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from kalkan.engine.rule import Rule
from kalkan.engine.scanner import scan_file
from kalkan.materialize import materialize_file


@dataclass
class FixtureResult:
    name: str
    expected: str  # "pos" | "neg"
    findings: int
    ok: bool


@dataclass
class RuleTestResult:
    rule_id: str
    tests_dir: str | None
    fixtures: list[FixtureResult] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems and all(f.ok for f in self.fixtures)

    @property
    def n_pos(self) -> int:
        return sum(f.expected == "pos" for f in self.fixtures)

    @property
    def n_neg(self) -> int:
        return sum(f.expected == "neg" for f in self.fixtures)


def find_tests_dir(rule: Rule) -> Path | None:
    """Kural dosyasindan yukari dogru `tests/<ID>` arar (en fazla 3 seviye)."""
    d = Path(rule.source).resolve().parent
    for _ in range(4):
        cand = d / "tests" / rule.id
        if cand.is_dir():
            return cand
        d = d.parent
    return None


def _fixture_files(entry: Path) -> list[tuple[str, str]]:
    """[(mutlak_yol, relpath)]"""
    if entry.is_file():
        return [(materialize_file(entry, entry.name), entry.name)]
    out = []
    for dp, dn, fn in os.walk(entry):
        dn.sort()
        for f in sorted(fn):
            p = Path(dp) / f
            rel = p.relative_to(entry).as_posix()
            out.append((materialize_file(p, rel), rel))
    return out


def test_rule(rule: Rule) -> RuleTestResult:
    tdir = find_tests_dir(rule)
    res = RuleTestResult(rule.id, str(tdir) if tdir else None)
    if tdir is None:
        res.problems.append(f"test dizini yok (beklenen: tests/{rule.id}/)")
        return res
    for entry in sorted(tdir.iterdir(), key=lambda p: p.name):
        kind = "pos" if entry.name.startswith("pos") else "neg" if entry.name.startswith("neg") else None
        if kind is None:
            continue
        n = 0
        for path, rel in _fixture_files(entry):
            n += sum(1 for f in scan_file(path, rel, [rule]).findings if f.rule_id == rule.id)
        ok = n >= 1 if kind == "pos" else n == 0
        res.fixtures.append(FixtureResult(entry.name, kind, n, ok))
    if res.n_pos == 0:
        res.problems.append("pozitif fixture (pos*) yok")
    if res.n_neg == 0:
        res.problems.append("negatif fixture (neg*) yok")
    return res


def test_rules(rules: Iterable[Rule]) -> list[RuleTestResult]:
    return [test_rule(r) for r in sorted(rules, key=lambda r: r.id)]


test_rule.__test__ = False  # pytest bunu test sanmasin
test_rules.__test__ = False
