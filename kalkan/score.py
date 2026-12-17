"""Guvenlik skoru: 0-100 skor, A-F notu, kategori dagilimi, en riskli dosyalar. (OZ-012)

Deterministik: ayni bulgu kumesi her zaman ayni sonucu verir. Formul azalan getirilidir:
skor = round(100 * exp(-toplam_agirlik / 50)). Agirliklar: critical 25, high 10, medium 4, low 1, info 0.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Iterable

from kalkan.models import Finding, Severity

WEIGHTS: dict[str, int] = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
DECAY = 50.0
GRADES = ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F"))


def grade_for(score: int) -> str:
    for threshold, letter in GRADES:
        if score >= threshold:
            return letter
    return "F"


def weight_of(finding: Finding) -> int:
    return WEIGHTS[Severity.parse(finding.severity).label]


@dataclass
class ScoreReport:
    score: int
    grade: str
    total_weight: int
    by_severity: dict[str, int] = field(default_factory=dict)
    by_category: dict[str, dict[str, int]] = field(default_factory=dict)
    risky_files: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "grade": self.grade,
            "total_weight": self.total_weight,
            "by_severity": self.by_severity,
            "by_category": self.by_category,
            "risky_files": self.risky_files,
        }


def compute_score(findings: Iterable[Finding], top_files: int = 10) -> ScoreReport:
    findings = list(findings)
    total = sum(weight_of(f) for f in findings)
    score = max(0, min(100, round(100 * math.exp(-total / DECAY))))
    # Bulgu varken 100 gosterme: en az bir agirlikli bulgu skoru 99'a sinirlar.
    if total > 0 and score == 100:
        score = 99
    by_sev = {s.label: 0 for s in reversed(list(Severity))}
    by_cat: dict[str, dict[str, int]] = {}
    files: dict[str, dict] = {}
    for f in findings:
        sev = f.severity.label
        by_sev[sev] += 1
        cat = by_cat.setdefault(f.category, {"count": 0, "weight": 0})
        cat["count"] += 1
        cat["weight"] += weight_of(f)
        fe = files.setdefault(f.file, {"file": f.file, "weight": 0, "count": 0, "max_severity": "info"})
        fe["weight"] += weight_of(f)
        fe["count"] += 1
        if f.severity > Severity.parse(fe["max_severity"]):
            fe["max_severity"] = sev
    by_cat = dict(sorted(by_cat.items()))
    risky = sorted(files.values(), key=lambda e: (-e["weight"], -e["count"], e["file"]))[:top_files]
    return ScoreReport(score, grade_for(score), total, by_sev, by_cat, risky)
