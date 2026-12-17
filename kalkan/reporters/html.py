"""Tek dosyalik HTML raporlayici (Jinja2, dis kaynak yok). (OZ-009, OZ-012)"""
from __future__ import annotations

import math
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from kalkan.models import ScanResult, Severity
from kalkan.reporters import ReportOptions, register_reporter
from kalkan.score import compute_score

TEMPLATE_DIR = Path(__file__).parent / "templates"
SEV_TR = {"critical": "Kritik", "high": "Yüksek", "medium": "Orta", "low": "Düşük", "info": "Bilgi"}
RING_COLORS = {"A": "#4ade80", "B": "#a3e635", "C": "#ffd166", "D": "#ff8a3d", "F": "#ff4d6d"}


@register_reporter("html")
def render(result: ScanResult, options: ReportOptions) -> str:
    env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)),
                      autoescape=select_autoescape(["html", "j2"], default=True))
    sc = compute_score(result.findings)
    findings = sorted(result.findings, key=lambda f: (-f.severity, f.file, f.line, f.rule_id))
    r = 95
    circ = 2 * math.pi * r
    biggest = max(sc.by_severity.values(), default=0) or 1
    order = [s.label for s in sorted(Severity, reverse=True)]
    return env.get_template("report.html.j2").render(
        sc=sc, findings=findings, stats=result.stats, total=len(findings),
        version=options.tool_version, root=result.root or options.root,
        r=r, circ=f"{circ:.2f}", dash=f"{circ * sc.score / 100:.2f}",
        ring_color=RING_COLORS[sc.grade],
        sev_labels=[(s, SEV_TR[s]) for s in order], sev_tr=SEV_TR,
        bar_pct={s: round(100 * sc.by_severity[s] / biggest) for s in order},
    )
