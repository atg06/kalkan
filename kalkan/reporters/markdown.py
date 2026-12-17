"""Markdown raporlayici. (OZ-009, OZ-012)"""
from __future__ import annotations

from kalkan.models import ScanResult, Severity
from kalkan.reporters import ReportOptions, register_reporter
from kalkan.score import compute_score

SEV_TR = {"critical": "Kritik", "high": "Yuksek", "medium": "Orta", "low": "Dusuk", "info": "Bilgi"}


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


@register_reporter("markdown")
def render(result: ScanResult, options: ReportOptions) -> str:
    sc = compute_score(result.findings)
    out = ["# KALKAN Guvenlik Raporu", ""]
    out.append(f"**Skor:** {sc.score}/100 | **Not:** {sc.grade} | **Toplam bulgu:** {len(result.findings)}")
    out.append("")
    out.append(f"Tarama koku: `{result.root or options.root}` | Taranan dosya: {result.stats.files_scanned} | "
               f"Kural: {result.stats.rules_loaded} | Surum: {options.tool_version or '-'}")
    out += ["", "## Ozet", "", "| Siddet | Adet |", "|---|---|"]
    for sev, n in sc.by_severity.items():
        out.append(f"| {SEV_TR[sev]} | {n} |")
    if sc.by_category:
        out += ["", "## Kategoriler", "", "| Kategori | Bulgu | Agirlik |", "|---|---|---|"]
        for cat, d in sc.by_category.items():
            out.append(f"| {_cell(cat)} | {d['count']} | {d['weight']} |")
    if sc.risky_files:
        out += ["", "## En riskli dosyalar", "", "| Dosya | Bulgu | Agirlik |", "|---|---|---|"]
        for e in sc.risky_files:
            out.append(f"| `{_cell(e['file'])}` | {e['count']} | {e['weight']} |")
    out += ["", "## Bulgular"]
    if not result.findings:
        out += ["", "Bulgu yok. Temiz."]
    for sev in sorted(Severity, reverse=True):
        group = [f for f in result.findings if f.severity == sev]
        if not group:
            continue
        out += ["", f"### {SEV_TR[sev.label]} ({len(group)})"]
        for f in group:
            out += ["", f"#### `{f.rule_id}` {f.title}", "",
                    f"- Konum: `{f.file}:{f.line}`", f"- Kategori: {f.category}"]
            if f.cwe:
                out.append(f"- CWE: {', '.join(f.cwe)}")
            if f.description:
                out += ["", f.description]
            if f.snippet:
                out += ["", "```", f.snippet.replace("```", "'''"), "```"]
            if f.remediation:
                out += ["", f"**Duzeltme onerisi:** {f.remediation}"]
            if f.references:
                out += ["", "Referanslar:"] + [f"- {r}" for r in f.references]
    out += ["", "## Duzeltme onerileri (ozet)", ""]
    seen = {}
    for f in sorted(result.findings, key=lambda x: (-x.severity, x.rule_id)):
        if f.remediation and f.rule_id not in seen:
            seen[f.rule_id] = f.remediation
    out += [f"- `{rid}`: {rem}" for rid, rem in seen.items()] or ["- Oneri yok."]
    return "\n".join(out) + "\n"
