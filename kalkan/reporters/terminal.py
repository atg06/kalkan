"""Renkli terminal raporlayici (OZ-011): dosyaya gore gruplu bulgular + ozet tablo."""
from __future__ import annotations

import click

from kalkan.models import ScanResult, Severity
from kalkan.reporters import ReportOptions, register_reporter

_STYLE = {
    Severity.CRITICAL: dict(fg="white", bg="red", bold=True),
    Severity.HIGH: dict(fg="red", bold=True),
    Severity.MEDIUM: dict(fg="yellow", bold=True),
    Severity.LOW: dict(fg="cyan"),
    Severity.INFO: dict(fg="blue"),
}


def _s(opt: ReportOptions, text: str, **style) -> str:
    return click.style(text, **style) if opt.color else text


@register_reporter("terminal")
def render(result: ScanResult, options: ReportOptions) -> str:
    out: list[str] = []
    w = out.append
    w(_s(options, f"KALKAN {options.tool_version}".strip(), bold=True, fg="cyan")
      + _s(options, "  guvenlik tarayicisi", dim=True))
    w("")
    current = None
    for f in result.findings:
        if f.file != current:
            current = f.file
            w(_s(options, current, bold=True, underline=True))
        badge = _s(options, f" {f.severity.label.upper():<8}", **_STYLE[f.severity])
        w(f"  {badge} {_s(options, f.rule_id, bold=True)}  {f.title}")
        w(_s(options, f"           {f.file}:{f.line}:{f.column}", dim=True))
        if f.snippet:
            w(f"           {_s(options, '|', dim=True)} {f.snippet}")
        if f.remediation:
            w("           " + _s(options, "Cozum: ", fg="green") + f.remediation.splitlines()[0])
    if result.findings:
        w("")

    counts = result.counts_by_severity()
    w(_s(options, "Ozet", bold=True))
    w("+----------+-------+")
    w("| Siddet   | Adet  |")
    w("+----------+-------+")
    for sev in sorted(Severity, reverse=True):
        n = counts[sev.label]
        cell = f"{sev.label.upper():<8}"
        cell = _s(options, cell, **_STYLE[sev]) if n else _s(options, cell, dim=True)
        w(f"| {cell} | {n:>5} |")
    w("+----------+-------+")
    w(f"| {'TOPLAM':<8} | {len(result.findings):>5} |")
    w("+----------+-------+")
    st = result.stats
    w(_s(options,
         f"{st.files_scanned} dosya tarandi, {st.files_skipped} atlandi, {st.rules_loaded} kural, "
         f"{st.findings_suppressed} bastirildi, {st.duration:.2f}s", dim=True))
    if st.baseline_suppressed > 0:
        w(_s(options, f"{st.baseline_suppressed} bulgu baseline ile bastirildi.", dim=True))
    for e in st.errors[:10]:
        w(_s(options, f"uyari: {e}", fg="yellow"))
    if not result.findings:
        w(_s(options, "Bulgu yok.", fg="green", bold=True))
    return "\n".join(out) + "\n"
