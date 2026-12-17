"""SARIF 2.1.0 raporlayici - GitHub code scanning uyumlu. (OZ-009)"""
from __future__ import annotations

import json
import re

from kalkan.models import Finding, ScanResult, Severity
from kalkan.reporters import ReportOptions, register_reporter

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/atg06/kalkan"
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _rule_name(title: str, rule_id: str) -> str:
    words = re.findall(r"[0-9A-Za-z]+", title or rule_id)
    return "".join(w[:1].upper() + w[1:] for w in words) or rule_id


def _help_md(f: Finding) -> str:
    parts = [f"**{f.title}**", "", f.description or ""]
    if f.remediation:
        parts += ["", "### Duzeltme", f.remediation]
    if f.references:
        parts += ["", "### Referanslar"] + [f"- {r}" for r in f.references]
    return "\n".join(parts).strip()


def _rule_entry(f: Finding) -> dict:
    sev = f.severity.label
    tags = ["security", f.category, *f.tags, *f.cwe]
    seen: list[str] = []
    for t in tags:
        if t and t not in seen:
            seen.append(t)
    desc = f.description or f.title
    help_text = (f.remediation or desc)
    entry = {
        "id": f.rule_id,
        "name": _rule_name(f.title, f.rule_id),
        "shortDescription": {"text": f.title or f.rule_id},
        "fullDescription": {"text": desc},
        "help": {"text": help_text, "markdown": _help_md(f)},
        "properties": {"tags": seen, "security-severity": SECURITY_SEVERITY[sev], "precision": "high"},
        "defaultConfiguration": {"level": LEVEL[sev]},
    }
    if f.references:
        entry["helpUri"] = f.references[0]
    return entry


@register_reporter("sarif")
def render(result: ScanResult, options: ReportOptions) -> str:
    rules: list[dict] = []
    index: dict[str, int] = {}
    for f in sorted(result.findings, key=lambda x: x.sort_key):
        if f.rule_id not in index:
            index[f.rule_id] = len(rules)
            rules.append(_rule_entry(f))
    results = []
    for f in sorted(result.findings, key=lambda x: x.sort_key):
        sev = f.severity.label
        region = {"startLine": max(1, f.line), "startColumn": max(1, f.column)}
        if f.end_line and f.end_line >= f.line:
            region["endLine"] = f.end_line
        if f.snippet:
            region["snippet"] = {"text": f.snippet}
        results.append({
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": LEVEL[sev],
            "message": {"text": f.title + (f": {f.description}" if f.description else "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file.replace("\\", "/").lstrip("/"), "uriBaseId": "%SRCROOT%"},
                "region": region,
            }}],
            "partialFingerprints": {"kalkanFingerprint/v1": f.fingerprint},
            "properties": {"security-severity": SECURITY_SEVERITY[sev], "category": f.category},
        })
    doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "KALKAN",
                "version": options.tool_version or "0.0.0",
                "informationUri": INFO_URI,
                "rules": rules,
            }},
            "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "Tarama koku"}}},
            "results": results,
            "columnKind": "utf16CodeUnits",
        }],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"
