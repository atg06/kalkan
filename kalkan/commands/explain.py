"""OZ-011: `kalkan explain RULE-ID` — kural aciklamasi, duzeltme, referanslar ve (maskeli) ornek pozitif fixture."""
from __future__ import annotations

import sys
from pathlib import Path

import click

from kalkan.cli import _fail_rule_error, main
from kalkan.engine.context import FileContext
from kalkan.engine.loader import load_rules
from kalkan.engine.matcher import evaluate_rule, mask_value
from kalkan.engine.rule import KuralHatasi
from kalkan.engine.ruletest import _fixture_files, find_tests_dir

MAX_LINES = 40


def masked_text(rule, text: str, relpath: str) -> str:
    """Kural eslesmelerini (ham sirlari) maskeler; secrets kategorisi / mask:true kurallarda uygulanir."""
    if not (rule.mask or rule.category == "secrets"):
        return text
    try:
        hits = evaluate_rule(rule, FileContext(relpath, text))
    except Exception:
        hits = []
    for raw in sorted({h.match for h in hits if h.match}, key=len, reverse=True):
        text = text.replace(raw, mask_value(raw))
    return text


def positive_example(rule) -> list[tuple[str, str]]:
    tdir = find_tests_dir(rule)
    if tdir is None:
        return []
    for entry in sorted(tdir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("pos"):
            out = []
            for path, rel in _fixture_files(entry):
                try:
                    out.append((rel, masked_text(rule, Path(path).read_text(encoding="utf-8", errors="replace"), rel)))
                except OSError:
                    continue
            return out
    return []


@main.command("explain")
@click.argument("rule_id")
@click.option("--rules-dir", "rules_dirs", multiple=True, type=click.Path(exists=True, file_okay=False))
@click.option("--no-builtin", is_flag=True)
def explain_cmd(rule_id, rules_dirs, no_builtin) -> None:
    """RULE-ID kuralini aciklar."""
    try:
        rules = load_rules(rules_dirs, builtin=not no_builtin)
    except KuralHatasi as e:
        _fail_rule_error(e)
    rule = next((r for r in rules if r.id.upper() == rule_id.strip().upper()), None)
    if rule is None:
        click.echo(f"kural bulunamadi: {rule_id} ('kalkan rules list' ile bakin)", err=True)
        sys.exit(2)
    click.echo(f"{rule.id} - {rule.name}")
    click.echo(f"Siddet:    {rule.severity.label}")
    click.echo(f"Kategori:  {rule.category}")
    if rule.tags:
        click.echo(f"Etiketler: {', '.join(rule.tags)}")
    if rule.cwe:
        click.echo(f"CWE:       {', '.join(rule.cwe)}")
    click.echo(f"\nAciklama:\n  {rule.description.strip() or '-'}")
    click.echo(f"\nDuzeltme:\n  {rule.remediation.strip() or '-'}")
    if rule.references:
        click.echo("\nReferanslar:")
        for ref in rule.references:
            click.echo(f"  - {ref}")
    ex = positive_example(rule)
    if ex:
        click.echo("\nOrnek (pozitif fixture, sirlar maskeli):")
        for rel, text in ex:
            lines = text.splitlines()
            click.echo(f"  --- {rel}")
            for ln in lines[:MAX_LINES]:
                click.echo(f"  | {ln}")
            if len(lines) > MAX_LINES:
                click.echo(f"  | ... ({len(lines) - MAX_LINES} satir daha)")
