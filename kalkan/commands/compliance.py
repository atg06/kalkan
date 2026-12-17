"""v0.2: `kalkan compliance PATH` - map findings to OWASP / CWE Top 25 / CIS / PCI-DSS controls."""
from __future__ import annotations

import sys

import click

from kalkan.cli import SEV_CHOICE, _fail_rule_error, _load_cfg, main
from kalkan.compliance import FRAMEWORKS, RENDERERS, build_report
from kalkan.config import select_rules
from kalkan.engine.loader import load_rules
from kalkan.engine.rule import KuralHatasi
from kalkan.engine.scanner import scan_path
from kalkan.models import Severity


@main.command("compliance")
@click.argument("path", type=click.Path(exists=True))
@click.option("--framework", "frameworks", multiple=True, type=click.Choice(list(FRAMEWORKS)),
              help="Yalnizca bu cerceve (birden cok kez; varsayilan: hepsi).")
@click.option("--format", "-f", "fmt", type=click.Choice(sorted(RENDERERS)), default="terminal",
              show_default=True)
@click.option("--output", "-o", type=click.Path(dir_okay=False))
@click.option("--severity", "min_sev", type=SEV_CHOICE, default="info", show_default=True)
@click.option("--rules-dir", "rules_dirs", multiple=True, type=click.Path(exists=True, file_okay=False))
@click.option("--config", "config_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--exclude", "excludes", multiple=True)
@click.option("--no-gitignore", is_flag=True)
def compliance_cmd(path, frameworks, fmt, output, min_sev, rules_dirs, config_file, excludes,
                   no_gitignore) -> None:
    """PATH'i tarar ve bulgulari uyumluluk kontrollerine esler (gosterge niteligindedir)."""
    cfg = _load_cfg(path, config_file)
    exclude, disabled = list(excludes), []
    if cfg:
        if not rules_dirs and cfg.rules_dirs:
            rules_dirs = tuple(cfg.rules_dirs)
        exclude, disabled = cfg.exclude + exclude, cfg.disable_rules
    try:
        rules = load_rules(rules_dirs, builtin=True)
    except KuralHatasi as e:
        _fail_rule_error(e)
    rules = select_rules(rules, disabled, ())
    result = scan_path(path, rules, extra_ignore=exclude, use_gitignore=not no_gitignore)
    result = result.filtered(Severity.parse(min_sev))
    text = RENDERERS[fmt](build_report(result.findings, frameworks or None))
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text)
        click.echo(f"rapor yazildi: {output}", err=True)
    else:
        click.echo(text, nl=not text.endswith("\n"))
    sys.exit(0)
