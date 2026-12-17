"""v0.2: `kalkan fix PATH [--apply]` - show a diff of safe automatic fixes; write only with --apply."""
from __future__ import annotations

import sys

import click

from kalkan.cli import _fail_rule_error, _load_cfg, main
from kalkan.config import select_rules
from kalkan.engine.loader import load_rules
from kalkan.engine.rule import KuralHatasi
from kalkan.fixes import apply_fixes, fixable_rule_ids, plan_fixes


@main.command("fix")
@click.argument("path", type=click.Path(exists=True))
@click.option("--apply", "do_apply", is_flag=True,
              help="Duzeltmeleri dosyalara yaz (varsayilan: yalnizca diff goster).")
@click.option("--rule", "only", multiple=True, help="Yalnizca bu kural kimliklerini duzelt (birden cok kez).")
@click.option("--list", "list_rules", is_flag=True, help="Otomatik duzeltilebilen kurallari listele ve cik.")
@click.option("--rules-dir", "rules_dirs", multiple=True, type=click.Path(exists=True, file_okay=False))
@click.option("--config", "config_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--exclude", "excludes", multiple=True)
@click.option("--no-gitignore", is_flag=True)
@click.option("--quiet", "-q", is_flag=True)
def fix_cmd(path, do_apply, only, list_rules, rules_dirs, config_file, excludes, no_gitignore, quiet) -> None:
    """PATH icin guvenli otomatik duzeltmeleri hesaplar; --apply olmadan hicbir dosyaya yazmaz."""
    if list_rules:
        for rid in fixable_rule_ids():
            click.echo(rid)
        return
    unknown = [r for r in only if r not in fixable_rule_ids()]
    if unknown:
        click.echo(f"duzeltilemeyen kural: {', '.join(unknown)}", err=True)
        sys.exit(2)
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
    report = plan_fixes(path, rules, only=only, extra_ignore=exclude, use_gitignore=not no_gitignore)
    changed = [f for f in report.files if f.changed]
    for ff in changed:
        click.echo(ff.diff(), nl=False)
    for ff in report.files:
        for s in ff.skipped:
            click.echo(f"atlandi: {ff.relpath}: {s}", err=True)
    if do_apply:
        apply_fixes(path, report)
    for e in report.errors:
        click.echo(f"uyari: {e}", err=True)
    if not quiet:
        if do_apply:
            click.echo(f"{len(report.written)} dosya duzeltildi ({report.total_fixes} degisiklik).", err=True)
        else:
            click.echo(f"{len(changed)} dosyada {report.total_fixes} degisiklik onerildi. "
                       f"Yazmak icin --apply ekleyin.", err=True)
    sys.exit(2 if do_apply and report.errors else 0)
