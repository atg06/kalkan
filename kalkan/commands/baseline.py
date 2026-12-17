"""OZ-010: `kalkan baseline PATH --output .kalkan-baseline.json` — mevcut bulgulari kabul edilmis olarak kaydeder."""
from __future__ import annotations

import sys

import click

from kalkan.baseline import DEFAULT_NAME, write_baseline
from kalkan.cli import _load_cfg, _fail_rule_error, main
from kalkan.config import select_rules
from kalkan.engine.loader import load_rules
from kalkan.engine.rule import KuralHatasi
from kalkan.engine.scanner import scan_path
from kalkan.walker import DEFAULT_MAX_FILE_SIZE


@main.command("baseline")
@click.argument("path", type=click.Path(exists=True))
@click.option("--output", "-o", type=click.Path(dir_okay=False), default=DEFAULT_NAME, show_default=True)
@click.option("--rules-dir", "rules_dirs", multiple=True, type=click.Path(exists=True, file_okay=False))
@click.option("--only-category", "categories", multiple=True)
@click.option("--no-builtin", is_flag=True)
@click.option("--jobs", "-j", type=int, default=1, show_default=True)
@click.option("--include-fixtures", is_flag=True)
@click.option("--no-gitignore", is_flag=True)
@click.option("--max-file-size", type=int, default=DEFAULT_MAX_FILE_SIZE)
@click.option("--config", "config_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--exclude", "excludes", multiple=True)
@click.option("--disable-rule", "disabled", multiple=True)
@click.option("--enable-only", "enable_only", multiple=True)
@click.option("--quiet", "-q", is_flag=True)
def baseline_cmd(path, output, rules_dirs, categories, no_builtin, jobs, include_fixtures, no_gitignore,
                 max_file_size, config_file, excludes, disabled, enable_only, quiet) -> None:
    """PATH'i tarar ve bulgularin parmak izlerini baseline dosyasina yazar (sirlar saklanmaz)."""
    cfg = _load_cfg(path, config_file)
    exclude, dis = list(excludes), list(disabled)
    if cfg:
        if not rules_dirs and cfg.rules_dirs:
            rules_dirs = tuple(cfg.rules_dirs)
        exclude, dis = cfg.exclude + exclude, cfg.disable_rules + dis
    try:
        rules = load_rules(rules_dirs, builtin=not no_builtin, categories=categories or None)
    except KuralHatasi as e:
        _fail_rule_error(e)
    rules = select_rules(rules, dis, enable_only)
    result = scan_path(path, rules, jobs=jobs, max_file_size=max_file_size, include_fixtures=include_fixtures,
                       use_gitignore=not no_gitignore, extra_ignore=exclude)
    n = write_baseline(output, result.findings)
    if not quiet:
        click.echo(f"baseline yazildi: {output} ({n} bulgu)", err=True)
    sys.exit(0)
