"""v0.2: `kalkan watch` (re-scan on change, mtime polling) and `kalkan hook` (pre-commit entry point)."""
from __future__ import annotations

import os
import sys
import time
from typing import Callable

import click

from kalkan.cli import SEV_CHOICE, _fail_rule_error, _load_cfg, main
from kalkan.config import select_rules
from kalkan.engine.loader import load_rules
from kalkan.engine.rule import KuralHatasi
from kalkan.engine.scanner import scan_file, scan_path
from kalkan.models import Severity
from kalkan.walker import DEFAULT_EXCLUDE_DIRS


def snapshot(root: str) -> dict[str, tuple[int, int]]:
    """relpath -> (mtime_ns, size) for regular files, pruning the default excluded dirs. No symlink following."""
    out: dict[str, tuple[int, int]] = {}
    for dp, dn, fn in os.walk(root, followlinks=False):
        dn[:] = [d for d in dn if d not in DEFAULT_EXCLUDE_DIRS and not os.path.islink(os.path.join(dp, d))]
        for f in fn:
            p = os.path.join(dp, f)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if os.path.islink(p):
                continue
            out[os.path.relpath(p, root).replace(os.sep, "/")] = (st.st_mtime_ns, st.st_size)
    return out


def watch_loop(root: str, rules, *, interval: float = 1.0, max_cycles: int | None = None,
               on_result: Callable[[object, set, set], None] | None = None,
               sleep: Callable[[float], None] = time.sleep, scan_kwargs: dict | None = None) -> int:
    """Scan once, then re-scan whenever the file snapshot changes. Returns the number of scans run.

    on_result(result, new_fingerprints, fixed_fingerprints) is called after each scan.
    """
    kw = scan_kwargs or {}
    prev_snap = snapshot(root)
    prev_fps: set[str] | None = None
    scans = 0
    cycle = 0
    changed = True
    while True:
        if changed:
            result = scan_path(root, rules, **kw)
            scans += 1
            fps = {f.fingerprint for f in result.findings}
            new = fps - prev_fps if prev_fps is not None else set()
            fixed = prev_fps - fps if prev_fps is not None else set()
            prev_fps = fps
            if on_result:
                on_result(result, new, fixed)
        cycle += 1
        if max_cycles is not None and cycle >= max_cycles:
            return scans
        sleep(interval)
        snap = snapshot(root)
        changed = snap != prev_snap
        prev_snap = snap


def _rules_for(path, rules_dirs, config_file):
    cfg = _load_cfg(path, config_file)
    disabled = []
    if cfg:
        if not rules_dirs and cfg.rules_dirs:
            rules_dirs = tuple(cfg.rules_dirs)
        disabled = cfg.disable_rules
    try:
        rules = load_rules(rules_dirs, builtin=True)
    except KuralHatasi as e:
        _fail_rule_error(e)
    return select_rules(rules, disabled, ())


@main.command("watch")
@click.argument("path", type=click.Path(exists=True, file_okay=False))
@click.option("--interval", type=click.FloatRange(0.2, 3600), default=1.0, show_default=True, help="Saniye.")
@click.option("--max-cycles", type=int, default=None, hidden=True)
@click.option("--rules-dir", "rules_dirs", multiple=True, type=click.Path(exists=True, file_okay=False))
@click.option("--config", "config_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--severity", "min_sev", type=SEV_CHOICE, default="info", show_default=True)
def watch_cmd(path, interval, max_cycles, rules_dirs, config_file, min_sev) -> None:
    """PATH'i izler; dosya degisince yeniden tarar ve yeni/duzelen bulgulari yazar."""
    rules = _rules_for(path, rules_dirs, config_file)
    floor = Severity.parse(min_sev)

    def show(result, new, fixed):
        shown = [f for f in result.findings if f.severity >= floor]
        click.echo(f"[{time.strftime('%H:%M:%S')}] {len(shown)} bulgu, {len(new)} yeni, {len(fixed)} duzelen")
        for f in shown:
            if f.fingerprint in new:
                click.echo(f"  + {f.severity.label:<8} {f.rule_id:<16} {f.file}:{f.line}")

    click.echo(f"izleniyor: {path} (durdurmak icin Ctrl+C)", err=True)
    try:
        watch_loop(path, rules, interval=interval, max_cycles=max_cycles, on_result=show)
    except KeyboardInterrupt:
        pass


@main.command("hook")
@click.argument("files", nargs=-1, type=click.Path())
@click.option("--fail-on", type=SEV_CHOICE, default="high", show_default=True)
@click.option("--rules-dir", "rules_dirs", multiple=True, type=click.Path(exists=True, file_okay=False))
@click.option("--config", "config_file", type=click.Path(exists=True, dir_okay=False))
def hook_cmd(files, fail_on, rules_dirs, config_file) -> None:
    """pre-commit girisi: yalnizca verilen dosyalari tarar; esik ustu bulgu varsa cikis kodu 1."""
    rules = _rules_for(os.getcwd(), rules_dirs, config_file)
    limit = Severity.parse(fail_on)
    bad = 0
    for fp in files:
        if not os.path.isfile(fp) or os.path.islink(fp):
            continue
        out = scan_file(fp, fp.replace(os.sep, "/"), rules)
        for f in out.findings:
            click.echo(f"{f.file}:{f.line}: {f.severity.label} {f.rule_id} {f.title}")
            if f.severity >= limit:
                bad += 1
    sys.exit(1 if bad else 0)
