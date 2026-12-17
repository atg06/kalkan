"""KALKAN komut satiri (OZ-011). Cikis kodlari: 0 temiz, 1 esik asildi/test basarisiz, 2 kullanim/kural hatasi.

Yeni alt komut (baseline, sbom...) eklemek icin `kalkan/commands/<ad>.py` olusturun:
`from kalkan.cli import main` ve `@main.command("ad")`. Dosyanin sonundaki `_load_extensions()`
bu paketteki modulleri otomatik yukler (kalkan/commands/__init__.py gerekir).
"""
from __future__ import annotations

import contextlib
import importlib
import json
import os
import pkgutil
import sys

import click

from kalkan import __version__
from kalkan.engine.loader import load_rule_file, load_rules, load_rules_dir
from kalkan.engine.rule import KuralHatasi
from kalkan.engine.ruletest import test_rules
from kalkan.engine.scanner import scan_path
from kalkan.models import SEVERITY_NAMES, Severity
from kalkan.reporters import ReportOptions, get_reporter, list_reporters
from kalkan.walker import DEFAULT_MAX_FILE_SIZE

SEV_CHOICE = click.Choice(list(SEVERITY_NAMES), case_sensitive=False)


def _fail_rule_error(e: Exception) -> "None":
    click.echo(f"kural hatasi: {e}", err=True)
    sys.exit(2)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, "--version", prog_name="kalkan")
def main() -> None:
    """KALKAN - kural tabanli, cevrimdisi guvenlik tarayicisi."""


@main.command("version")
def version_cmd() -> None:
    """Surumu yazar."""
    click.echo(f"kalkan {__version__}")


def _explicit(ctx: click.Context, name: str) -> bool:
    src = ctx.get_parameter_source(name)
    return src in (click.core.ParameterSource.COMMANDLINE, click.core.ParameterSource.ENVIRONMENT)


def _load_cfg(path, config_file):
    """.kalkan.yaml (OZ-011); hata -> cikis kodu 2."""
    from kalkan.config import ConfigHatasi, find_config

    try:
        return find_config(path, config_file, list_reporters())
    except ConfigHatasi as e:
        click.echo(f"yapilandirma hatasi: {e}", err=True)
        sys.exit(2)


class _Progress:
    """Yalnizca TTY'de, stderr'e, buyuk agaclar icin ilerleme cubugu (OZ-011)."""

    MIN_TOTAL = 200

    def __init__(self, enabled: bool):
        self.enabled = enabled
        self.shown = False

    def __call__(self, done: int, total: int) -> None:
        if not self.enabled or total < self.MIN_TOTAL:
            return
        w = 30
        n = int(w * done / total) if total else w
        sys.stderr.write(f"\r[{'#' * n}{'.' * (w - n)}] {done}/{total}")
        sys.stderr.flush()
        self.shown = True

    def finish(self) -> None:
        if self.shown:
            sys.stderr.write("\r" + " " * 60 + "\r")
            sys.stderr.flush()


@contextlib.contextmanager
def _advisory_env(dirs):
    """--advisory-db dizinlerini surec ve alt surecler (spawn dahil) icin gecici etkin kilar (K-010)."""
    if not dirs:
        yield
        return
    from kalkan.deps import db as advdb

    old = os.environ.get(advdb.ENV_VAR)
    parts = [os.path.abspath(d) for d in dirs] + ([old] if old else [])
    os.environ[advdb.ENV_VAR] = os.pathsep.join(parts)
    advdb.clear_cache()
    try:
        yield
    finally:
        if old is None:
            os.environ.pop(advdb.ENV_VAR, None)
        else:
            os.environ[advdb.ENV_VAR] = old
        advdb.clear_cache()


@main.command("scan")
@click.argument("path", type=click.Path(exists=True))
@click.option("--format", "-f", "fmt", default="terminal", show_default=True,
              type=click.Choice(list_reporters()), help="Cikti bicimi.")
@click.option("--output", "-o", type=click.Path(dir_okay=False), help="Raporu dosyaya yaz.")
@click.option("--severity", "min_sev", type=SEV_CHOICE, default="info", show_default=True,
              help="Raporlanacak en dusuk siddet.")
@click.option("--fail-on", type=SEV_CHOICE, default=None,
              help="Bu siddet ve ustunde bulgu varsa cikis kodu 1.")
@click.option("--rules-dir", "rules_dirs", multiple=True, type=click.Path(exists=True, file_okay=False),
              help="Ek kural dizini (birden cok kez verilebilir).")
@click.option("--only-category", "categories", multiple=True, help="Yalnizca bu kategoriler.")
@click.option("--jobs", "-j", type=int, default=1, show_default=True, help="Paralel is sayisi (0=CPU).")
@click.option("--no-builtin", is_flag=True, help="Yerlesik kurallari yukleme.")
@click.option("--include-fixtures", is_flag=True, help="Kural test fixture'larini (rules/*/tests) da tara.")
@click.option("--no-gitignore", is_flag=True, help=".gitignore dosyalarini yok say.")
@click.option("--max-file-size", type=int, default=DEFAULT_MAX_FILE_SIZE, show_default=True,
              help="Bundan buyuk dosyalar atlanir (bayt).")
@click.option("--color/--no-color", default=None, help="Terminal renkleri (varsayilan: otomatik; NO_COLOR de gecerli).")
@click.option("--baseline", "baseline_file", type=click.Path(exists=True, dir_okay=False),
              help="Bu baseline'daki bulgulari bastir (otomatik kullanilmaz).")
@click.option("--config", "config_file", type=click.Path(exists=True, dir_okay=False),
              help="Yapilandirma dosyasi (varsayilan: PATH/.kalkan.yaml).")
@click.option("--exclude", "excludes", multiple=True, help="Haric tutulacak glob (birden cok kez).")
@click.option("--disable-rule", "disabled", multiple=True, help="Bu kural kimligini kapat (birden cok kez).")
@click.option("--enable-only", "enable_only", multiple=True, help="Yalnizca bu etiket/kural kimligi (birden cok kez).")
@click.option("--advisory-db", "advisory_dirs", multiple=True, type=click.Path(exists=True, file_okay=False),
              help="Ek OSV advisory dizini (birden cok kez verilebilir; env KALKAN_ADVISORY_DB de olur).")
@click.option("--quiet", "-q", is_flag=True, help="Bilgi/uyari mesajlarini bastir; terminal raporu yerine tek satir ozet.")
@click.option("--stats", "show_stats", is_flag=True, help="Tarama istatistiklerini stderr'e yaz.")
@click.pass_context
def scan_cmd(ctx, path, fmt, output, min_sev, fail_on, rules_dirs, categories, jobs, no_builtin,
             include_fixtures, no_gitignore, max_file_size, color, baseline_file, config_file,
             excludes, disabled, enable_only, advisory_dirs, quiet, show_stats) -> None:
    """PATH (dizin veya dosya) icin guvenlik taramasi yapar (OZ-010/OZ-011)."""
    from kalkan.baseline import BaselineHatasi, apply_baseline, load_baseline
    from kalkan.config import select_rules

    cfg = _load_cfg(path, config_file)
    extra_exclude, cfg_disabled = list(excludes), list(disabled)
    if cfg:
        if not _explicit(ctx, "fmt") and cfg.format:
            fmt = cfg.format
        if not _explicit(ctx, "min_sev") and cfg.severity:
            min_sev = cfg.severity
        if not _explicit(ctx, "fail_on") and cfg.fail_on:
            fail_on = cfg.fail_on
        if not rules_dirs and cfg.rules_dirs:
            rules_dirs = tuple(cfg.rules_dirs)
        extra_exclude = cfg.exclude + extra_exclude
        cfg_disabled = cfg.disable_rules + cfg_disabled
    try:
        rules = load_rules(rules_dirs, builtin=not no_builtin, categories=categories or None)
    except KuralHatasi as e:
        _fail_rule_error(e)
    rules = select_rules(rules, cfg_disabled, enable_only)
    fps = None
    if baseline_file:
        try:
            fps = load_baseline(baseline_file)
        except BaselineHatasi as e:
            click.echo(f"baseline hatasi: {e}", err=True)
            sys.exit(2)
    progress = _Progress(sys.stderr.isatty() and not quiet)
    with _advisory_env(advisory_dirs):
        result = scan_path(path, rules, jobs=jobs, max_file_size=max_file_size,
                           include_fixtures=include_fixtures, use_gitignore=not no_gitignore,
                           extra_ignore=extra_exclude, progress=progress)
    progress.finish()
    if fps is not None:
        apply_baseline(result, fps)
    result = result.filtered(Severity.parse(min_sev))
    if color is None:
        color = output is None and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    opts = ReportOptions(color=bool(color) and output is None, tool_version=__version__, root=result.root)
    text = get_reporter(fmt)(result, opts)
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text)
        if not quiet:
            click.echo(f"rapor yazildi: {output} ({len(result.findings)} bulgu)", err=True)
    elif quiet and fmt == "terminal":
        click.echo(f"{len(result.findings)} bulgu")
    else:
        click.echo(text, nl=not text.endswith("\n"), color=bool(color))
    if not quiet:
        if fps is not None:
            click.echo(f"bastirilan: {result.stats.baseline_suppressed} (baseline)", err=True)
        for e in result.stats.errors[:5]:
            click.echo(f"uyari: {e}", err=True)
    if show_stats:
        st = result.stats
        reasons = ", ".join(f"{k}={v}" for k, v in st.skipped_reasons.items()) or "-"
        click.echo(f"istatistik: dosya={st.files_scanned} atlanan={st.files_skipped} ({reasons}) "
                   f"kural={st.rules_loaded} bulgu={len(result.findings)} "
                   f"bastirilan={st.findings_suppressed + st.baseline_suppressed} "
                   f"baseline_bastirilan={st.baseline_suppressed} sure={st.duration:.2f}s", err=True)
    sys.exit(1 if result.exceeds(Severity.parse(fail_on) if fail_on else None) else 0)


@main.group("rules")
def rules_group() -> None:
    """Kurallari listele, dogrula, test et."""


def _load_or_exit(rules_dirs, no_builtin, categories=None):
    try:
        return load_rules(rules_dirs, builtin=not no_builtin, categories=categories or None)
    except KuralHatasi as e:
        _fail_rule_error(e)


@rules_group.command("list")
@click.option("--rules-dir", "rules_dirs", multiple=True, type=click.Path(exists=True, file_okay=False))
@click.option("--no-builtin", is_flag=True)
@click.option("--only-category", "categories", multiple=True)
@click.option("--format", "-f", "fmt", type=click.Choice(["table", "json"]), default="table")
def rules_list(rules_dirs, no_builtin, categories, fmt) -> None:
    """Yuklenen kurallari listeler."""
    rules = _load_or_exit(rules_dirs, no_builtin, categories)
    if fmt == "json":
        click.echo(json.dumps([
            {"id": r.id, "name": r.name, "severity": r.severity.label, "category": r.category,
             "kind": r.kind, "tags": r.tags, "cwe": r.cwe} for r in rules], ensure_ascii=False, indent=2))
        return
    click.echo(f"{'ID':<24} {'SIDDET':<9} {'KATEGORI':<10} AD")
    for r in rules:
        click.echo(f"{r.id:<24} {r.severity.label:<9} {r.category:<10} {r.name}")
    click.echo(f"\n{len(rules)} kural")


@rules_group.command("validate")
@click.argument("paths", nargs=-1, type=click.Path(exists=True))
def rules_validate(paths) -> None:
    """Kural dosyalarini/dizinlerini dogrular (PATH yoksa yerlesik kurallar)."""
    from kalkan.engine.loader import builtin_rules_dir, check_duplicates

    targets = paths or (str(builtin_rules_dir()),)
    total, errors, all_rules = 0, 0, []
    for t in targets:
        try:
            rs = load_rules_dir(t) if os.path.isdir(t) else load_rule_file(t, "custom")
            all_rules.extend(rs)
            total += len(rs)
            click.echo(f"OK   {t} ({len(rs)} kural)")
        except KuralHatasi as e:
            errors += 1
            click.echo(f"HATA {e}", err=True)
    if not errors:
        try:
            check_duplicates(all_rules)
        except KuralHatasi as e:
            errors += 1
            click.echo(f"HATA {e}", err=True)
    click.echo(f"{total} kural dogrulandi, {errors} hata")
    sys.exit(2 if errors else 0)


@rules_group.command("test")
@click.option("--rules-dir", "rules_dirs", multiple=True, type=click.Path(exists=True, file_okay=False))
@click.option("--no-builtin", is_flag=True)
@click.option("--only-category", "categories", multiple=True)
@click.option("--rule", "rule_ids", multiple=True, help="Yalnizca bu kural kimlikleri.")
@click.option("--allow-missing", is_flag=True, help="Fixture'i olmayan kurallari hata sayma.")
@click.option("--verbose", "-v", is_flag=True)
def rules_test(rules_dirs, no_builtin, categories, rule_ids, allow_missing, verbose) -> None:
    """Kurallari tests/<ID>/pos*, neg* fixture'lariyla sinar."""
    rules = _load_or_exit(rules_dirs, no_builtin, categories)
    if rule_ids:
        rules = [r for r in rules if r.id in set(rule_ids)]
    results = test_rules(rules)
    failed = 0
    for r in results:
        missing_only = r.tests_dir is None and allow_missing
        ok = r.ok or missing_only
        failed += 0 if ok else 1
        click.echo(f"{'PASS' if ok else 'FAIL'} {r.rule_id} (pos={r.n_pos}, neg={r.n_neg})")
        if verbose or not ok:
            for f in r.fixtures:
                if verbose or not f.ok:
                    click.echo(f"       {'ok  ' if f.ok else 'HATA'} {f.name}: beklenen {f.expected}, bulgu {f.findings}")
            for p in r.problems:
                if not missing_only:
                    click.echo(f"       {p}")
    click.echo(f"\n{len(results) - failed}/{len(results)} kural gecti")
    sys.exit(1 if failed else 0)


def _load_extensions() -> None:
    """kalkan.commands altindaki modulleri (varsa) yukler; her modul `main`'e komut ekler."""
    try:
        import kalkan.commands as pkg
    except ImportError:
        return
    for m in pkgutil.iter_modules(pkg.__path__):
        importlib.import_module(f"kalkan.commands.{m.name}")


_load_extensions()
