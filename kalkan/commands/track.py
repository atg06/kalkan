"""v0.2: `kalkan track|history|diff|serve` - scan history, comparison and the local dashboard."""
from __future__ import annotations

import json
import sys

import click

from kalkan import history as hist
from kalkan.cli import _fail_rule_error, _load_cfg, main
from kalkan.config import select_rules
from kalkan.engine.loader import load_rules
from kalkan.engine.rule import KuralHatasi
from kalkan.engine.scanner import scan_path

_DB = click.option("--db", "db_path", type=click.Path(dir_okay=False), default=None,
                   help=f"Gecmis veritabani (varsayilan: ./{hist.DEFAULT_DB}).")


def _db(db_path: str | None) -> str:
    return db_path or hist.DEFAULT_DB


def _open(db_path, create=False):
    try:
        return hist.connect(_db(db_path), create=create)
    except hist.HistoryError as e:
        click.echo(f"hata: {e}", err=True)
        sys.exit(2)


@main.command("track")
@click.argument("path", type=click.Path(exists=True))
@_DB
@click.option("--label", default="", help="Taramaya kisa etiket (ornek: surum ya da commit).")
@click.option("--rules-dir", "rules_dirs", multiple=True, type=click.Path(exists=True, file_okay=False))
@click.option("--config", "config_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--exclude", "excludes", multiple=True)
@click.option("--no-gitignore", is_flag=True)
def track_cmd(path, db_path, label, rules_dirs, config_file, excludes, no_gitignore) -> None:
    """PATH'i tarar ve sonucu gecmis veritabanina kaydeder (sirlar kaydedilmez)."""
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
    con = _open(db_path, create=True)
    try:
        sid = hist.record_scan(con, result, label=label)
        click.echo(f"tarama #{sid} kaydedildi: {len(result.findings)} bulgu")
        try:
            d = hist.diff_scans(con, None, sid)
            click.echo(f"onceki taramaya gore: {len(d.new)} yeni, {len(d.fixed)} duzelen (#{d.old_id} -> #{d.new_id})")
        except hist.HistoryError:
            pass
    finally:
        con.close()


@main.command("history")
@_DB
@click.option("--format", "-f", "fmt", type=click.Choice(["table", "json"]), default="table")
def history_cmd(db_path, fmt) -> None:
    """Kayitli taramalari listeler."""
    con = _open(db_path)
    try:
        scans = hist.list_scans(con)
    finally:
        con.close()
    if fmt == "json":
        click.echo(json.dumps(scans, indent=2))
        return
    click.echo(f"{'#':>4} {'ZAMAN':<21} {'TOPLAM':>6} {'KRT':>4} {'YKS':>4} {'SKOR':>5} NOT  ETIKET")
    for s in scans:
        click.echo(f"{s['id']:>4} {s['ts']:<21} {s['total']:>6} {s['critical']:>4} {s['high']:>4} "
                   f"{s['score']:>5} {s['grade']:<4} {s['label']}")


@main.command("diff")
@_DB
@click.option("--from", "old_id", type=int, default=None, help="Eski tarama no (varsayilan: sondan bir onceki).")
@click.option("--to", "new_id", type=int, default=None, help="Yeni tarama no (varsayilan: son).")
@click.option("--format", "-f", "fmt", type=click.Choice(["text", "json"]), default="text")
@click.option("--fail-on-new", is_flag=True, help="Yeni bulgu varsa cikis kodu 1.")
def diff_cmd(db_path, old_id, new_id, fmt, fail_on_new) -> None:
    """Iki tarama arasindaki yeni ve duzelen bulgulari gosterir."""
    con = _open(db_path)
    try:
        d = hist.diff_scans(con, old_id, new_id)
    except hist.HistoryError as e:
        click.echo(f"hata: {e}", err=True)
        sys.exit(2)
    finally:
        con.close()
    if fmt == "json":
        click.echo(json.dumps(d.to_dict(), indent=2))
    else:
        click.echo(f"#{d.old_id} -> #{d.new_id}: {len(d.new)} yeni, {len(d.fixed)} duzelen, {d.unchanged} degismeyen")
        for tag, items in (("+", d.new), ("-", d.fixed)):
            for f in items:
                click.echo(f"{tag} {f['severity']:<8} {f['rule_id']:<16} {f['file']}:{f['line']}  {f['title']}")
    sys.exit(1 if fail_on_new and d.new else 0)


@main.command("serve")
@_DB
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", type=int, default=8765, show_default=True)
@click.option("--allow-remote", is_flag=True, help="Yerel olmayan adreste dinlemeye izin ver (onerilmez; kimlik dogrulama yok).")
def serve_cmd(db_path, host, port, allow_remote) -> None:
    """Gecmis icin yerel salt-okunur panel (trend grafigi) baslatir."""
    try:
        srv = hist.make_server(_db(db_path), host, port, allow_remote)
    except (hist.HistoryError, OSError) as e:
        click.echo(f"hata: {e}", err=True)
        sys.exit(2)
    click.echo(f"panel: http://{host}:{srv.server_address[1]}/  (durdurmak icin Ctrl+C)", err=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
