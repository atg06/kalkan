"""v0.2: `kalkan rules new ID` - scaffold a rule plus its pos/neg fixtures."""
from __future__ import annotations

import os
import sys

import click

from kalkan.cli import rules_group
from kalkan.engine.rule import RULE_ID_RE

CATEGORIES = ("secrets", "iac", "config", "deps", "custom")
_SEVS = ("info", "low", "medium", "high", "critical")


def _safe_join(base: str, *parts: str) -> str:
    """Join and make sure the result stays inside base (no traversal, no symlink escape)."""
    base_real = os.path.realpath(base)
    target = os.path.realpath(os.path.join(base_real, *parts))
    if os.path.commonpath([base_real, target]) != base_real:
        raise click.ClickException("hedef yol kural dizininin disina cikiyor")
    return target


def scaffold(rule_id: str, out_dir: str, category: str = "custom", severity: str = "medium",
             glob: str = "*.txt", name: str | None = None) -> list[str]:
    """Create <out_dir>/<id>.yaml and tests/<id>/{pos1,neg1}. Returns created paths.

    Never overwrites an existing file. Raises ValueError on bad input.
    """
    if not isinstance(rule_id, str) or not RULE_ID_RE.match(rule_id) or len(rule_id) > 64:
        raise ValueError("gecersiz kural kimligi (ornek: ACME-DEMO-001, BUYUK HARF ve tire)")
    if category not in CATEGORIES:
        raise ValueError(f"gecersiz kategori: {category}")
    if severity not in _SEVS:
        raise ValueError(f"gecersiz siddet: {severity}")
    if not glob or any(c in glob for c in "\n\r\"'\\\0") or glob.startswith("/") or ".." in glob:
        raise ValueError("gecersiz glob")
    title = (name or f"{rule_id} - TODO kurali acikla").replace("\n", " ").replace('"', "'")[:120]
    os.makedirs(out_dir, exist_ok=True)
    yaml_path = _safe_join(out_dir, rule_id.lower() + ".yaml")
    tdir = _safe_join(out_dir, "tests", rule_id)
    pos, neg = os.path.join(tdir, "pos1"), os.path.join(tdir, "neg1")
    for p in (yaml_path, pos, neg):
        if os.path.lexists(p):
            raise ValueError(f"zaten var, uzerine yazilmaz: {p}")
    rule_yaml = (
        f"id: {rule_id}\n"
        f"category: {category}\n"
        "info:\n"
        f"  name: \"{title}\"\n"
        f"  severity: {severity}\n"
        "  description: \"Neyin neden riskli oldugunu yazin.\"\n"
        "  remediation: \"Nasil duzeltilecegini yazin.\"\n"
        "  tags: [custom]\n"
        "scope:\n"
        f"  globs: [\"{glob}\"]\n"
        "matchers:\n"
        "  - type: regex\n"
        "    regex: ['(?i)\\bTODO_INSECURE_SETTING\\s*=\\s*true\\b']\n"
    )
    os.makedirs(tdir, exist_ok=True)
    # Fixtures are directories so the file name can satisfy the rule's glob.
    fname = glob.lstrip("*") if not glob.startswith("*") else "sample" + glob.lstrip("*")
    if "*" in fname or "?" in fname or "[" in fname:
        fname = "sample.txt"
    created = []
    with open(yaml_path, "x", encoding="utf-8", newline="\n") as f:
        f.write(rule_yaml)
    created.append(yaml_path)
    for d, text in ((pos, "TODO_INSECURE_SETTING = true\n"), (neg, "TODO_INSECURE_SETTING = false\n")):
        os.makedirs(d)
        p = os.path.join(d, fname)
        with open(p, "x", encoding="utf-8", newline="\n") as f:
            f.write(text)
        created.append(p)
    return created


@rules_group.command("new")
@click.argument("rule_id")
@click.option("--dir", "out_dir", default="rules", show_default=True, type=click.Path(file_okay=False),
              help="Kural dizini (yoksa olusturulur).")
@click.option("--category", default="custom", type=click.Choice(CATEGORIES), show_default=True)
@click.option("--severity", default="medium", type=click.Choice(_SEVS), show_default=True)
@click.option("--glob", default="*.txt", show_default=True, help="Kuralin calisacagi dosya deseni.")
@click.option("--name", default=None, help="Kural adi.")
def rules_new(rule_id, out_dir, category, severity, glob, name) -> None:
    """Yeni kural iskeleti ve pos/neg test dosyalari olusturur."""
    try:
        created = scaffold(rule_id, out_dir, category, severity, glob, name)
    except ValueError as e:
        click.echo(f"hata: {e}", err=True)
        sys.exit(2)
    for p in created:
        click.echo(f"olusturuldu: {p}")
    click.echo(f"sonraki adim: kalkan rules validate {out_dir} && kalkan rules test --rules-dir {out_dir} --no-builtin")
