"""OZ-007: `kalkan sbom PATH` (CycloneDX 1.5 JSON) ve `kalkan deps PATH` (yalnizca bagimlilik taramasi)."""
from __future__ import annotations

import json
import os
import sys

import click

from kalkan import __version__
from kalkan.cli import SEV_CHOICE, main
from kalkan.deps import db as advdb
from kalkan.deps.sbom import build_sbom, collect_packages

_ADV = click.option("--advisory-db", "advisory_dirs", multiple=True, type=click.Path(exists=True, file_okay=False),
                    help="Ek OSV advisory dizini (birden cok kez verilebilir; env KALKAN_ADVISORY_DB de olur).")


@main.command("sbom")
@click.argument("path", type=click.Path(exists=True))
@click.option("--output", "-o", type=click.Path(dir_okay=False), default=None, help="Dosyaya yaz (varsayilan: stdout).")
@click.option("--with-vulnerabilities", is_flag=True, help="Yerel advisory DB eslesmelerini `vulnerabilities` olarak ekle.")
@_ADV
def sbom_cmd(path, output, with_vulnerabilities, advisory_dirs) -> None:
    """PATH icin CycloneDX 1.5 JSON SBOM uretir."""
    advdb.set_extra_dirs(advisory_dirs)
    pkgs = collect_packages(path)
    name = os.path.basename(os.path.abspath(path)) or "project"
    bom = build_sbom(pkgs, project_name=name, db=advdb.get_db() if with_vulnerabilities else None)
    text = json.dumps(bom, indent=2, ensure_ascii=False) + "\n"
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text)
        click.echo(f"SBOM yazildi: {output} ({len(bom['components'])} bilesen)", err=True)
    else:
        click.echo(text, nl=False)


@main.command("deps")
@click.argument("path", type=click.Path(exists=True))
@click.option("--format", "-f", "fmt", default="terminal", show_default=True, help="Rapor bicimi.")
@click.option("--output", "-o", type=click.Path(dir_okay=False), default=None)
@click.option("--severity", "min_sev", type=SEV_CHOICE, default="info", show_default=True)
@click.option("--fail-on", type=SEV_CHOICE, default=None)
@_ADV
def deps_cmd(path, fmt, output, min_sev, fail_on, advisory_dirs) -> None:
    """Yalnizca bagimlilik kurallarini (DEP-*) calistirir; --advisory-db ile kendi OSV dokumunuzu kullanin."""
    from kalkan.engine.loader import load_rules
    from kalkan.engine.scanner import scan_path
    from kalkan.models import Severity
    from kalkan.reporters import ReportOptions, get_reporter

    advdb.set_extra_dirs(advisory_dirs)
    rules = load_rules((), builtin=True, categories=["deps"])
    result = scan_path(path, rules).filtered(Severity.parse(min_sev))
    opts = ReportOptions(color=False, tool_version=__version__, root=result.root)
    text = get_reporter(fmt)(result, opts)
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        click.echo(text, nl=not text.endswith("\n"))
    sys.exit(1 if result.exceeds(Severity.parse(fail_on) if fail_on else None) else 0)
