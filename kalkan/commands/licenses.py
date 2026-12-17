"""v0.2: `kalkan licenses PATH` - dependency license audit."""
from __future__ import annotations

import json
import sys

import click

from kalkan import licenses as lic
from kalkan.cli import main


@main.command("licenses")
@click.argument("path", type=click.Path(exists=True, file_okay=False))
@click.option("--deny", "deny", multiple=True, help="Yasakli lisans on eki/kimligi (varsayilan: GPL, AGPL, SSPL...).")
@click.option("--allow", "allow", multiple=True, help="Her zaman izinli lisans kimligi.")
@click.option("--license-map", "map_file", type=click.Path(exists=True, dir_okay=False),
              help='JSON {"npm:paket": "MIT"} - eksik lisanslari elle tamamla.')
@click.option("--fail-on-unknown", is_flag=True, help="Lisansi bilinmeyen paket varsa da cikis kodu 1.")
@click.option("--format", "-f", "fmt", type=click.Choice(["text", "json"]), default="text")
def licenses_cmd(path, deny, allow, map_file, fail_on_unknown, fmt) -> None:
    """Bagimliliklarin lisanslarini yerel dosyalardan okur; yasakli olanlari isaretler."""
    try:
        lmap = lic.load_license_map(map_file) if map_file else None
    except ValueError as e:
        click.echo(f"hata: {e}", err=True)
        sys.exit(2)
    entries = lic.audit(path, deny=tuple(deny) or lic.DEFAULT_DENY, allow=tuple(allow), license_map=lmap)
    if fmt == "json":
        click.echo(json.dumps([e.__dict__ for e in entries], indent=2))
    else:
        for e in entries:
            click.echo(f"{e.status.upper():<8} {e.ecosystem:<10} {e.name}@{e.version}  {e.license}  ({e.source})")
        n = {s: sum(1 for e in entries if e.status == s) for s in ("ok", "review", "unknown", "deny")}
        click.echo(f"{len(entries)} paket: {n['ok']} uygun, {n['review']} gozden gecir, "
                   f"{n['unknown']} bilinmeyen, {n['deny']} yasakli")
    bad = any(e.status == "deny" or (fail_on_unknown and e.status == "unknown") for e in entries)
    sys.exit(1 if bad else 0)
