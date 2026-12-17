"""OZ-011: `kalkan init [PATH]` — ornek .kalkan.yaml ve .kalkanignore yazar (var olani ezmez)."""
from __future__ import annotations

import os

import click

from kalkan.cli import main
from kalkan.config import CONFIG_NAME, IGNORE_NAME

CONFIG_TEMPLATE = """# KALKAN proje yapilandirmasi (OZ-011). CLI bayraklari bu dosyayi ezer.
severity: info          # raporlanacak en dusuk siddet: info|low|medium|high|critical
fail-on: high           # bu siddet ve ustunde bulgu varsa cikis kodu 1
format: terminal        # terminal|json|sarif|markdown|html
exclude:                # gitignore benzeri glob'lar
  - "docs/**"
  - "*.min.js"
disable-rules: []       # kapatilacak kural kimlikleri, orn. [DEMO-TODO-001]
# rules-dir:            # ek kural dizinleri (bu dosyaya gore goreli)
#   - custom-rules
"""

IGNORE_TEMPLATE = """# KALKAN ignore dosyasi (gitignore sozdizimi). node_modules, .git, venv vb. zaten atlanir.
# vendor/
# *.generated.*
# build/
"""


@main.command("init")
@click.argument("path", type=click.Path(exists=True, file_okay=False), default=".")
def init_cmd(path) -> None:
    """PATH'e (varsayilan: .) ornek .kalkan.yaml ve .kalkanignore yazar; var olan dosyalara dokunmaz."""
    for name, content in ((CONFIG_NAME, CONFIG_TEMPLATE), (IGNORE_NAME, IGNORE_TEMPLATE)):
        target = os.path.join(path, name)
        if os.path.exists(target):
            click.echo(f"atlandi (zaten var): {target}")
            continue
        with open(target, "x", encoding="utf-8") as fh:
            fh.write(content)
        click.echo(f"yazildi: {target}")
