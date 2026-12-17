"""OZ-006: DEP-PIN-001, DEP-GIT-001, DEP-LOCK-001, DEP-TYPO-001 — bagimlilik hijyeni ve tedarik zinciri."""
from __future__ import annotations

import json
import os

from kalkan.deps.parsers import Package, is_requirements_file, parse_text
from kalkan.deps.typo import find_typosquat
from kalkan.engine.context import FileContext, Hit
from kalkan.plugins import register_check


@register_check("deps_pin")
def check_pin(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    if not is_requirements_file(ctx.relpath):
        return []
    return [
        Hit(line=p.line, match=p.spec or p.name,
            message=f"{p.name} surumu sabitlenmemis ('{p.spec or p.name}'); tekrarlanabilir olmayan kurulum.")
        for p in parse_text(ctx.relpath, ctx.text) if p.kind == "registry" and not p.pinned
    ]


@register_check("deps_git")
def check_git(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    return [
        Hit(line=p.line, match=p.spec or f"{p.name} ({p.kind})",
            message=f"{p.name} {'git' if p.kind == 'git' else 'dogrudan URL'} kaynagindan geliyor; "
                    "icerik registry denetimi ve imza kontrolu disinda.")
        for p in parse_text(ctx.relpath, ctx.text) if p.kind in ("git", "url")
    ]


_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock")


def _has_deps(data: object) -> bool:
    return isinstance(data, dict) and any(
        isinstance(data.get(k), dict) and data[k] for k in ("dependencies", "devDependencies", "optionalDependencies"))


def _workspace_lock_above(directory: str) -> bool:
    cur = os.path.dirname(directory)
    for _ in range(6):
        pj = os.path.join(cur, "package.json")
        if os.path.isfile(pj):
            try:
                with open(pj, encoding="utf-8") as fh:
                    d = json.load(fh)
            except (OSError, ValueError):
                d = {}
            if isinstance(d, dict) and d.get("workspaces") and any(os.path.exists(os.path.join(cur, l)) for l in _LOCKS):
                return True
        nxt = os.path.dirname(cur)
        if nxt == cur:
            break
        cur = nxt
    return False


@register_check("deps_lock")
def check_lock(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    if ctx.name != "package.json":
        return []
    data = ctx.json_data
    if not _has_deps(data):
        return []
    directory = os.path.dirname(os.path.abspath(ctx.path))
    if any(os.path.exists(os.path.join(directory, l)) for l in _LOCKS) or _workspace_lock_above(directory):
        return []
    line = 1
    for i, ln in enumerate(ctx.lines, start=1):
        if '"dependencies"' in ln or '"devDependencies"' in ln:
            line = i
            break
    return [Hit(line=line, match="package.json", message="package.json icin kilit dosyasi (package-lock.json / "
                "yarn.lock / pnpm-lock.yaml) yok; surumler her kurulumda degisebilir.")]


@register_check("deps_typo")
def check_typo(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits: list[Hit] = []
    seen: set[tuple] = set()
    for p in parse_text(ctx.relpath, ctx.text):
        popular = find_typosquat(p.ecosystem, p.name)
        if popular and (p.name, popular) not in seen:
            seen.add((p.name, popular))
            hits.append(Hit(line=p.line, match=p.name,
                            message=f"'{p.name}' populer '{popular}' paketine cok benziyor (typosquatting suphesi); "
                                    "paket adini dogrulayin."))
    return hits
