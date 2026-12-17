"""OZ-008: .gitignore icinde .env korumasi eksik mi? (CFG-ENV-002)"""
from __future__ import annotations

from fnmatch import fnmatchcase

from kalkan.engine.context import FileContext, Hit
from kalkan.plugins import register_check


def _covers_env(pattern: str) -> bool:
    p = pattern.strip()
    if not p or p.startswith(("#", "!")):
        return False
    p = p.lstrip("/")
    while p.startswith("**/"):
        p = p[3:]
    return fnmatchcase(".env", p.rstrip("/"))


@register_check("gitignore_missing_env")
def check(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    if ctx.relpath != ".gitignore":  # yalniz repo koku
        return []
    if any(_covers_env(ln) for ln in ctx.lines):
        return []
    return [ctx.file_hit(match=".gitignore")]
