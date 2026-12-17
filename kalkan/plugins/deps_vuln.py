"""OZ-006: DEP-VULN-001 — yerel OSV advisory DB ile bagimlilik eslesmesi."""
from __future__ import annotations

from kalkan.deps import db as advdb
from kalkan.deps.parsers import parse_text
from kalkan.engine.context import FileContext, Hit
from kalkan.plugins import register_check


@register_check("deps_vuln")
def check(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    db = advdb.get_db()
    hits: list[Hit] = []
    seen: set[tuple] = set()
    for pkg in parse_text(ctx.relpath, ctx.text):
        for m in db.match(pkg):
            k = (pkg.name, pkg.version, m.advisory.id)
            if k in seen:
                continue
            seen.add(k)
            ids = ", ".join([m.advisory.id, *m.advisory.aliases])
            fixed = f"Duzeltilmis surum: {', '.join(m.fixed)}" if m.fixed else "Duzeltilmis surum yayinlanmamis"
            hits.append(Hit(
                line=pkg.line, match=f"{pkg.name}=={pkg.version}",
                message=f"{pkg.name} {pkg.version} bilinen zafiyet iceriyor ({ids}): {m.advisory.summary}. {fixed}.",
                snippet=f"{pkg.name} {pkg.version} -> {fixed}", severity=m.advisory.severity))
    return hits
