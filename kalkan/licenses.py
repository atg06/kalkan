"""Dependency license audit (v0.2). Local files only, no network.

Sources: package-lock.json, node_modules/*/package.json, *.dist-info/METADATA, composer.lock and an
optional JSON map {"ecosystem:name": "SPDX"}. Walking never follows symlinks, files over 1 MB are
skipped and the number of inspected files is capped, so a hostile tree cannot exhaust the scanner.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass

MAX_FILE = 1_000_000
MAX_FILES = 200_000
DEFAULT_DENY = ("GPL-", "AGPL-", "SSPL-", "GPL", "AGPL", "SSPL", "CPAL-", "EUPL-", "OSL-")
_WEAK = ("LGPL", "MPL", "EPL", "CDDL")
_SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", ".kalkan"}

# Legacy / free-text names that show up in metadata, mapped to SPDX ids.
_ALIASES = {
    "mit license": "MIT", "the mit license": "MIT", "apache software license": "Apache-2.0",
    "apache license 2.0": "Apache-2.0", "apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0",
    "bsd license": "BSD-3-Clause", "bsd": "BSD-3-Clause", "new bsd license": "BSD-3-Clause",
    "isc license": "ISC", "isc license (iscl)": "ISC", "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "gnu general public license v3 (gplv3)": "GPL-3.0-only", "gnu general public license (gpl)": "GPL-3.0-only",
    "gnu affero general public license v3": "AGPL-3.0-only", "gpl": "GPL-3.0-only", "gplv3": "GPL-3.0-only",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0-only", "unlicense": "Unlicense",
    "public domain": "Unlicense", "python software foundation license": "PSF-2.0",
}


@dataclass(frozen=True)
class LicenseEntry:
    ecosystem: str
    name: str
    version: str
    license: str
    source: str   # relative file the license was read from
    status: str = "ok"   # ok | deny | unknown | review


def normalize(raw: str) -> str:
    s = re.sub(r"\s+", " ", (raw or "").strip())
    return _ALIASES.get(s.lower(), s)


def _alternatives(expr: str) -> list[list[str]]:
    """'(MIT OR GPL-3.0) AND X' style expression -> OR-list of AND-lists (parens ignored, flat)."""
    flat = expr.replace("(", " ").replace(")", " ")
    return [[t for t in re.split(r"\s+AND\s+", part.strip(), flags=re.I) if t.strip()]
            for part in re.split(r"\s+OR\s+", flat, flags=re.I) if part.strip()]


def _id_matches(ident: str, patterns) -> bool:
    i = ident.upper().rstrip("+")
    for p in patterns:
        pu = p.upper().rstrip("+")
        if i == pu or (pu.endswith("-") and i.startswith(pu)) or (not pu.endswith("-") and i.startswith(pu + "-")):
            return True
    return False


def classify(expr: str, deny=DEFAULT_DENY, allow=()) -> str:
    """Return ok | deny | unknown | review for an SPDX-like expression."""
    expr = normalize(expr)
    if not expr or expr.upper() in ("UNKNOWN", "NONE", "UNLICENSED", "SEE LICENSE IN LICENSE", "NOASSERTION"):
        return "unknown"
    if expr.upper().startswith("SEE LICENSE"):
        return "unknown"
    best = None
    for ands in _alternatives(expr):
        status = "ok"
        for ident in ands:
            ident = ident.strip()
            if allow and _id_matches(ident, allow):
                continue
            if _id_matches(ident, deny):
                status = "deny"
                break
            if _id_matches(ident, _WEAK):
                status = "review"
        rank = {"ok": 0, "review": 1, "deny": 2}[status]
        if best is None or rank < best[0]:
            best = (rank, status)
    return best[1] if best else "unknown"


def _read(path: str) -> str | None:
    try:
        if os.path.islink(path) or os.path.getsize(path) > MAX_FILE:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _lic_field(v) -> str:
    if isinstance(v, str):
        return v
    if isinstance(v, dict):
        return str(v.get("type") or v.get("name") or "")
    if isinstance(v, list):
        return " OR ".join(x for x in (_lic_field(i) for i in v) if x)
    return ""


def _pypi_license(text: str) -> str:
    head = text.split("\n\n", 1)[0]
    m = re.search(r"^License-Expression:\s*(.+)$", head, re.M)
    if m:
        return m.group(1).strip()
    cls = re.findall(r"^Classifier:\s*License ::(?: OSI Approved ::)?\s*(.+)$", head, re.M)
    if cls:
        return " OR ".join(c.strip() for c in cls)
    m = re.search(r"^License:\s*(.+)$", head, re.M)
    val = m.group(1).strip() if m else ""
    return "" if len(val) > 100 else val  # a pasted license text is not an identifier


def collect(root: str, license_map: dict[str, str] | None = None) -> list[tuple[str, str, str, str, str]]:
    """Return raw (ecosystem, name, version, license, relsource) tuples, de-duplicated."""
    seen: dict[tuple[str, str, str], tuple[str, str]] = {}
    root = os.path.abspath(root)
    count = 0
    for dp, dn, fn in os.walk(root, followlinks=False):
        dn[:] = sorted(d for d in dn if d not in _SKIP_DIRS and not os.path.islink(os.path.join(dp, d)))
        rel_dir = os.path.relpath(dp, root).replace(os.sep, "/")
        base = os.path.basename(dp)
        for f in sorted(fn):
            count += 1
            if count > MAX_FILES:
                return _finish(seen, license_map)
            p = os.path.join(dp, f)
            rel = f if rel_dir == "." else f"{rel_dir}/{f}"
            if f == "package-lock.json":
                t = _read(p)
                try:
                    data = json.loads(t) if t else {}
                except ValueError:
                    continue
                for k, v in (data.get("packages") or {}).items() if isinstance(data, dict) else []:
                    if not k or not isinstance(v, dict):
                        continue
                    name = v.get("name") or k.split("node_modules/")[-1]
                    seen.setdefault(("npm", name, str(v.get("version", ""))), (_lic_field(v.get("license")), rel))
            elif f == "package.json" and "node_modules" in rel_dir.split("/"):
                t = _read(p)
                try:
                    v = json.loads(t) if t else {}
                except ValueError:
                    continue
                if isinstance(v, dict) and isinstance(v.get("name"), str):
                    lic = _lic_field(v.get("license")) or _lic_field(v.get("licenses"))
                    key = ("npm", v["name"], str(v.get("version", "")))
                    if not seen.get(key, ("", ""))[0]:
                        seen[key] = (lic, rel)
            elif f == "METADATA" and base.endswith(".dist-info"):
                t = _read(p)
                if t:
                    nm = re.search(r"^Name:\s*(.+)$", t, re.M)
                    vr = re.search(r"^Version:\s*(.+)$", t, re.M)
                    if nm:
                        seen[("PyPI", nm.group(1).strip().lower().replace("_", "-"),
                              vr.group(1).strip() if vr else "")] = (_pypi_license(t), rel)
            elif f == "composer.lock":
                t = _read(p)
                try:
                    data = json.loads(t) if t else {}
                except ValueError:
                    continue
                if isinstance(data, dict):
                    for sec in ("packages", "packages-dev"):
                        for v in data.get(sec) or []:
                            if isinstance(v, dict) and isinstance(v.get("name"), str):
                                seen.setdefault(("Packagist", v["name"], str(v.get("version", ""))),
                                                (_lic_field(v.get("license")), rel))
    return _finish(seen, license_map)


def _finish(seen, license_map):
    out = []
    for (eco, name, ver), (lic, src) in sorted(seen.items()):
        if license_map and f"{eco}:{name}" in license_map:
            lic, src = str(license_map[f"{eco}:{name}"]), "license-map"
        out.append((eco, name, ver, lic, src))
    return out


def audit(root: str, *, deny=DEFAULT_DENY, allow=(), license_map=None) -> list[LicenseEntry]:
    return [LicenseEntry(e, n, v, normalize(lic) or "UNKNOWN", src, classify(lic, deny, allow))
            for e, n, v, lic, src in collect(root, license_map)]


def load_license_map(path: str) -> dict[str, str]:
    t = _read(path)
    try:
        data = json.loads(t or "")
    except ValueError as e:
        raise ValueError(f"license map okunamadi: {e}") from e
    if not isinstance(data, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in data.items()):
        raise ValueError("license map {\"ekosistem:ad\": \"SPDX\"} bicimli olmali")
    return data
