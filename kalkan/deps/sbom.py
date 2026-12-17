"""CycloneDX 1.5 JSON SBOM uretimi. (OZ-007) Deterministik siralama; ag yok."""
from __future__ import annotations

import datetime as dt
import os
import uuid
from typing import Iterable
from urllib.parse import quote

from kalkan import __version__
from kalkan.deps.db import AdvisoryDB
from kalkan.deps.parsers import (CARGO, COMPOSER, GEM, GO, MANIFESTS, NPM, PYPI, Package, is_dependency_file,
                                 normalize_pypi, parse_file)
from kalkan.walker import Walker

SPEC_VERSION = "1.5"
_NS = uuid.UUID("6f1d3c3e-5a0b-4c55-9a52-4b1f0c6d2a11")
_TYPES = {PYPI: "pypi", NPM: "npm", GO: "golang", CARGO: "cargo", COMPOSER: "composer", GEM: "gem"}


def _q(s: str) -> str:
    return quote(s, safe="")


def purl(pkg: Package) -> str:
    t = _TYPES.get(pkg.ecosystem)
    if t is None:
        raise ValueError(f"purl icin bilinmeyen ekosistem: {pkg.ecosystem}")
    name = normalize_pypi(pkg.name) if pkg.ecosystem == PYPI else pkg.name
    if pkg.ecosystem == PYPI:
        name = name.lower()
    path = "/".join(_q(seg) for seg in name.split("/"))
    ver = f"@{_q(pkg.version)}" if pkg.version else ""
    return f"pkg:{t}/{path}{ver}"


def collect_packages(root: str) -> list[Package]:
    """Dizin ya da tek dosyadaki kilit/manifest dosyalarindan surumu belli paketleri toplar."""
    root = os.path.abspath(root)
    if os.path.isfile(root):
        entries = [(root, os.path.basename(root))]
    else:
        entries = [(e.path, e.relpath) for e in Walker(root).walk()]
    pkgs: list[Package] = []
    for path, rel in sorted(entries, key=lambda x: x[1]):
        if not is_dependency_file(rel) or os.path.basename(rel).lower() in MANIFESTS:
            continue
        try:
            pkgs.extend(parse_file(path, rel))
        except OSError:
            continue
    return [p for p in pkgs if p.version and p.kind in ("registry", "git")]


def _timestamp() -> str:
    sde = os.environ.get("SOURCE_DATE_EPOCH")
    now = dt.datetime.fromtimestamp(int(sde), dt.timezone.utc) if sde and sde.isdigit() else dt.datetime.now(dt.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_sbom(packages: Iterable[Package], *, project_name: str = "project", db: AdvisoryDB | None = None,
               timestamp: str | None = None) -> dict:
    packages = list(packages)
    comps: dict[str, dict] = {}
    for p in packages:
        ref = purl(p)
        c = comps.get(ref)
        if c is None:
            c = comps[ref] = {
                "type": "library", "bom-ref": ref, "name": p.name, "version": p.version, "purl": ref,
                "scope": "optional" if p.dev else "required",
                "evidence": {"occurrences": []},
            }
        elif not p.dev:
            c["scope"] = "required"
        occ = {"location": p.file}
        if occ not in c["evidence"]["occurrences"]:
            c["evidence"]["occurrences"].append(occ)
    ordered = [comps[k] for k in sorted(comps)]
    for c in ordered:
        c["evidence"]["occurrences"].sort(key=lambda o: o["location"])

    bom: dict = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(_NS, project_name + "\n" + "\n".join(c["purl"] for c in ordered))),
        "version": 1,
        "metadata": {
            "timestamp": timestamp or _timestamp(),
            "tools": {"components": [{"type": "application", "name": "kalkan", "version": __version__,
                                      "author": "KALKAN"}]},
            "component": {"type": "application", "name": project_name, "bom-ref": "root-" + project_name},
        },
        "components": ordered,
        "dependencies": [{"ref": "root-" + project_name, "dependsOn": [c["bom-ref"] for c in ordered]}]
                        + [{"ref": c["bom-ref"], "dependsOn": []} for c in ordered],
    }
    if db is not None:
        vulns = []
        pkg_by_ref = {}
        for p in packages:
            pkg_by_ref.setdefault(purl(p), p)
        for ref, p in sorted(pkg_by_ref.items()):
            for m in db.match(p):
                v = {"id": m.advisory.id, "source": {"name": "KALKAN local advisory DB"},
                     "ratings": [{"severity": m.advisory.severity.label, "method": "other"}],
                     "description": m.advisory.summary, "affects": [{"ref": ref}]}
                if m.fixed:
                    v["recommendation"] = "Upgrade to " + ", ".join(m.fixed)
                vulns.append(v)
        bom["vulnerabilities"] = vulns
    return bom
