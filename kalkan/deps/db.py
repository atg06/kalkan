"""Yerel advisory veritabani (OSV formati). (OZ-006)

Yerlesik: kalkan/data/advisories/*.json (YALNIZCA sahte KALKAN-TEST-xxxx kayitlari).
Kullanici: `--advisory-db DIR` ya da ortam degiskeni KALKAN_ADVISORY_DB (os.pathsep ile ayrilmis dizinler);
dizindeki *.json dosyalari (tek OSV nesnesi ya da nesne listesi) yerlesik kayitlara eklenir.
Ag erisimi yoktur.
"""
from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from kalkan.deps.parsers import Package, normalize_pypi
from kalkan.deps.versions import is_affected
from kalkan.models import Severity

ENV_VAR = "KALKAN_ADVISORY_DB"
BUILTIN_DIR = Path(__file__).resolve().parent.parent / "data" / "advisories"


@dataclass
class Advisory:
    id: str
    summary: str
    aliases: list[str]
    severity: Severity
    raw: dict = field(repr=False, default_factory=dict)
    source: str = ""


@dataclass
class VulnMatch:
    advisory: Advisory
    package: Package
    fixed: list[str]


# -- CVSS v3 taban skoru -------------------------------------------------------
_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    if not vector.startswith("CVSS:3"):
        return None
    m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    try:
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["C"][m["I"]]) * (1 - _W["C"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    raw = 1.08 * (impact + expl) if scope_changed else impact + expl
    return _roundup(min(raw, 10.0))


def score_to_severity(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.INFO


_LABELS = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "moderate": Severity.MEDIUM,
           "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}


def advisory_severity(rec: dict) -> Severity:
    """Once database_specific.severity etiketi, sonra CVSS v3 vektoru/skoru, yoksa MEDIUM."""
    ds = rec.get("database_specific") or {}
    label = str(ds.get("severity", "")).lower()
    if label in _LABELS:
        return _LABELS[label]
    for s in rec.get("severity") or []:
        score = str(s.get("score", ""))
        val = cvss3_score(score)
        if val is None and re.fullmatch(r"\d+(?:\.\d+)?", score):
            val = float(score)
        if val is not None:
            return score_to_severity(val)
    return Severity.MEDIUM


def _norm(eco: str, name: str) -> tuple[str, str]:
    e = eco.lower()
    return e, normalize_pypi(name) if e == "pypi" else name.lower()


class AdvisoryDB:
    def __init__(self) -> None:
        self._index: dict[tuple[str, str], list[tuple[Advisory, dict]]] = {}
        self.advisories: dict[str, Advisory] = {}
        self.errors: list[str] = []

    def add(self, rec: dict, source: str = "") -> bool:
        if not isinstance(rec, dict) or not rec.get("id") or not isinstance(rec.get("affected"), list):
            self.errors.append(f"{source}: gecersiz OSV kaydi")
            return False
        adv = Advisory(str(rec["id"]), str(rec.get("summary") or rec.get("details", ""))[:300].strip(),
                       [str(a) for a in rec.get("aliases", [])], advisory_severity(rec), rec, source)
        self.advisories[adv.id] = adv
        for aff in rec["affected"]:
            p = (aff or {}).get("package") or {}
            if p.get("ecosystem") and p.get("name"):
                self._index.setdefault(_norm(p["ecosystem"], p["name"]), []).append((adv, aff))
        return True

    def add_dir(self, directory: str | os.PathLike) -> int:
        n = 0
        d = Path(directory)
        if not d.is_dir():
            self.errors.append(f"{d}: dizin yok")
            return 0
        for f in sorted(d.glob("*.json")):
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError) as e:
                self.errors.append(f"{f}: {e}")
                continue
            for rec in data if isinstance(data, list) else [data]:
                n += self.add(rec, str(f))
        return n

    def __len__(self) -> int:
        return len(self.advisories)

    def match(self, pkg: Package) -> list[VulnMatch]:
        if not pkg.version or pkg.kind != "registry" and pkg.kind != "git":
            return []
        out: list[VulnMatch] = []
        seen: set[str] = set()
        for adv, aff in self._index.get(_norm(pkg.ecosystem, pkg.name), []):
            if adv.id in seen:
                continue
            res = is_affected(aff, pkg.ecosystem, pkg.version)
            if res.affected:
                seen.add(adv.id)
                out.append(VulnMatch(adv, pkg, sorted(set(res.fixed))))
        return sorted(out, key=lambda m: (-int(m.advisory.severity), m.advisory.id))

    def match_all(self, packages: Iterable[Package]) -> list[VulnMatch]:
        return [m for p in packages for m in self.match(p)]


_CACHE: dict[tuple[str, ...], AdvisoryDB] = {}
_EXTRA: list[str] = []


def set_extra_dirs(dirs: Iterable[str]) -> None:
    """CLI `--advisory-db` icin: ek dizinleri bu surec boyunca etkin kilar."""
    _EXTRA[:] = [str(d) for d in dirs]


def extra_dirs() -> tuple[str, ...]:
    env = [p for p in os.environ.get(ENV_VAR, "").split(os.pathsep) if p]
    return tuple(_EXTRA) + tuple(env)


def get_db(extra: Iterable[str] | None = None, include_builtin: bool = True) -> AdvisoryDB:
    dirs = tuple(extra) if extra is not None else extra_dirs()
    key = (("builtin",) if include_builtin else ()) + dirs
    db = _CACHE.get(key)
    if db is None:
        db = AdvisoryDB()
        if include_builtin:
            db.add_dir(BUILTIN_DIR)
        for d in dirs:
            db.add_dir(d)
        _CACHE[key] = db
    return db


def clear_cache() -> None:
    _CACHE.clear()
