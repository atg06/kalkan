"""Surum karsilastirma ve OSV aralik degerlendirmesi. (OZ-006)

Desteklenen siralamalar: semver (prerelease dahil), PEP 440 (epoch/pre/post/dev/local; basitlestirilmis
ama dogru siralama), Go (v oneki, +incompatible, pseudo-version), RubyGems.
Ag erisimi yok; saf Python.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Iterable

INF = float("inf")
NEG_INF = float("-inf")


class InvalidVersion(ValueError):
    """Surum metni ilgili siralama icin ayristirilamadi."""


# -- semver ------------------------------------------------------------------
_SEMVER_RE = re.compile(
    r"^\s*v?(?P<rel>\d+(?:\.\d+)*)(?:-(?P<pre>[0-9A-Za-z.-]+))?(?:\+(?P<build>[0-9A-Za-z.-]+))?\s*$"
)


def _strip_zeros(nums: Iterable[int]) -> tuple[int, ...]:
    out = list(nums)
    while out and out[-1] == 0:
        out.pop()
    return tuple(out)


@lru_cache(maxsize=8192)
def semver_key(v: str) -> tuple:
    m = _SEMVER_RE.match(v)
    if not m:
        raise InvalidVersion(f"gecersiz semver: {v!r}")
    rel = _strip_zeros(int(x) for x in m["rel"].split("."))
    if m["pre"] is None:
        pre: tuple = (1, ())  # prerelease'siz > prerelease'li
    else:
        parts = []
        for ident in m["pre"].split("."):
            # sayisal tanimlayici < alfanumerik
            parts.append((0, int(ident), "") if ident.isdigit() else (1, 0, ident))
        pre = (0, tuple(parts))
    return (rel, pre)


# -- PEP 440 -----------------------------------------------------------------
_PEP440_RE = re.compile(
    r"""^\s*v?
    (?:(?P<epoch>\d+)!)?
    (?P<rel>\d+(?:\.\d+)*)
    (?:[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>\d+)?)?
    (?:(?:-(?P<post_n1>\d+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?))?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$""",
    re.VERBOSE | re.IGNORECASE,
)
_PRE_NORM = {"alpha": "a", "a": "a", "beta": "b", "b": "b", "c": "rc", "rc": "rc", "pre": "rc", "preview": "rc"}
_PRE_RANK = {"a": 0, "b": 1, "rc": 2}


@lru_cache(maxsize=8192)
def pep440_key(v: str) -> tuple:
    m = _PEP440_RE.match(v)
    if not m:
        raise InvalidVersion(f"gecersiz PEP 440 surumu: {v!r}")
    epoch = int(m["epoch"] or 0)
    rel = _strip_zeros(int(x) for x in m["rel"].split("."))
    pre = None
    if m["pre_l"]:
        pre = (_PRE_RANK[_PRE_NORM[m["pre_l"].lower()]], int(m["pre_n"] or 0))
    post = None
    if m["post_n1"] is not None:
        post = int(m["post_n1"])
    elif m["post_l"]:
        post = int(m["post_n2"] or 0)
    dev = int(m["dev_n"] or 0) if m["dev_l"] else None
    local = m["local"]

    if pre is None and post is None and dev is not None:
        pre_k: Any = (NEG_INF,)  # 1.0.dev1 < 1.0a1
    elif pre is None:
        pre_k = (INF,)
    else:
        pre_k = pre
    post_k = NEG_INF if post is None else post
    dev_k = INF if dev is None else dev
    if local is None:
        local_k: tuple = ((NEG_INF, ""),)
    else:
        local_k = tuple((int(p), "") if p.isdigit() else (NEG_INF, p.lower()) for p in re.split(r"[-_.]", local))
    return (epoch, rel, pre_k, post_k, dev_k, local_k)


# -- Go ----------------------------------------------------------------------
def go_key(v: str) -> tuple:
    s = v.strip()
    if s.startswith("v"):
        s = s[1:]
    s = s.split("+", 1)[0]  # +incompatible (ve diger build) siralamayi etkilemez
    return semver_key(s)


# -- RubyGems ------------------------------------------------------------------
@lru_cache(maxsize=8192)
def gem_key(v: str) -> tuple:
    s = v.strip()
    if not s or not re.match(r"^[0-9]+(?:[.\-][0-9A-Za-z]+)*$", s):
        raise InvalidVersion(f"gecersiz gem surumu: {v!r}")
    segs = re.findall(r"\d+|[A-Za-z]+", s.replace("-", ".pre.") if re.search(r"-[A-Za-z]", s) else s)
    # rakam olmayan ilk segmentten itibaren prerelease; 1.0.pre < 1.0
    rel: list[int] = []
    pre: list[Any] = []
    for i, sg in enumerate(segs):
        if sg.isdigit() and not pre:
            rel.append(int(sg))
        else:
            pre = [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in segs[i:]]
            break
    rel_t = _strip_zeros(rel)
    return (rel_t, (1, ()) if not pre else (0, tuple(pre)))


# -- genel -------------------------------------------------------------------
def _key_for(ecosystem: str, v: str) -> tuple:
    e = ecosystem.lower()
    if e in ("pypi", "pep440"):
        return pep440_key(v)
    if e == "go":
        return go_key(v)
    if e in ("rubygems", "gem"):
        return gem_key(v)
    return semver_key(v)  # npm, crates.io, packagist, semver ...


def _cmp(a: tuple, b: tuple) -> int:
    return (a > b) - (a < b)


def compare(ecosystem: str, a: str, b: str) -> int:
    """-1, 0, 1. Gecersiz surumde InvalidVersion."""
    return _cmp(_key_for(ecosystem, a), _key_for(ecosystem, b))


def compare_semver(a: str, b: str) -> int:
    return _cmp(semver_key(a), semver_key(b))


def compare_pep440(a: str, b: str) -> int:
    return _cmp(pep440_key(a), pep440_key(b))


def compare_go(a: str, b: str) -> int:
    return _cmp(go_key(a), go_key(b))


def sort_versions(ecosystem: str, versions: Iterable[str]) -> list[str]:
    return sorted(versions, key=lambda v: _key_for(ecosystem, v))


# -- OSV araliklari ------------------------------------------------------------
def _range_cmp(rtype: str, ecosystem: str, a: str, b: str) -> int:
    if rtype == "SEMVER":
        return compare_semver(a, b)
    return compare(ecosystem, a, b)


@dataclass
class RangeResult:
    affected: bool
    fixed: list[str]  # surumden sonraki en yakin duzeltme(ler)


def eval_osv_range(rng: dict, ecosystem: str, version: str) -> RangeResult:
    """OSV `ranges[]` ogesi icin: version etkileniyor mu ve hangi `fixed` surumleri var.

    Olaylar siralanir (introduced "0" en dusuk); introduced <= v acar, fixed <= v ya da
    last_affected < v kapatir. GIT araliklari desteklenmez (etkilenmiyor sayilir).
    """
    rtype = str(rng.get("type", "ECOSYSTEM")).upper()
    if rtype not in ("SEMVER", "ECOSYSTEM"):
        return RangeResult(False, [])
    events = [e for e in rng.get("events", []) if isinstance(e, dict)]
    norm: list[tuple[str, str]] = []
    for e in events:
        for kind in ("introduced", "fixed", "last_affected", "limit"):
            if kind in e:
                norm.append((kind, str(e[kind])))

    def key(ev: tuple[str, str]):
        kind, val = ev
        if val == "0":
            return (0, (), 0)
        return (1, _key_for_range(rtype, ecosystem, val), 0 if kind == "introduced" else 1)

    norm.sort(key=key)
    affected = False
    for kind, val in norm:
        if kind == "introduced":
            if val == "0" or _range_cmp(rtype, ecosystem, version, val) >= 0:
                affected = True
        elif kind == "fixed":
            if _range_cmp(rtype, ecosystem, version, val) >= 0:
                affected = False
        elif kind == "last_affected":
            if _range_cmp(rtype, ecosystem, version, val) > 0:
                affected = False
        elif kind == "limit":
            if _range_cmp(rtype, ecosystem, version, val) >= 0:
                affected = False
    fixed = []
    if affected:
        fixed = [v for k, v in norm if k == "fixed" and _range_cmp(rtype, ecosystem, version, v) < 0]
    return RangeResult(affected, fixed)


def _key_for_range(rtype: str, ecosystem: str, v: str) -> tuple:
    return semver_key(v) if rtype == "SEMVER" else _key_for(ecosystem, v)


def is_affected(affected_entry: dict, ecosystem: str, version: str) -> RangeResult:
    """OSV `affected[]` ogesi (ranges + versions) icin degerlendirme. Gecersiz surum -> etkilenmiyor."""
    try:
        for v in affected_entry.get("versions", []) or []:
            try:
                if compare(ecosystem, str(v), version) == 0:
                    return RangeResult(True, [])
            except InvalidVersion:
                if str(v) == version:
                    return RangeResult(True, [])
        fixed: list[str] = []
        hit = False
        for rng in affected_entry.get("ranges", []) or []:
            r = eval_osv_range(rng, ecosystem, version)
            if r.affected:
                hit = True
                fixed.extend(r.fixed)
        return RangeResult(hit, fixed)
    except InvalidVersion:
        return RangeResult(False, [])
