"""Matcher calistirma: regex, keyword, entropy, path, yaml-path, json-path; and/or + negative. (OZ-002)

Giris: Rule + FileContext. Cikis: list[Hit]. Python kind kurallar kayitli check'i cagirir.
"""
from __future__ import annotations

import inspect
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

import yaml

from kalkan.engine.context import _JSON_FAIL, FileContext, Hit
from kalkan.engine.rule import Matcher, Rule

# ---------------------------------------------------------------------------
# yardimcilar
# ---------------------------------------------------------------------------


def shannon_entropy(s: str) -> float:
    """Karakter basina Shannon entropisi (bit)."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def mask_value(s: str) -> str:
    """Sir maskeleme: ilk 4 karakter + '***' (kisa degerlerde daha az karakter gosterilir)."""
    if len(s) <= 1:
        return "***"
    return s[: min(4, len(s) // 2)] + "***"


_HEX = re.compile(r"^[0-9a-fA-F]+$")
_B64 = re.compile(r"^[A-Za-z0-9+/_=\-]+$")
_DEFAULT_CANDIDATES = {
    "hex": re.compile(r"[0-9a-fA-F]{16,}"),
    "base64": re.compile(r"[A-Za-z0-9+/_\-]{16,}={0,2}"),
    "any": re.compile(r"[^\s'\"`,;(){}\[\]<>]{16,}"),
}


def _group_span(m: re.Match, group: int | str) -> tuple[int, int] | None:
    s, e = m.span(group)
    return None if s < 0 else (s, e)


# ---------------------------------------------------------------------------
# matcher turleri (pozitif degerlendirme)
# ---------------------------------------------------------------------------


def _m_regex(m: Matcher, ctx: FileContext) -> list[Hit]:
    hits = []
    for pat in m.regex:
        for mo in pat.finditer(ctx.text):
            span = _group_span(mo, m.group)
            if span is None or span[0] == span[1]:
                continue
            hits.append(ctx.hit_from_span(*span))
    return hits


def _m_keyword(m: Matcher, ctx: FileContext) -> list[Hit]:
    hits = []
    hay = ctx.text.lower() if m.case_insensitive else ctx.text
    for w in m.words:
        needle = w.lower() if m.case_insensitive else w
        pos = hay.find(needle)
        while pos != -1:
            hits.append(ctx.hit_from_span(pos, pos + len(needle)))
            pos = hay.find(needle, pos + len(needle))
    return hits


def _m_entropy(m: Matcher, ctx: FileContext) -> list[Hit]:
    hits = []
    check = {"hex": _HEX, "base64": _B64}.get(m.charset)
    if m.group_of:
        spans = [sp for p in m.group_of for mo in p.finditer(ctx.text)
                 if (sp := _group_span(mo, m.group))]
    else:
        spans = [mo.span() for mo in _DEFAULT_CANDIDATES[m.charset].finditer(ctx.text)]
    for s, e in spans:
        cand = ctx.text[s:e]
        if len(cand) < m.min_length or (check and not check.match(cand)):
            continue
        if shannon_entropy(cand) >= m.min_entropy:
            hits.append(ctx.hit_from_span(s, e))
    return hits


def _m_path(m: Matcher, ctx: FileContext) -> list[Hit]:
    ok = bool(m._globset and m._globset.match(ctx.relpath)) or any(r.search(ctx.relpath) for r in m.regex)
    return [ctx.file_hit()] if ok else []


# -- yaml-path / json-path ---------------------------------------------------

_TOKEN_RE = re.compile(r"\s*(?:\.?([^.\[\]\s]+)|\[(\*|\d+)\])")


def parse_path(path: str) -> list[str | int]:
    """'a.b[*].c[0]' -> ['a','b','*','c',0]. Hata -> ValueError."""
    out: list[str | int] = []
    pos = 0
    path = path.strip()
    while pos < len(path):
        mo = _TOKEN_RE.match(path, pos)
        if not mo or mo.end() == pos:
            raise ValueError(f"yol ayristirilamadi (konum {pos}): {path!r}")
        if mo.group(1) is not None:
            out.append(mo.group(1))
        else:
            out.append("*" if mo.group(2) == "*" else int(mo.group(2)))
        pos = mo.end()
    if not out:
        raise ValueError("bos yol")
    return out


@dataclass
class _PNode:
    kind: str  # "map" | "seq" | "scalar"
    value: Any = None  # scalar degeri veya tum alt yapi (python)
    line: int = 1
    col: int = 1
    items: list | None = None  # seq: [_PNode]; map: [(key_str, _PNode)]


def _from_yaml(node: yaml.Node, ld: yaml.SafeLoader) -> _PNode:
    line, col = node.start_mark.line + 1, node.start_mark.column + 1
    if isinstance(node, yaml.MappingNode):
        items = []
        for k, v in node.value:
            key = ld.construct_object(k, deep=True)
            pn = _from_yaml(v, ld)
            pn.line, pn.col = k.start_mark.line + 1, k.start_mark.column + 1  # anahtarin konumu
            items.append((str(key), pn))
        return _PNode("map", ld.construct_object(node, deep=True), line, col, items)
    if isinstance(node, yaml.SequenceNode):
        return _PNode("seq", ld.construct_object(node, deep=True), line, col,
                      [_from_yaml(x, ld) for x in node.value])
    return _PNode("scalar", ld.construct_object(node, deep=True), line, col)


def _from_plain(obj: Any) -> _PNode:
    if isinstance(obj, dict):
        return _PNode("map", obj, items=[(str(k), _from_plain(v)) for k, v in obj.items()])
    if isinstance(obj, list):
        return _PNode("seq", obj, items=[_from_plain(x) for x in obj])
    return _PNode("scalar", obj)


def _resolve(node: _PNode, segs: list[str | int]) -> list[_PNode]:
    cur = [node]
    for s in segs:
        nxt: list[_PNode] = []
        for n in cur:
            if n.kind == "map":
                for k, v in n.items or []:
                    if s == "*" or (isinstance(s, str) and k == s) or (isinstance(s, int) and k == str(s)):
                        nxt.append(v)
            elif n.kind == "seq":
                if s == "*":
                    nxt.extend(n.items or [])
                elif isinstance(s, int) and s < len(n.items or []):
                    nxt.append(n.items[s])  # type: ignore[index]
        cur = nxt
    return cur


def _op_true(m: Matcher, value: Any) -> bool:
    op, exp = m.op, m.value
    if op == "equals":
        return value == exp
    if op == "not-equals":
        return value != exp
    if op == "contains":
        if isinstance(value, str):
            return str(exp) in value
        if isinstance(value, (list, tuple, dict)):
            return exp in value
        return False
    if op == "regex":
        return isinstance(value, (str, int, float)) and not isinstance(value, bool) \
            and bool(m.value_re.search(str(value)))  # type: ignore[union-attr]
    if op in ("gt", "lt"):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        return value > exp if op == "gt" else value < exp
    return False


def _roots(m: Matcher, ctx: FileContext) -> list[_PNode]:
    nodes = ctx.yaml_nodes
    if nodes is not None:
        try:
            ld = yaml.SafeLoader("")  # is parcacigi basina ayri (thread-safe)
            return [_from_yaml(n, ld) for n in nodes]
        except yaml.YAMLError:
            pass
    if m.type == "json-path":
        data = ctx.json_data
        if data is not _JSON_FAIL:
            return [_from_plain(data)]
    return []


def _m_struct(m: Matcher, ctx: FileContext) -> list[Hit]:
    segs = parse_path(m.path)
    roots = _roots(m, ctx)
    if not roots:
        return []
    hits: list[Hit] = []
    if m.op == "missing":
        # tum belgelerde yol yoksa (belge basina) dosya duzeyinde bulgu
        if any(not _resolve(r, segs) for r in roots):
            hits.append(ctx.file_hit(match=m.path))
        return hits
    for r in roots:
        for n in _resolve(r, segs):
            if m.op == "exists" or _op_true(m, n.value):
                shown = n.value if n.kind == "scalar" else m.path
                hits.append(Hit(line=n.line, column=n.col, match=str(shown)))
    return hits


_RUNNERS = {
    "regex": _m_regex,
    "keyword": _m_keyword,
    "entropy": _m_entropy,
    "path": _m_path,
    "yaml-path": _m_struct,
    "json-path": _m_struct,
}


def run_matcher(m: Matcher, ctx: FileContext) -> list[Hit]:
    """Matcher'in negative bayragini yok sayan ham eslesmeleri."""
    return _RUNNERS[m.type](m, ctx)


# ---------------------------------------------------------------------------
# kural degerlendirme
# ---------------------------------------------------------------------------


def _dedupe(hits: list[Hit]) -> list[Hit]:
    seen, out = set(), []
    for h in sorted(hits, key=lambda h: (h.line, h.column, h.match)):
        k = (h.line, h.column, h.match)
        if k not in seen:
            seen.add(k)
            out.append(h)
    return out


def _call_check(rule: Rule, ctx: FileContext) -> list[Hit]:
    from kalkan.plugins import get_check

    fn = get_check(rule.check or "")
    try:
        npos = len([p for p in inspect.signature(fn).parameters.values()
                    if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)])
    except (TypeError, ValueError):  # pragma: no cover
        npos = 2
    res = fn(ctx, rule.params) if npos >= 2 else fn(ctx)
    hits: list[Hit] = []
    for h in res or []:
        if isinstance(h, dict):
            h = Hit(**h)
        hits.append(h)
    return hits


def evaluate_rule(rule: Rule, ctx: FileContext) -> list[Hit]:
    """Kurali dosyaya uygular. Kapsam (applies_to) cagiran tarafindan kontrol edilir.

    Anlam: pozitif matcher "saglanir" = >=1 eslesme; negative matcher "saglanir" = eslesme YOK.
    - `and`: tum matcher'lar saglanirsa, pozitiflerin eslesmeleri raporlanir (`report: false` olanlar haric:
      onlar yalnizca kosul icin sayilir).
    - `or`: en az biri saglanirsa, saglanan pozitiflerin eslesmeleri raporlanir.
    Rapor edilecek eslesme yoksa ama kosul saglandiysa tek bir dosya duzeyi bulgu uretilir.
    """
    if rule.kind == "python":
        return _dedupe(_call_check(rule, ctx))
    satisfied: list[bool] = []
    hits: list[Hit] = []
    for m in rule.matchers:
        h = run_matcher(m, ctx)
        if m.negative:
            satisfied.append(not h)
        else:
            satisfied.append(bool(h))
            if m.report or rule.condition != "and":  # report:false yalnizca `and` kosulunda anlamli
                hits.extend(h)
    ok = all(satisfied) if rule.condition == "and" else any(satisfied)
    if not ok:
        return []
    return _dedupe(hits) if hits else [ctx.file_hit()]
