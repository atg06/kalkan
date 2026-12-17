"""YAML kural yukleyici + sema dogrulayici. (OZ-002)

Hatali kuralda `KuralHatasi` dosya + alan + kural kimligi ile firlatilir.
Bir YAML dosyasi: tek kural (mapping), `---` ile ayrilmis birden cok belge,
veya `rules:` anahtari altinda liste olabilir.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Iterable

import yaml

from kalkan.engine.rule import (
    CHARSETS, LANGUAGE_GLOBS, MATCHER_TYPES, OPS, RULE_ID_RE, KuralHatasi, Matcher, Rule,
)
from kalkan.models import Severity
from kalkan.plugins import has_check

RULE_SUFFIXES = (".yaml", ".yml")
CATEGORY_RE = re.compile(r"^[a-z][a-z0-9_-]*$")

_TOP_KEYS = {"id", "info", "category", "scope", "matchers", "matchers-condition", "mask",
             "kind", "check", "params", "metadata"}
_INFO_KEYS = {"name", "severity", "description", "remediation", "references", "tags", "cwe", "author"}
_SCOPE_KEYS = {"globs", "exclude", "languages"}
_COMMON = {"type", "negative", "report"}
_MATCHER_KEYS = {
    "regex": _COMMON | {"regex", "group", "case-insensitive", "dotall"},
    "keyword": _COMMON | {"words", "case-insensitive"},
    "entropy": _COMMON | {"min", "min-length", "charset", "group-of", "group"},
    "path": _COMMON | {"globs", "regex"},
    "yaml-path": _COMMON | {"path", "op", "value"},
    "json-path": _COMMON | {"path", "op", "value"},
}


def builtin_rules_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "rules"


class _Ctx:
    def __init__(self, file: str, rule_id: str | None = None):
        self.file = file
        self.rule_id = rule_id

    def err(self, field: str, msg: str) -> KuralHatasi:
        return KuralHatasi(msg, file=self.file, field=field, rule_id=self.rule_id)


def _str_list(c: _Ctx, data: dict, key: str, field: str) -> list[str]:
    v = data.get(key)
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise c.err(field, "metin listesi olmali")
    return list(v)


def _unknown(c: _Ctx, data: dict, allowed: set[str], prefix: str) -> None:
    for k in data:
        if k not in allowed:
            raise c.err(f"{prefix}{k}", f"bilinmeyen alan (gecerli: {', '.join(sorted(allowed))})")


def _compile(c: _Ctx, field: str, pattern: Any, flags: int = 0) -> re.Pattern[str]:
    if not isinstance(pattern, str) or not pattern:
        raise c.err(field, "bos olmayan regex metni olmali")
    try:
        return re.compile(pattern, flags | re.MULTILINE)
    except re.error as e:
        raise c.err(field, f"gecersiz regex: {e}") from None


def _regex_list(c: _Ctx, d: dict, key: str, field: str, flags: int) -> list[re.Pattern[str]]:
    v = d.get(key)
    if v is None:
        return []
    items = [v] if isinstance(v, str) else v
    if not isinstance(items, list) or not items:
        raise c.err(field, "bos olmayan regex listesi olmali")
    return [_compile(c, f"{field}[{i}]", p, flags) for i, p in enumerate(items)]


def _validate_group(c: _Ctx, field: str, group: Any, pats: list[re.Pattern[str]]) -> int | str:
    if isinstance(group, bool) or not isinstance(group, (int, str)):
        raise c.err(field, "grup sayi veya ad olmali")
    for p in pats:
        if isinstance(group, int) and not 0 <= group <= p.groups:
            raise c.err(field, f"grup {group} yok (regex {p.groups} grup iceriyor): {p.pattern!r}")
        if isinstance(group, str) and group not in p.groupindex:
            raise c.err(field, f"adli grup {group!r} yok: {p.pattern!r}")
    return group


def _parse_matcher(c: _Ctx, i: int, d: Any) -> Matcher:
    f = f"matchers[{i}]"
    if not isinstance(d, dict):
        raise c.err(f, "matcher bir mapping olmali")
    t = d.get("type")
    if t not in MATCHER_TYPES:
        raise c.err(f"{f}.type", f"gecersiz matcher turu {t!r} (gecerli: {', '.join(MATCHER_TYPES)})")
    _unknown(c, d, _MATCHER_KEYS[t], f"{f}.")
    neg = d.get("negative", False)
    if not isinstance(neg, bool):
        raise c.err(f"{f}.negative", "true/false olmali")
    rep = d.get("report", True)
    if not isinstance(rep, bool):
        raise c.err(f"{f}.report", "true/false olmali")
    ci = d.get("case-insensitive", False)
    if not isinstance(ci, bool):
        raise c.err(f"{f}.case-insensitive", "true/false olmali")
    m = Matcher(type=t, negative=neg, case_insensitive=ci, report=rep)
    flags = re.IGNORECASE if ci else 0

    if t == "regex":
        if "regex" not in d:
            raise c.err(f"{f}.regex", "zorunlu alan eksik")
        if d.get("dotall") is True:
            flags |= re.DOTALL
        m.regex = _regex_list(c, d, "regex", f"{f}.regex", flags)
        m.group = _validate_group(c, f"{f}.group", d.get("group", 0), m.regex)
    elif t == "keyword":
        words = d.get("words")
        if not isinstance(words, list) or not words or not all(isinstance(w, str) and w for w in words):
            raise c.err(f"{f}.words", "bos olmayan metin listesi zorunlu")
        m.words = list(words)
    elif t == "entropy":
        mn = d.get("min")
        if isinstance(mn, bool) or not isinstance(mn, (int, float)) or not 0 < mn <= 8:
            raise c.err(f"{f}.min", "0 ile 8 arasinda sayi zorunlu (bit/karakter)")
        m.min_entropy = float(mn)
        ml = d.get("min-length", 8)
        if isinstance(ml, bool) or not isinstance(ml, int) or ml < 1:
            raise c.err(f"{f}.min-length", "pozitif tam sayi olmali")
        m.min_length = ml
        cs = d.get("charset", "any")
        if cs not in CHARSETS:
            raise c.err(f"{f}.charset", f"gecersiz charset {cs!r} (gecerli: {', '.join(CHARSETS)})")
        m.charset = cs
        m.group_of = _regex_list(c, d, "group-of", f"{f}.group-of", 0)
        m.group = _validate_group(c, f"{f}.group", d.get("group", 0), m.group_of) if m.group_of else 0
    elif t == "path":
        m.globs = _str_list(c, d, "globs", f"{f}.globs")
        m.regex = _regex_list(c, d, "regex", f"{f}.regex", flags)
        if not m.globs and not m.regex:
            raise c.err(f, "path matcher icin 'globs' veya 'regex' zorunlu")
        m.__post_init__()
    else:  # yaml-path / json-path
        p = d.get("path")
        if not isinstance(p, str) or not p.strip():
            raise c.err(f"{f}.path", "bos olmayan yol (ornek: spec.containers[*].image) zorunlu")
        from kalkan.engine.matcher import parse_path  # gec iceri aktarim: dongu onleme

        try:
            parse_path(p)
        except ValueError as e:
            raise c.err(f"{f}.path", str(e)) from None
        m.path = p
        op = d.get("op", "exists")
        if op not in OPS:
            raise c.err(f"{f}.op", f"gecersiz op {op!r} (gecerli: {', '.join(OPS)})")
        m.op = op
        if op in ("exists", "missing"):
            if "value" in d:
                raise c.err(f"{f}.value", f"'{op}' op'u deger almaz")
        else:
            if "value" not in d:
                raise c.err(f"{f}.value", f"'{op}' op'u icin 'value' zorunlu")
            m.value = d["value"]
            if op in ("gt", "lt") and (isinstance(m.value, bool) or not isinstance(m.value, (int, float))):
                raise c.err(f"{f}.value", f"'{op}' icin sayi olmali")
            if op == "regex":
                m.value_re = _compile(c, f"{f}.value", m.value, flags)
    return m


def parse_rule(data: Any, file: str, default_category: str | None = None) -> Rule:
    """Ham YAML mapping'ini dogrulayip Rule'a cevirir."""
    c = _Ctx(file)
    if not isinstance(data, dict):
        raise c.err("(kok)", "kural bir mapping olmali")
    rid = data.get("id")
    if isinstance(rid, str):
        c.rule_id = rid
    if not isinstance(rid, str) or not RULE_ID_RE.match(rid):
        raise c.err("id", f"BUYUK-HARF-TIRE bicimli kimlik zorunlu (ornek: SEC-AWS-001), bulundu: {rid!r}")
    _unknown(c, data, _TOP_KEYS, "")

    info = data.get("info")
    if not isinstance(info, dict):
        raise c.err("info", "zorunlu mapping eksik")
    _unknown(c, info, _INFO_KEYS, "info.")
    name = info.get("name")
    if not isinstance(name, str) or not name.strip():
        raise c.err("info.name", "bos olmayan metin zorunlu")
    if "severity" not in info:
        raise c.err("info.severity", "zorunlu alan eksik")
    try:
        sev = Severity.parse(info["severity"]) if isinstance(info["severity"], str) else None
        if sev is None:
            raise ValueError(f"metin olmali: {info['severity']!r}")
    except ValueError as e:
        raise c.err("info.severity", str(e)) from None
    for k in ("description", "remediation"):
        if k in info and not isinstance(info[k], str):
            raise c.err(f"info.{k}", "metin olmali")

    category = data.get("category", default_category)
    if not isinstance(category, str) or not CATEGORY_RE.match(category):
        raise c.err("category", f"kucuk-harf kategori adi zorunlu (ornek: secrets), bulundu: {category!r}")

    scope = data.get("scope", {}) or {}
    if not isinstance(scope, dict):
        raise c.err("scope", "mapping olmali")
    _unknown(c, scope, _SCOPE_KEYS, "scope.")
    globs = _str_list(c, scope, "globs", "scope.globs")
    exclude = _str_list(c, scope, "exclude", "scope.exclude")
    languages = _str_list(c, scope, "languages", "scope.languages")
    for lang in languages:
        if lang not in LANGUAGE_GLOBS:
            raise c.err("scope.languages", f"bilinmeyen dil {lang!r} (gecerli: {', '.join(sorted(LANGUAGE_GLOBS))})")

    kind = data.get("kind", "yaml")
    if kind not in ("yaml", "python"):
        raise c.err("kind", f"'yaml' veya 'python' olmali, bulundu: {kind!r}")
    cond = data.get("matchers-condition", "or")
    if cond not in ("and", "or"):
        raise c.err("matchers-condition", f"'and' veya 'or' olmali, bulundu: {cond!r}")
    mask = data.get("mask", False)
    if not isinstance(mask, bool):
        raise c.err("mask", "true/false olmali")

    matchers: list[Matcher] = []
    check = None
    params = data.get("params", {}) or {}
    if not isinstance(params, dict):
        raise c.err("params", "mapping olmali")
    if kind == "python":
        check = data.get("check")
        if not isinstance(check, str) or not check:
            raise c.err("check", "kind: python icin kayitli check adi zorunlu")
        if "matchers" in data:
            raise c.err("matchers", "kind: python kuralinda matchers kullanilamaz")
        if not has_check(check):
            raise c.err("check", f"kayitli olmayan python check: {check!r} (kalkan/plugins altinda @register_check ile kaydedin)")
    else:
        if "check" in data or "params" in data:
            raise c.err("check" if "check" in data else "params", "yalnizca kind: python icin gecerli")
        raw = data.get("matchers")
        if not isinstance(raw, list) or not raw:
            raise c.err("matchers", "en az bir matcher iceren liste zorunlu")
        matchers = [_parse_matcher(c, i, m) for i, m in enumerate(raw)]

    return Rule(
        id=rid, name=name.strip(), severity=sev, category=category,
        description=(info.get("description") or "").strip(),
        remediation=(info.get("remediation") or "").strip(),
        references=_str_list(c, info, "references", "info.references"),
        tags=_str_list(c, info, "tags", "info.tags"),
        cwe=_str_list(c, info, "cwe", "info.cwe"),
        globs=globs, exclude=exclude, languages=languages, matchers=matchers,
        condition=cond, mask=mask, kind=kind, check=check, params=params, source=file,
    )


def load_rule_file(path: str | os.PathLike, default_category: str | None = None) -> list[Rule]:
    path = str(path)
    try:
        with open(path, encoding="utf-8") as fh:
            docs = list(yaml.safe_load_all(fh))
    except yaml.YAMLError as e:
        raise KuralHatasi(f"gecersiz YAML: {str(e).splitlines()[0] if str(e) else e}", file=path) from None
    except (OSError, UnicodeDecodeError) as e:
        raise KuralHatasi(f"dosya okunamadi: {e}", file=path) from None
    rules: list[Rule] = []
    for doc in docs:
        if doc is None:
            continue
        if isinstance(doc, dict) and set(doc) == {"rules"}:
            if not isinstance(doc["rules"], list):
                raise KuralHatasi("'rules' liste olmali", file=path, field="rules")
            items = doc["rules"]
        else:
            items = [doc]
        rules.extend(parse_rule(it, path, default_category) for it in items)
    if not rules:
        raise KuralHatasi("dosyada kural yok", file=path)
    return rules


def _iter_rule_files(directory: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(directory):
        dirnames[:] = sorted(d for d in dirnames if d != "tests" and not d.startswith("."))
        for fn in sorted(filenames):
            if fn.endswith(RULE_SUFFIXES):
                yield Path(dirpath) / fn


def load_rules_dir(directory: str | os.PathLike) -> list[Rule]:
    """Dizindeki tum kurallari yukler (`tests/` dizinleri atlanir).

    Kategori YAML'da yoksa dizin altindaki ilk klasorun adi kullanilir.
    """
    directory = Path(directory)
    if not directory.is_dir():
        raise KuralHatasi("kural dizini bulunamadi", file=str(directory))
    out: list[Rule] = []
    for f in _iter_rule_files(directory):
        rel = f.relative_to(directory)
        default_cat = rel.parts[0] if len(rel.parts) > 1 else "custom"
        out.extend(load_rule_file(f, default_cat))
    return out


def check_duplicates(rules: Iterable[Rule]) -> None:
    seen: dict[str, Rule] = {}
    for r in rules:
        if r.id in seen:
            raise KuralHatasi(
                f"yinelenen kural kimligi (ilk tanim: {seen[r.id].source})",
                file=r.source, field="id", rule_id=r.id,
            )
        seen[r.id] = r


def load_rules(rules_dirs: Iterable[str | os.PathLike] = (), *, builtin: bool = True,
               categories: Iterable[str] | None = None) -> list[Rule]:
    """Yerlesik + ek dizinlerdeki kurallari yukler, yinelenen ID'yi reddeder, ID'ye gore siralar."""
    rules: list[Rule] = []
    if builtin:
        rules.extend(load_rules_dir(builtin_rules_dir()))
    for d in rules_dirs:
        rules.extend(load_rules_dir(d))
    check_duplicates(rules)
    if categories:
        cats = set(categories)
        rules = [r for r in rules if r.category in cats]
    return sorted(rules, key=lambda r: r.id)
