"""OZ-011: proje yapilandirmasi (.kalkan.yaml) ve kural secim yardimcilari.

Anahtarlar: severity, fail-on, exclude, disable-rules, rules-dir, format.
CLI bayraklari yapilandirmayi ezer. Gecersiz yapilandirma `ConfigHatasi` (CLI cikis kodu 2).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

import yaml

from kalkan.models import SEVERITY_NAMES

CONFIG_NAME = ".kalkan.yaml"
IGNORE_NAME = ".kalkanignore"
KEYS = {"severity", "fail-on", "exclude", "disable-rules", "rules-dir", "format"}


class ConfigHatasi(Exception):
    pass


@dataclass
class Config:
    path: str = ""
    severity: str | None = None
    fail_on: str | None = None
    exclude: list[str] = field(default_factory=list)
    disable_rules: list[str] = field(default_factory=list)
    rules_dirs: list[str] = field(default_factory=list)
    format: str | None = None


def config_dir_for(path: str) -> str:
    p = os.path.abspath(path)
    return p if os.path.isdir(p) else os.path.dirname(p)


def _str_list(path: str, key: str, v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return list(v)
    raise ConfigHatasi(f"{path}: '{key}' metin listesi olmali")


def load_config(file: str, formats: Iterable[str] = ()) -> Config:
    try:
        with open(file, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except OSError as e:
        raise ConfigHatasi(f"{file}: okunamadi: {e}") from None
    except yaml.YAMLError as e:
        raise ConfigHatasi(f"{file}: gecersiz YAML: {e}") from None
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigHatasi(f"{file}: kok bir eslem (mapping) olmali")
    unknown = sorted(set(map(str, data)) - KEYS)
    if unknown:
        raise ConfigHatasi(f"{file}: bilinmeyen anahtar(lar): {', '.join(unknown)} (gecerli: {', '.join(sorted(KEYS))})")
    cfg = Config(path=os.path.abspath(file))
    base = os.path.dirname(cfg.path)
    for key in ("severity", "fail-on"):
        v = data.get(key)
        if v is not None:
            if not isinstance(v, str) or v.lower() not in SEVERITY_NAMES:
                raise ConfigHatasi(f"{file}: '{key}' gecersiz: {v!r} (gecerli: {', '.join(SEVERITY_NAMES)})")
            setattr(cfg, key.replace("-", "_"), v.lower())
    fmt = data.get("format")
    if fmt is not None:
        formats = list(formats)
        if not isinstance(fmt, str) or (formats and fmt not in formats):
            raise ConfigHatasi(f"{file}: 'format' gecersiz: {fmt!r} (gecerli: {', '.join(formats)})")
        cfg.format = fmt
    cfg.exclude = _str_list(file, "exclude", data.get("exclude"))
    cfg.disable_rules = [x.upper() for x in _str_list(file, "disable-rules", data.get("disable-rules"))]
    for d in _str_list(file, "rules-dir", data.get("rules-dir")):
        full = d if os.path.isabs(d) else os.path.join(base, d)
        if not os.path.isdir(full):
            raise ConfigHatasi(f"{file}: rules-dir bulunamadi: {d}")
        cfg.rules_dirs.append(full)
    return cfg


def find_config(path: str, explicit: str | None = None, formats: Iterable[str] = ()) -> Config | None:
    """`explicit` verilmisse onu, yoksa taranan dizindeki .kalkan.yaml'i yukler (ust dizinlere bakmaz)."""
    if explicit:
        return load_config(explicit, formats)
    cand = os.path.join(config_dir_for(path), CONFIG_NAME)
    return load_config(cand, formats) if os.path.isfile(cand) else None


def select_rules(rules: Sequence, disable: Iterable[str] = (), enable_only: Iterable[str] = ()) -> list:
    """--disable-rule ID ve --enable-only TAG/ID uygular (buyuk/kucuk harf duyarsiz)."""
    dis = {x.strip().upper() for x in disable}
    only = {x.strip().lower() for x in enable_only}
    out = []
    for r in rules:
        if r.id.upper() in dis:
            continue
        if only and r.id.lower() not in only and not (only & {t.lower() for t in r.tags}):
            continue
        out.append(r)
    return out
