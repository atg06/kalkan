"""Python check kayit defteri (OZ-002). IaC / bagimlilik ajanlari bunu kullanir.

Kullanim (ornek, kalkan/plugins/iac_docker.py):

    from kalkan.engine.context import FileContext, Hit
    from kalkan.plugins import register_check

    @register_check("dockerfile_latest_tag")
    def check(ctx: FileContext, params: dict) -> list[Hit]:
        ...
        return [ctx.hit_from_span(start, end)]

Kural YAML'i:  kind: python / check: dockerfile_latest_tag / params: {...}

`kalkan.plugins` altindaki tum modulleri `load_plugins()` otomatik iceri aktarir; yeni
dosya eklemek yeterlidir, baska dosyayi duzenlemeye gerek yoktur.
check imzasi: fn(ctx) veya fn(ctx, params) -> Iterable[Hit | dict]
"""
from __future__ import annotations

import importlib
import pkgutil
from typing import Callable

_CHECKS: dict[str, Callable] = {}
_loaded = False


def register_check(name: str) -> Callable[[Callable], Callable]:
    """Dekoratör: fonksiyonu `name` adiyla python check olarak kaydeder."""

    def deco(fn: Callable) -> Callable:
        old = _CHECKS.get(name)
        if old is not None and (old.__module__, old.__qualname__) != (fn.__module__, fn.__qualname__):
            raise ValueError(f"python check zaten kayitli: {name!r} ({old.__module__})")
        _CHECKS[name] = fn
        return fn

    return deco


def get_check(name: str) -> Callable:
    load_plugins()
    try:
        return _CHECKS[name]
    except KeyError:
        raise KeyError(f"kayitli olmayan python check: {name!r}") from None


def has_check(name: str) -> bool:
    load_plugins()
    return name in _CHECKS


def list_checks() -> list[str]:
    load_plugins()
    return sorted(_CHECKS)


def load_plugins() -> None:
    """kalkan.plugins altindaki tum modulleri bir kez iceri aktarir."""
    global _loaded
    if _loaded:
        return
    for mod in pkgutil.iter_modules(__path__):
        importlib.import_module(f"{__name__}.{mod.name}")
    _loaded = True
