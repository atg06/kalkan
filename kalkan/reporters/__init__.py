"""Raporlayici kayit defteri (OZ-009/OZ-011).

Yeni raporlayici eklemek icin `kalkan/reporters/<ad>.py` olusturun (baska dosyaya dokunmayin;
`load_reporters()` paketteki tum modulleri otomatik iceri aktarir):

    from kalkan.models import ScanResult
    from kalkan.reporters import ReportOptions, register_reporter

    @register_reporter("sarif")
    def render(result: ScanResult, options: ReportOptions) -> str:
        ...
        return metin          # CLI bunu stdout'a ya da --output dosyasina yazar

Imza: fn(result: ScanResult, options: ReportOptions) -> str
Sirlar Finding.match/snippet icinde zaten maskelidir; raporlayici ek bir sey yapmaz.
"""
from __future__ import annotations

import importlib
import pkgutil
from dataclasses import dataclass, field
from typing import Any, Callable

from kalkan.models import ScanResult


@dataclass
class ReportOptions:
    color: bool = False  # yalnizca terminal icin anlamli
    tool_version: str = ""
    root: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


Reporter = Callable[[ScanResult, ReportOptions], str]
_REPORTERS: dict[str, Reporter] = {}
_loaded = False


def register_reporter(name: str) -> Callable[[Reporter], Reporter]:
    def deco(fn: Reporter) -> Reporter:
        old = _REPORTERS.get(name)
        if old is not None and (old.__module__, old.__qualname__) != (fn.__module__, fn.__qualname__):
            raise ValueError(f"raporlayici zaten kayitli: {name!r} ({old.__module__})")
        _REPORTERS[name] = fn
        return fn

    return deco


def load_reporters() -> None:
    global _loaded
    if _loaded:
        return
    for mod in pkgutil.iter_modules(__path__):
        importlib.import_module(f"{__name__}.{mod.name}")
    _loaded = True


def get_reporter(name: str) -> Reporter:
    load_reporters()
    try:
        return _REPORTERS[name]
    except KeyError:
        raise KeyError(f"bilinmeyen raporlayici: {name!r} (kayitli: {', '.join(list_reporters())})") from None


def list_reporters() -> list[str]:
    load_reporters()
    return sorted(_REPORTERS)
