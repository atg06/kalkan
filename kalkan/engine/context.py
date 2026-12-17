"""Dosya baglami (FileContext) ve Hit: matcher'lar ve python check'ler icin ortak tipler. (OZ-002)"""
from __future__ import annotations

import bisect
import json
from dataclasses import dataclass
from functools import cached_property
from pathlib import PurePosixPath
from typing import Any

import yaml

from kalkan.models import Severity


@dataclass
class Hit:
    """Bir matcher/check'in urettigi ham eslesme. Scanner bunu Finding'e cevirir.

    line/column 1-tabanlidir. `match` eslesen (maskelenmemis) metindir.
    `message` verilirse kuralin description'inin yerine gecer; `severity` kural
    siddetini o bulgu icin ezer (python check'ler icin).
    """

    line: int
    column: int = 1
    end_line: int | None = None
    match: str = ""
    snippet: str | None = None
    message: str | None = None
    severity: Severity | None = None


class FileContext:
    """Tek dosyanin metni + yardimcilari. Matcher ve check'ler yalnizca bunu gorur."""

    def __init__(self, relpath: str, text: str, path: str | None = None):
        self.relpath = relpath
        self.path = path or relpath
        self.text = text
        self.name = PurePosixPath(relpath).name
        self.suffix = PurePosixPath(relpath).suffix.lower()

    @classmethod
    def from_path(cls, path: str, relpath: str) -> "FileContext":
        with open(path, "rb") as fh:
            raw = fh.read()
        return cls(relpath, raw.decode("utf-8-sig", errors="replace"), path)

    # -- satir/kolon --------------------------------------------------------
    @cached_property
    def lines(self) -> list[str]:
        return self.text.split("\n")

    @cached_property
    def _starts(self) -> list[int]:
        starts, pos = [0], 0
        for ln in self.lines[:-1]:
            pos += len(ln) + 1
            starts.append(pos)
        return starts

    def offset_to_linecol(self, offset: int) -> tuple[int, int]:
        i = bisect.bisect_right(self._starts, offset) - 1
        return i + 1, offset - self._starts[i] + 1

    def line_text(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1].rstrip("\r")
        return ""

    def hit_from_span(self, start: int, end: int, **kw: Any) -> Hit:
        """[start, end) metin araligindan Hit uretir."""
        line, col = self.offset_to_linecol(start)
        end_line, _ = self.offset_to_linecol(max(start, end - 1)) if end > start else (line, col)
        return Hit(line=line, column=col, end_line=end_line, match=self.text[start:end], **kw)

    def file_hit(self, match: str = "", **kw: Any) -> Hit:
        """Dosya duzeyinde (satir 1) Hit."""
        return Hit(line=1, column=1, match=match or self.relpath, **kw)

    # -- yapisal ayristirma (onbellekli, hata -> None) ------------------------
    @cached_property
    def yaml_nodes(self) -> list | None:
        """yaml.compose_all kok dugumleri (satir isaretleri ile) veya None."""
        try:
            return [n for n in yaml.compose_all(self.text, Loader=yaml.SafeLoader) if n is not None]
        except yaml.YAMLError:
            return None

    @cached_property
    def yaml_docs(self) -> list | None:
        """yaml.safe_load_all sonucu (liste) veya None."""
        try:
            return list(yaml.safe_load_all(self.text))
        except yaml.YAMLError:
            return None

    @cached_property
    def json_data(self) -> Any:
        """json.loads sonucu; hatada `_JSON_FAIL`."""
        try:
            return json.loads(self.text)
        except ValueError:
            return _JSON_FAIL


class _Fail:
    def __repr__(self) -> str:  # pragma: no cover
        return "<JSON_FAIL>"


_JSON_FAIL = _Fail()
