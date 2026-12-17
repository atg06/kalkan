"""Dizin yuruyucu: .gitignore/.kalkanignore, ikili dosya ve boyut atlama. (OZ-001)

Ayrica `glob_to_regex` / `GlobSet` burada yasar; kural scope eslestirmesi de bunu kullanir.
"""
from __future__ import annotations

import os
import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Iterator

DEFAULT_MAX_FILE_SIZE = 2 * 1024 * 1024
BINARY_SNIFF_BYTES = 8192

DEFAULT_EXCLUDE_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "virtualenv",
        "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
        "site-packages", ".eggs", "bower_components", ".terraform", ".kalkan",
    }
)

# Kural test fixture'lari sahte sirlar icerir: varsayilan taramada haric.
FIXTURE_RE = re.compile(r"(?:^|/)rules/[^/]+/tests/")


def _translate(pat: str) -> str:
    i, n, out = 0, len(pat), []
    while i < n:
        c = pat[i]
        if c == "*":
            if pat.startswith("**/", i):
                out.append("(?:.*/)?")
                i += 3
            elif pat.startswith("**", i):
                out.append(".*")
                i += 2
            else:
                out.append("[^/]*")
                i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[":
            j = pat.find("]", i + 2)
            if j == -1:
                out.append(re.escape(c))
                i += 1
            else:
                cls = pat[i + 1 : j].replace("\\", "\\\\")
                if cls.startswith("!"):
                    cls = "^" + cls[1:]
                out.append("[" + cls + "]")
                i = j + 1
        elif c == "\\" and i + 1 < n:
            out.append(re.escape(pat[i + 1]))
            i += 2
        else:
            out.append(re.escape(c))
            i += 1
    return "".join(out)


def glob_to_regex(pattern: str, anchored: bool = False) -> re.Pattern[str]:
    """gitignore benzeri glob -> regex. anchored=False: her derinlikte eslesir."""
    body = _translate(pattern)
    if anchored or pattern.startswith("**/"):
        return re.compile("^" + body + "$")
    return re.compile("^(?:.*/)?" + body + "$")


class GlobSet:
    """Yuzen (her derinlikte eslesen) glob listesi; scope.globs/exclude icin."""

    def __init__(self, patterns: Iterable[str]):
        self.patterns = list(patterns)
        self._res = [glob_to_regex(p.lstrip("/")) for p in self.patterns]

    def __bool__(self) -> bool:
        return bool(self._res)

    def match(self, relpath: str) -> bool:
        return any(r.match(relpath) for r in self._res)


@dataclass
class _IgnorePattern:
    regex: re.Pattern[str]
    negate: bool
    dir_only: bool


class IgnoreSet:
    """Tek bir ignore dosyasi (.gitignore / .kalkanignore). `base` kok'e goreli dizin."""

    def __init__(self, patterns: Iterable[str], base: str = ""):
        self.base = base.strip("/")
        self._pats: list[_IgnorePattern] = []
        for raw in patterns:
            line = raw.rstrip("\r\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            line = line.rstrip() if not line.endswith("\\ ") else line
            negate = line.startswith("!")
            if negate:
                line = line[1:]
            dir_only = line.endswith("/")
            line = line.rstrip("/")
            if not line:
                continue
            anchored = "/" in line
            line = line.lstrip("/")
            self._pats.append(_IgnorePattern(glob_to_regex(line, anchored), negate, dir_only))

    @classmethod
    def from_file(cls, path: str, base: str = "") -> "IgnoreSet | None":
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                return cls(fh.read().splitlines(), base)
        except OSError:
            return None

    def match(self, relpath: str, is_dir: bool) -> bool | None:
        """True=yoksay, False=negasyonla geri alindi, None=kural yok."""
        if self.base:
            if not relpath.startswith(self.base + "/"):
                return None
            relpath = relpath[len(self.base) + 1 :]
        result: bool | None = None
        for p in self._pats:
            if p.dir_only and not is_dir:
                continue
            if p.regex.match(relpath):
                result = not p.negate
        return result


@dataclass(frozen=True)
class FileEntry:
    path: str  # mutlak yol
    relpath: str  # kok'e goreli, POSIX
    size: int


def is_binary_bytes(chunk: bytes) -> bool:
    return b"\x00" in chunk


class Walker:
    """Deterministik (siralanmis) dizin yuruyucu.

    `skipped` -> Counter(neden -> dosya sayisi); `pruned_dirs` -> atlanan dizin sayisi.
    """

    def __init__(
        self,
        root: str,
        *,
        max_file_size: int = DEFAULT_MAX_FILE_SIZE,
        use_gitignore: bool = True,
        use_kalkanignore: bool = True,
        extra_ignore: Iterable[str] = (),
        exclude_dirs: Iterable[str] = DEFAULT_EXCLUDE_DIRS,
        include_fixtures: bool = False,
    ):
        self.root = os.path.abspath(root)
        self.max_file_size = max_file_size
        self.use_gitignore = use_gitignore
        self.use_kalkanignore = use_kalkanignore
        self.extra_ignore = list(extra_ignore)
        self.exclude_dirs = frozenset(exclude_dirs)
        self.include_fixtures = include_fixtures
        self.skipped: Counter[str] = Counter()
        self.pruned_dirs = 0

    # -- yardimcilar --------------------------------------------------------
    def _is_fixture(self, abspath: str, is_dir: bool) -> bool:
        p = abspath.replace(os.sep, "/")
        if is_dir:
            p += "/"
        return bool(FIXTURE_RE.search(p))

    def _ignored(self, sets: list[IgnoreSet], rel: str, is_dir: bool) -> bool:
        verdict = False
        for s in sets:
            r = s.match(rel, is_dir)
            if r is not None:
                verdict = r
        return verdict

    def _classify_file(self, path: str) -> tuple[str | None, int]:
        """(atlama_nedeni | None, boyut)"""
        try:
            if os.path.islink(path):
                return "symlink", 0
            size = os.stat(path).st_size
            if size == 0:
                return "empty", 0
            if size > self.max_file_size:
                return "too_large", size
            with open(path, "rb") as fh:
                if is_binary_bytes(fh.read(BINARY_SNIFF_BYTES)):
                    return "binary", size
            return None, size
        except OSError:
            return "unreadable", 0

    # -- ana dongu ----------------------------------------------------------
    def walk(self) -> Iterator[FileEntry]:
        if os.path.isfile(self.root):
            reason, size = self._classify_file(self.root)
            if reason:
                self.skipped[reason] += 1
            else:
                yield FileEntry(self.root, os.path.basename(self.root), size)
            return
        base_sets: list[IgnoreSet] = []
        if self.extra_ignore:
            base_sets.append(IgnoreSet(self.extra_ignore))
        yield from self._walk_dir(self.root, "", base_sets)

    def _walk_dir(self, abs_dir: str, rel_dir: str, sets: list[IgnoreSet]) -> Iterator[FileEntry]:
        sets = list(sets)
        if self.use_gitignore:
            s = IgnoreSet.from_file(os.path.join(abs_dir, ".gitignore"), rel_dir)
            if s:
                sets.append(s)
        if self.use_kalkanignore:
            s = IgnoreSet.from_file(os.path.join(abs_dir, ".kalkanignore"), rel_dir)
            if s:
                sets.append(s)
        try:
            with os.scandir(abs_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            self.skipped["unreadable"] += 1
            return
        for e in entries:
            rel = f"{rel_dir}/{e.name}" if rel_dir else e.name
            try:
                is_dir = e.is_dir(follow_symlinks=False)
            except OSError:
                self.skipped["unreadable"] += 1
                continue
            if is_dir:
                if e.name in self.exclude_dirs or e.name.endswith(".egg-info"):
                    self.pruned_dirs += 1
                    continue
                if not self.include_fixtures and self._is_fixture(e.path, True):
                    self.pruned_dirs += 1
                    continue
                if self._ignored(sets, rel, True):
                    self.pruned_dirs += 1
                    continue
                yield from self._walk_dir(e.path, rel, sets)
                continue
            if e.is_symlink():
                self.skipped["symlink"] += 1
                continue
            if not e.is_file(follow_symlinks=False):
                continue
            if not self.include_fixtures and self._is_fixture(e.path, False):
                self.skipped["fixture"] += 1
                continue
            if self._ignored(sets, rel, False):
                self.skipped["ignored"] += 1
                continue
            reason, size = self._classify_file(e.path)
            if reason:
                self.skipped[reason] += 1
                continue
            yield FileEntry(e.path, rel, size)


def walk(root: str, **kwargs) -> list[FileEntry]:
    """Kolaylik: tum dosyalari liste olarak dondurur."""
    return list(Walker(root, **kwargs).walk())
