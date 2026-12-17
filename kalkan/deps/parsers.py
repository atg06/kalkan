"""Kilit dosyasi / manifest ayristiricilari. (OZ-006)

Cikti: Package(ecosystem, name, version, file, line). Ekosistem adlari OSV ile ayni:
PyPI, npm, Go, crates.io, Packagist, RubyGems. Hatali/bozuk dosyada bos liste doner (tarama dusmez).
Ag erisimi yok.
"""
from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Callable

PYPI, NPM, GO, CARGO, COMPOSER, GEM = "PyPI", "npm", "Go", "crates.io", "Packagist", "RubyGems"


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str
    file: str
    line: int = 1
    kind: str = "registry"   # registry | git | url | path
    pinned: bool = True      # surum tam sabitlenmis mi (requirements/manifest icin anlamli)
    spec: str = ""           # ham gereksinim metni (varsa)
    dev: bool = False

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.ecosystem, self.name, self.version)


def normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def classify_source(url: str) -> str:
    u = (url or "").strip().lower()
    if u.startswith(("git+", "git://", "git@", "ssh://git", "github:", "gitlab:", "bitbucket:", "gist:")):
        return "git"
    if u.endswith(".git") or ".git#" in u:
        return "git"
    if u.startswith(("http://", "https://")):
        return "url"
    if u.startswith(("file:", "link:", "workspace:", "./", "../", "/", "~/")):
        return "path"
    return "registry"


def _is_git_shorthand(spec: str) -> bool:
    """npm 'user/repo' veya 'user/repo#ref' kisaltmasi."""
    return bool(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:#.+)?", spec))


class _LineFinder:
    """Metinde ardisik arama: ayni anahtar tekrarlansa da imlec ilerler; bulunamazsa bastan dener."""

    def __init__(self, text: str):
        self.lines = text.split("\n")
        self.cur = 0

    def find(self, needle: str, from_start: bool = False) -> int:
        start = 0 if from_start else self.cur
        for i in range(start, len(self.lines)):
            if needle in self.lines[i]:
                self.cur = i
                return i + 1
        if not from_start:
            return self.find(needle, True) if start else 1
        return 1


# -- Python --------------------------------------------------------------------
_REQ_NAME = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$")


def parse_requirements(text: str, file: str = "requirements.txt") -> list[Package]:
    out: list[Package] = []
    raw = text.split("\n")
    i = 0
    while i < len(raw):
        start = i + 1
        line = raw[i].rstrip("\r")
        # satir devami
        while line.endswith("\\") and i + 1 < len(raw):
            i += 1
            line = line[:-1] + " " + raw[i].strip()
        i += 1
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if not line or line.startswith("-"):
            if line.startswith(("-e ", "--editable")):
                rest = line.split(None, 1)[1] if " " in line else ""
                _req_vcs(rest, start, file, out)
            continue  # -r/-c/--index-url/--hash vb. atla
        _req_vcs(line, start, file, out)
    return out


def _req_vcs(line: str, lineno: int, file: str, out: list[Package]) -> None:
    line = re.split(r"\s+--", line, maxsplit=1)[0].split(";", 1)[0].strip()
    if not line:
        return
    # dogrudan URL / VCS (egg adi ile)
    if re.match(r"^(git\+|git://|https?://|ssh://|file:|\.{0,2}/)", line):
        m = re.search(r"#egg=([A-Za-z0-9._-]+)", line)
        name = m.group(1) if m else line.split("#")[0].rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
        out.append(Package(PYPI, normalize_pypi(name), "", file, lineno, classify_source(line), False, line))
        return
    m = _REQ_NAME.match(line)
    if not m:
        return
    name, rest = m.group(1), m.group(3).strip()
    rest = rest.split(";", 1)[0].strip()
    if rest.startswith("@"):  # PEP 508 dogrudan referans
        url = rest[1:].strip()
        out.append(Package(PYPI, normalize_pypi(name), "", file, lineno, classify_source(url), False, line))
        return
    pm = re.fullmatch(r"===?\s*([A-Za-z0-9_.!+*-]+)", rest.split(",")[0].strip()) if rest and "," not in rest else None
    if pm and "*" not in pm.group(1):
        out.append(Package(PYPI, normalize_pypi(name), pm.group(1), file, lineno, "registry", True, line))
    else:
        out.append(Package(PYPI, normalize_pypi(name), "", file, lineno, "registry", False, line))


def _toml_lock_packages(text: str, file: str, eco: str, *, source_key: str = "source") -> list[Package]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    lf = _LineFinder(text)
    out = []
    for pkg in data.get("package", []):
        name, ver = pkg.get("name"), pkg.get("version")
        if not name or not ver:
            continue
        line = lf.find(f'name = "{name}"')
        src = pkg.get(source_key)
        kind = "registry"
        if isinstance(src, dict):
            t = str(src.get("type", "")).lower()
            kind = "git" if t == "git" else "path" if t in ("directory", "file", "path") else "url" if t == "url" else "registry"
        elif isinstance(src, str):
            s = src.lower()
            if s.startswith("git+"):
                kind = "git"
            elif not s.startswith(("registry+", "sparse+")):
                kind = classify_source(s)
            if kind == "path":
                continue
        elif eco == CARGO:
            continue  # kaynaksiz = calisma alani uyesi / yerel
        out.append(Package(eco, normalize_pypi(name) if eco == PYPI else name, str(ver), file, line, kind, True))
    return out


def parse_poetry_lock(text: str, file: str = "poetry.lock") -> list[Package]:
    return _toml_lock_packages(text, file, PYPI)


def parse_cargo_lock(text: str, file: str = "Cargo.lock") -> list[Package]:
    return _toml_lock_packages(text, file, CARGO)


def parse_pipfile_lock(text: str, file: str = "Pipfile.lock") -> list[Package]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    lf = _LineFinder(text)
    out = []
    for section, dev in (("default", False), ("develop", True)):
        sec = data.get(section) or {}
        if not isinstance(sec, dict):
            continue
        lf.find(f'"{section}"', True)
        for name, meta in sec.items():
            if not isinstance(meta, dict):
                continue
            line = lf.find(f'"{name}"')
            if "git" in meta:
                out.append(Package(PYPI, normalize_pypi(name), str(meta.get("ref", "")), file, line, "git", False, meta["git"], dev))
                continue
            if "path" in meta or meta.get("editable"):
                continue
            ver = str(meta.get("version", "")).lstrip("=")
            if ver:
                out.append(Package(PYPI, normalize_pypi(name), ver, file, line, "registry", True, "", dev))
    return out


# -- npm -----------------------------------------------------------------------
def parse_package_lock(text: str, file: str = "package-lock.json") -> list[Package]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    lf = _LineFinder(text)
    out: list[Package] = []
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):  # v2/v3
        for key, meta in pkgs.items():
            if key == "" or not isinstance(meta, dict) or meta.get("link"):
                continue
            if "node_modules/" not in key:
                continue  # calisma alani uyesi
            name = meta.get("name") or key.rsplit("node_modules/", 1)[1]
            ver = meta.get("version")
            if not ver:
                continue
            kind = classify_source(meta.get("resolved", "")) if meta.get("resolved") else "registry"
            if kind == "url":
                kind = "registry"
            out.append(Package(NPM, name, str(ver), file, lf.find(f'"{key}"'), kind, True, "", bool(meta.get("dev"))))
        if out or data.get("lockfileVersion", 0) >= 2 and "dependencies" not in data:
            return out
    deps = data.get("dependencies")
    if isinstance(deps, dict):  # v1
        def walk(d: dict) -> None:
            for name, meta in d.items():
                if not isinstance(meta, dict):
                    continue
                ver = str(meta.get("version", ""))
                line = lf.find(f'"{name}"')
                kind = "registry"
                for cand in (ver, str(meta.get("resolved", ""))):
                    if classify_source(cand) == "git":
                        kind = "git"
                if ver and (kind == "git" or re.match(r"^\d", ver)):
                    out.append(Package(NPM, name, ver, file, line, kind, True, "", bool(meta.get("dev"))))
                if isinstance(meta.get("dependencies"), dict):
                    walk(meta["dependencies"])
        walk(deps)
    return out


def parse_package_json(text: str, file: str = "package.json") -> list[Package]:
    """Manifest (kilit degil): surum araligi verilir; yalnizca kaynak turu/yazim denetimi icin."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    lf = _LineFinder(text)
    out = []
    for section, dev in (("dependencies", False), ("devDependencies", True), ("optionalDependencies", False)):
        sec = data.get(section)
        if not isinstance(sec, dict):
            continue
        lf.find(f'"{section}"', True)
        for name, spec in sec.items():
            spec = str(spec)
            line = lf.find(f'"{name}"')
            kind = classify_source(spec)
            if kind == "registry" and _is_git_shorthand(spec):
                kind = "git"
            if kind == "registry" and spec.startswith("npm:"):
                kind = "registry"
            exact = bool(re.fullmatch(r"=?v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", spec))
            out.append(Package(NPM, name, spec.lstrip("=v") if exact else "", file, line, kind, exact, spec, dev))
    return out


_YARN_HEAD = re.compile(r'^("?)(?P<specs>[^\s#].*?)\1:\s*$')


def _yarn_name(spec: str) -> str:
    spec = spec.strip().strip('"')
    at = spec.rfind("@")
    name = spec[:at] if at > 0 else spec
    return name


def parse_yarn_lock(text: str, file: str = "yarn.lock") -> list[Package]:
    out: list[Package] = []
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        ln = lines[i].rstrip("\r")
        if ln and not ln.startswith((" ", "#")) and ln.endswith(":") and not ln.startswith("__metadata"):
            head = ln[:-1]
            specs = [s.strip().strip('"') for s in head.split(",")]
            name = _yarn_name(specs[0])
            if name.startswith("@npm:") or not name:
                i += 1
                continue
            version, resolved, j = "", "", i + 1
            while j < len(lines) and (lines[j].startswith(" ") or not lines[j].strip()):
                m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?\s*$', lines[j])
                if m:
                    version = m.group(1)
                m2 = re.match(r'^\s+resolved:?\s+"?([^"\s]+)"?\s*$', lines[j])
                if m2:
                    resolved = m2.group(1)
                if not lines[j].strip() and j > i + 1 and (j + 1 >= len(lines) or not lines[j + 1].startswith(" ")):
                    break
                j += 1
            kind = "registry"
            if any(classify_source(s.split("@", 1)[-1] if "@" in s[1:] else "") == "git" or "@github:" in s or "@git+" in s
                   for s in specs) or classify_source(resolved) == "git":
                kind = "git"
            elif any("@file:" in s or "@link:" in s or "@workspace:" in s for s in specs):
                kind = "path"
            if version and kind != "path":
                out.append(Package(NPM, name, version, file, i + 1, kind, True))
            i = j
            continue
        i += 1
    return out


_PNPM_KEY = re.compile(r"^  ['\"]?(?P<key>[^'\"\s][^'\"]*?)['\"]?:\s*(?:\{.*)?$")


def parse_pnpm_lock(text: str, file: str = "pnpm-lock.yaml") -> list[Package]:
    out: list[Package] = []
    in_pkgs = False
    seen: set[tuple[str, str]] = set()
    for i, ln in enumerate(text.split("\n"), start=1):
        ln = ln.rstrip("\r")
        if ln and not ln.startswith((" ", "#")):
            in_pkgs = ln.rstrip().rstrip(":") == "packages" and ln.rstrip().endswith(":")
            continue
        if not in_pkgs:
            continue
        m = _PNPM_KEY.match(ln)
        if not m:
            continue
        key = m.group("key").lstrip("/")
        key = re.sub(r"\(.*$", "", key)
        if "@" in key[1:]:  # v6/v9: name@version
            at = key.rfind("@")
            name, ver = key[:at], key[at + 1:]
        elif "/" in key:  # v5: name/version[_peer]
            name, ver = key.rsplit("/", 1)
            ver = ver.split("_")[0]
        else:
            continue
        if not name or not re.match(r"^\d", ver) or (name, ver) in seen:
            continue
        seen.add((name, ver))
        out.append(Package(NPM, name, ver, file, i, "registry", True))
    return out


# -- Go ------------------------------------------------------------------------
def parse_go_mod(text: str, file: str = "go.mod") -> list[Package]:
    out: list[Package] = []
    block = False
    for i, raw in enumerate(text.split("\n"), start=1):
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if block:
            if line == ")":
                block = False
                continue
            parts = line.split()
            if len(parts) >= 2:
                out.append(Package(GO, parts[0], parts[1], file, i, "registry", True))
            continue
        if re.match(r"^require\s*\($", line):
            block = True
            continue
        m = re.match(r"^require\s+(\S+)\s+(\S+)$", line)
        if m:
            out.append(Package(GO, m.group(1), m.group(2), file, i, "registry", True))
    return out


def parse_go_sum(text: str, file: str = "go.sum") -> list[Package]:
    out, seen = [], set()
    for i, ln in enumerate(text.split("\n"), start=1):
        parts = ln.split()
        if len(parts) != 3 or parts[1].endswith("/go.mod"):
            continue
        k = (parts[0], parts[1])
        if k not in seen:
            seen.add(k)
            out.append(Package(GO, parts[0], parts[1], file, i, "registry", True))
    return out


# -- PHP / Ruby ------------------------------------------------------------------
def parse_composer_lock(text: str, file: str = "composer.lock") -> list[Package]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    lf = _LineFinder(text)
    out = []
    for section, dev in (("packages", False), ("packages-dev", True)):
        items = data.get(section) or []
        lf.find(f'"{section}"', True)
        for meta in items if isinstance(items, list) else []:
            if not isinstance(meta, dict) or not meta.get("name") or not meta.get("version"):
                continue
            ver = str(meta["version"])
            ver = ver[1:] if ver.startswith("v") and ver[1:2].isdigit() else ver
            out.append(Package(COMPOSER, meta["name"], ver, file, lf.find(f'"name": "{meta["name"]}"'),
                               "registry", True, "", dev))
    return out


def parse_gemfile_lock(text: str, file: str = "Gemfile.lock") -> list[Package]:
    out: list[Package] = []
    section, in_specs = "", False
    for i, raw in enumerate(text.split("\n"), start=1):
        ln = raw.rstrip("\r")
        if ln and not ln.startswith(" "):
            section, in_specs = ln.strip(), False
            continue
        if ln.strip() == "specs:":
            in_specs = True
            continue
        m = re.match(r"^    (\S+) \(([^)]+)\)$", ln)
        if in_specs and m and section in ("GEM", "GIT", "PATH"):
            if section == "PATH":
                continue
            ver = m.group(2).split("-", 1)[0]  # platform soneki
            out.append(Package(GEM, m.group(1), ver, file, i, "git" if section == "GIT" else "registry", True))
    return out


# -- dagitim -------------------------------------------------------------------
_EXACT: dict[str, Callable[[str, str], list[Package]]] = {
    "poetry.lock": parse_poetry_lock,
    "pipfile.lock": parse_pipfile_lock,
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "yarn.lock": parse_yarn_lock,
    "pnpm-lock.yaml": parse_pnpm_lock,
    "go.mod": parse_go_mod,
    "go.sum": parse_go_sum,
    "cargo.lock": parse_cargo_lock,
    "composer.lock": parse_composer_lock,
    "gemfile.lock": parse_gemfile_lock,
    "package.json": parse_package_json,
}

MANIFESTS = frozenset({"package.json"})  # surum araligi iceren (kilit olmayan) dosyalar


def is_requirements_file(relpath: str) -> bool:
    p = PurePosixPath(relpath)
    n = p.name.lower()
    return n.endswith(".txt") and ("requirements" in n or p.parent.name.lower() == "requirements")


def is_dependency_file(relpath: str) -> bool:
    return PurePosixPath(relpath).name.lower() in _EXACT or is_requirements_file(relpath)


def parse_text(relpath: str, text: str) -> list[Package]:
    """Dosya adina gore ayristirici secer; taninmayan dosya -> []."""
    name = PurePosixPath(relpath).name.lower()
    fn = _EXACT.get(name)
    if fn is not None:
        return fn(text, relpath)
    if is_requirements_file(relpath):
        return parse_requirements(text, relpath)
    return []


def parse_file(path: str, relpath: str | None = None) -> list[Package]:
    with open(path, "rb") as fh:
        text = fh.read().decode("utf-8-sig", errors="replace")
    return parse_text(relpath or path, text)
