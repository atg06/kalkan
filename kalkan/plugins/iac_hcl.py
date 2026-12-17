"""OZ-005: Minimal HCL (Terraform) ayristiricisi - blok / atama duzeyinde.

Desteklenen: ic ice bloklar, etiketli bloklar, atamalar (cok satirli liste/nesne ifadeleri),
yorumlar (#, //, /* */), cift tirnakli dizgeler (${...} ic ice), heredoc (<<EOF, <<-EOF).
Ifadeler cozulmez: `Attr.raw` ham metindir, `Attr.value` en iyi cabayla bool/sayi/dizge/liste/sozluk
veya `Expr` (cozulmemis ifade) dondurur. Hatali girdide atlar, istisna firlatmaz.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from typing import Any, Iterator

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")
_HEREDOC = re.compile(r"<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n")


class Expr(str):
    """Cozulmemis HCL ifadesi (degisken, fonksiyon cagrisi, interpolasyonlu dizge...)."""


@dataclass
class Attr:
    name: str
    raw: str
    line: int
    col: int
    value: Any = None


@dataclass
class Block:
    type: str
    labels: list[str]
    line: int
    col: int = 1
    end_line: int = 0
    attrs: dict[str, Attr] = field(default_factory=dict)
    blocks: list["Block"] = field(default_factory=list)

    def attr(self, name: str) -> Attr | None:
        return self.attrs.get(name)

    def val(self, name: str, default: Any = None) -> Any:
        a = self.attrs.get(name)
        return a.value if a is not None else default

    def sub(self, type_: str) -> list["Block"]:
        """Alt bloklar; `dynamic "<type>" { content {..} }` icerigi de dahil edilir."""
        out = [b for b in self.blocks if b.type == type_]
        for b in self.blocks:
            if b.type == "dynamic" and b.labels[:1] == [type_]:
                out.extend(c for c in b.blocks if c.type == "content")
        return out

    def walk(self) -> Iterator["Block"]:
        yield self
        for b in self.blocks:
            yield from b.walk()

    @property
    def name(self) -> str:
        return ".".join(self.labels)


# -- dusuk seviye tarayici ----------------------------------------------------
def _skip_interp(t: str, i: int) -> int:
    """t[i] == '{' (ya da `${`/`%{` sonrasi): eslesen '}' sonrasina doner."""
    depth, n = 0, len(t)
    while i < n:
        c = t[i]
        if c == '"':
            i = _skip_string(t, i)
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return i


def _skip_string(t: str, i: int) -> int:
    """t[i] == '"': kapanis tirnagi sonrasina doner (satir sonunda keser)."""
    n = len(t)
    i += 1
    while i < n:
        c = t[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            return i + 1
        if c == "\n":
            return i
        if c in "$%" and t[i + 1: i + 2] == "{":
            i = _skip_interp(t, i + 1)
            continue
        i += 1
    return i


def _skip_heredoc(t: str, m: re.Match, ) -> int:
    tag = m.group(1)
    i = m.end()
    n = len(t)
    while i < n:
        j = t.find("\n", i)
        j = n if j == -1 else j
        if t[i:j].strip() == tag:
            return j
        i = j + 1
    return n


class _Parser:
    def __init__(self, text: str):
        self.t = text
        self.n = len(text)
        self.i = 0
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def lc(self, pos: int) -> tuple[int, int]:
        k = bisect.bisect_right(self.starts, pos) - 1
        return k + 1, pos - self.starts[k] + 1

    def skip(self, newlines: bool) -> None:
        t, n = self.t, self.n
        while self.i < n:
            c = t[self.i]
            if c in " \t\r" or (newlines and c == "\n"):
                self.i += 1
            elif c == "#" or t.startswith("//", self.i):
                j = t.find("\n", self.i)
                self.i = n if j == -1 else j
            elif t.startswith("/*", self.i):
                j = t.find("*/", self.i + 2)
                self.i = n if j == -1 else j + 2
            else:
                break

    def read_expr(self) -> str:
        t, n = self.t, self.n
        parts: list[str] = []
        depth = 0
        while self.i < n:
            c = t[self.i]
            if c == '"':
                j = _skip_string(t, self.i)
                parts.append(t[self.i:j])
                self.i = j
                continue
            if c == "<":
                m = _HEREDOC.match(t, self.i)
                if m:
                    j = _skip_heredoc(t, m)
                    parts.append(t[self.i:j])
                    self.i = j
                    continue
            if c == "#" or t.startswith("//", self.i):
                j = t.find("\n", self.i)
                self.i = n if j == -1 else j
                continue
            if t.startswith("/*", self.i):
                j = t.find("*/", self.i + 2)
                self.i = n if j == -1 else j + 2
                continue
            if c in "([{":
                depth += 1
            elif c in ")]":
                depth -= 1
            elif c == "}":
                if depth == 0:
                    break
                depth -= 1
            elif c == "\n" and depth <= 0:
                break
            parts.append(c)
            self.i += 1
        return "".join(parts).strip()

    def parse_body(self, block: Block, top: bool) -> None:
        t, n = self.t, self.n
        while True:
            self.skip(True)
            if self.i >= n:
                return
            c = t[self.i]
            if c == "}":
                self.i += 1
                if not top:
                    block.end_line = self.lc(self.i - 1)[0]
                    return
                continue
            m = _IDENT.match(t, self.i)
            if not m:
                j = t.find("\n", self.i)
                self.i = n if j == -1 else j
                continue
            name, start = m.group(), self.i
            self.i = m.end()
            self.skip(False)
            if self.i < n and t[self.i] == "=" and t[self.i + 1: self.i + 2] not in ("=", ">"):
                self.i += 1
                self.skip(False)
                raw = self.read_expr()
                line, col = self.lc(start)
                block.attrs[name] = Attr(name, raw, line, col, parse_value(raw))
                continue
            labels: list[str] = []
            ok = False
            while self.i < n:
                self.skip(False)
                c = t[self.i] if self.i < n else ""
                if c == '"':
                    j = _skip_string(t, self.i)
                    labels.append(t[self.i + 1: j - 1])
                    self.i = j
                elif c == "{":
                    ok = True
                    break
                else:
                    mm = _IDENT.match(t, self.i)
                    if not mm:
                        break
                    labels.append(mm.group())
                    self.i = mm.end()
            if not ok:
                j = t.find("\n", self.i)
                self.i = n if j == -1 else j
                continue
            self.i += 1  # '{'
            line, col = self.lc(start)
            child = Block(name, labels, line, col)
            self.parse_body(child, False)
            if not child.end_line:
                child.end_line = self.lc(max(0, n - 1))[0]
            block.blocks.append(child)


def parse_hcl(text: str) -> Block:
    """Kok `Block` (type='') dondurur; en ust duzey bloklar/atamalar onun altindadir."""
    text = text.lstrip("\ufeff")
    root = Block("", [], 1)
    p = _Parser(text)
    p.parse_body(root, True)
    root.end_line = text.count("\n") + 1
    return root


# -- deger ayristirma -----------------------------------------------------------
def _split_top(s: str, seps: str) -> list[str]:
    out, cur, depth, i, n = [], [], 0, 0, len(s)
    while i < n:
        c = s[i]
        if c == '"':
            j = _skip_string(s, i)
            cur.append(s[i:j])
            i = j
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c in seps and depth == 0:
            out.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    out.append("".join(cur))
    return [x.strip() for x in out if x.strip()]


def _unquote(s: str) -> str | None:
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"' and _skip_string(s, 0) == len(s):
        body = s[1:-1]
        if "${" in body or "%{" in body:
            return None
        return body.replace('\\"', '"').replace("\\\\", "\\").replace("\\n", "\n").replace("\\t", "\t")
    return None


def parse_value(raw: str) -> Any:
    s = raw.strip()
    if s == "true":
        return True
    if s == "false":
        return False
    if s == "null":
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if re.fullmatch(r"-?\d+\.\d+", s):
        return float(s)
    q = _unquote(s)
    if q is not None:
        return q
    if s.startswith("[") and s.endswith("]"):
        return [parse_value(x) for x in _split_top(s[1:-1], ",\n")]
    if s.startswith("{") and s.endswith("}"):
        d: dict[str, Any] = {}
        for ent in _split_top(s[1:-1], ",\n"):
            m = re.match(r'\s*("(?:[^"\\]|\\.)*"|[A-Za-z_][\w\-.]*)\s*[=:]\s*(.*)\Z', ent, re.S)
            if m:
                k = m.group(1)
                d[_unquote(k) or k.strip('"')] = parse_value(m.group(2))
        return d
    return Expr(s)


def resources(root: Block, *types: str) -> Iterator[Block]:
    """`resource "<tip>" "<ad>" {}` bloklari; types bos ise hepsi."""
    for b in root.blocks:
        if b.type == "resource" and len(b.labels) >= 2 and (not types or b.labels[0] in types):
            yield b
