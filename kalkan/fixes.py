"""Auto-fix engine (v0.2): turns a few well-understood findings into one-line edits.

Design rules (safety first):
  * Dry-run by default: only a unified diff is produced. Writing needs an explicit `apply=True`.
  * Every fixer edits ONLY the line a finding points at, with a fixed regex. No shell, no eval.
  * After editing, the text is re-scanned. If any rule produces MORE findings than before, or the
    fixed rules did not shrink, the whole file is left untouched (reason: verification failed).
  * Writes go through `resolve_inside()`: relative path only, must stay inside the scan root,
    no symlinks / junction escapes, regular files only. The write is atomic (temp file + replace)
    and refused if the file changed on disk since it was read.
"""
from __future__ import annotations

import difflib
import hashlib
import os
import re
import shutil
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Sequence

from kalkan.engine.rule import Rule
from kalkan.engine.scanner import scan_path, scan_text

MAX_FIX_BYTES = 2 * 1024 * 1024


class UnsafePathError(Exception):
    """A target path escapes the scan root or is not a plain file."""


# -- fixer table ---------------------------------------------------------------------------
# rule id -> (regex applied to the finding line, replacement). Lines keep their own EOL.
_SIMPLE: dict[str, tuple[str, str]] = {
    "CFG-DJG-001": (r"^(\s*DEBUG\s*=\s*)True\b", r"\1False"),
    "CFG-FLK-001": (r"(\bdebug\s*=\s*)True\b", r"\1False"),
    "CFG-NGX-001": (r"^(\s*server_tokens\s+)on\b", r"\1off"),
    "CFG-NGX-003": (r"^(\s*autoindex\s+)on\b", r"\1off"),
    "CFG-PHP-001": (r"^(\s*display_errors\s*=\s*)(?:On|1|true|yes)\b", r"\1Off"),
    "CFG-PHP-002": (r"^(\s*expose_php\s*=\s*)(?:On|1|true|yes)\b", r"\1Off"),
    "CFG-APA-001": (r"^(\s*ServerSignature\s+)(?:On|EMail)\b", r"\1Off"),
    "CFG-SSH-001": (r"^(\s*PermitRootLogin\s+)yes\b", r"\1no"),
    "CFG-SSH-002": (r"^(\s*PasswordAuthentication\s+)yes\b", r"\1no"),
    "CFG-SSH-003": (r"^(\s*PermitEmptyPasswords\s+)yes\b", r"\1no"),
    "CFG-SSH-004": (r"^(\s*Protocol\s+)1\b", r"\g<1>2"),
    "CFG-SSH-005": (r"^(\s*X11Forwarding\s+)yes\b", r"\1no"),
    "CFG-RDS-002": (r"^(\s*bind\s+)0\.0\.0\.0\b", r"\g<1>127.0.0.1"),
    "CFG-MGO-001": (r"^(\s*bindIp\s*:\s*)0\.0\.0\.0\b", r"\g<1>127.0.0.1"),
    "IAC-COMPOSE-001": (r"^(\s*privileged\s*:\s*)true\b", r"\1false"),
    "IAC-K8S-001": (r"^(\s*privileged\s*:\s*)true\b", r"\1false"),
    "IAC-K8S-002": (r"^(\s*allowPrivilegeEscalation\s*:\s*)true\b", r"\1false"),
    "IAC-K8S-004": (r"^(\s*hostNetwork\s*:\s*)true\b", r"\1false"),
    "IAC-K8S-005": (r"^(\s*hostPID\s*:\s*)true\b", r"\1false"),
    "IAC-K8S-006": (r"^(\s*hostIPC\s*:\s*)true\b", r"\1false"),
    "IAC-TF-001": (r"^(\s*acl\s*=\s*)([\"'])public-read(?:-write)?\2", r"\1\2private\2"),
    "IAC-TF-006": (r"^(\s*publicly_accessible\s*=\s*)true\b", r"\1false"),
    "IAC-TF-007": (r"^(\s*storage_encrypted\s*=\s*)false\b", r"\1true"),
}
_COMPILED = {rid: (re.compile(p, re.I), r) for rid, (p, r) in _SIMPLE.items()}
_GHA_WRITE_ALL = re.compile(r"^(\s*)permissions\s*:\s*write-all\s*(?:#.*)?$")


def _fix_gha_permissions(body: str, eol: str) -> str | None:
    m = _GHA_WRITE_ALL.match(body)
    if not m:
        return None
    ind = m.group(1)
    return f"{ind}permissions:{eol}{ind}  contents: read"


def fixable_rule_ids() -> list[str]:
    return sorted(set(_SIMPLE) | {"IAC-GHA-004"})


def _fix_line(rule_id: str, line: str) -> str | None:
    """New text for one line (with its EOL), or None if no fix applies / nothing changes."""
    body = line.rstrip("\r\n")
    eol = line[len(body):]
    if rule_id == "IAC-GHA-004":
        new = _fix_gha_permissions(body, eol or "\n")
        return None if new is None else new + eol
    pair = _COMPILED.get(rule_id)
    if pair is None:
        return None
    rx, repl = pair
    new_body, n = rx.subn(repl, body, count=1)
    if not n or new_body == body:
        return None
    return new_body + eol


# -- per-text fixing -----------------------------------------------------------------------
@dataclass
class AppliedFix:
    rule_id: str
    line: int
    before: str
    after: str


@dataclass
class FileFix:
    relpath: str
    original: str
    fixed: str
    applied: list[AppliedFix] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    sha256: str = ""  # hash of the bytes the fix was computed from
    bom: bool = False

    @property
    def changed(self) -> bool:
        return self.fixed != self.original

    def diff(self) -> str:
        a = self.original.splitlines(keepends=True)
        b = self.fixed.splitlines(keepends=True)
        out = difflib.unified_diff(a, b, f"a/{self.relpath}", f"b/{self.relpath}")
        text = "".join(ln if ln.endswith("\n") else ln + "\n" for ln in out)
        return text


def _counts(findings) -> Counter:
    return Counter(f.rule_id for f in findings)


def fix_text(relpath: str, text: str, rules: Sequence[Rule],
             only: Sequence[str] = ()) -> FileFix:
    """Compute fixes for one text. Pure function: never touches the disk."""
    result = FileFix(relpath=relpath, original=text, fixed=text)
    before = scan_text(text, relpath, rules)
    targets = [f for f in before if f.rule_id in _SIMPLE or f.rule_id == "IAC-GHA-004"]
    if only:
        targets = [f for f in targets if f.rule_id in set(only)]
    if not targets:
        return result
    lines = text.split("\n")  # "\r" stays attached to its line
    # bottom-up so multi-line replacements cannot shift pending line numbers
    for f in sorted(targets, key=lambda x: (-x.line, x.rule_id)):
        idx = f.line - 1
        if not 0 <= idx < len(lines):
            continue
        is_last = idx == len(lines) - 1
        old = lines[idx] + ("" if is_last else "\n")
        new = _fix_line(f.rule_id, old)
        if new is None:
            continue
        lines[idx] = new[:-1] if (new.endswith("\n") and not is_last) else new
        result.applied.append(AppliedFix(f.rule_id, f.line, old.rstrip("\r\n"), new.rstrip("\r\n")))
    result.applied.reverse()
    candidate = "\n".join(lines)
    if candidate == text:
        return result
    after = scan_text(candidate, relpath, rules)
    cb, ca = _counts(before), _counts(after)
    fixed_ids = {a.rule_id for a in result.applied}
    worse = [rid for rid in ca if ca[rid] > cb.get(rid, 0)]
    stuck = [rid for rid in fixed_ids if ca.get(rid, 0) >= cb.get(rid, 0)]
    if worse or stuck:
        result.skipped.append(
            "dogrulama basarisiz, dosya degistirilmedi: "
            + ", ".join(sorted(set(worse) | set(stuck))))
        result.applied = []
        return result
    result.fixed = candidate
    return result


# -- safe path handling --------------------------------------------------------------------
def resolve_inside(root: str, rel: str) -> str:
    """Absolute path of `rel` under `root`, or raise UnsafePathError."""
    if not rel or "\x00" in rel or os.path.isabs(rel) or os.path.splitdrive(rel)[0]:
        raise UnsafePathError(f"gecersiz yol: {rel!r}")
    root_real = os.path.realpath(root)
    cand = os.path.normpath(os.path.join(root_real, rel))
    try:
        inside = os.path.commonpath([os.path.normcase(root_real), os.path.normcase(cand)]) == \
            os.path.normcase(root_real)
    except ValueError:
        inside = False
    if not inside or os.path.normcase(cand) == os.path.normcase(root_real):
        raise UnsafePathError(f"yol kok dizinin disina cikiyor: {rel!r}")
    # no symlink / junction anywhere in the chain: the real path must equal the lexical path
    if os.path.normcase(os.path.realpath(cand)) != os.path.normcase(cand) or os.path.islink(cand):
        raise UnsafePathError(f"sembolik baglanti reddedildi: {rel!r}")
    if not os.path.isfile(cand):
        raise UnsafePathError(f"normal dosya degil: {rel!r}")
    return cand


def _read_text(path: str) -> tuple[str, bytes, bool]:
    with open(path, "rb") as fh:
        raw = fh.read(MAX_FIX_BYTES + 1)
    if len(raw) > MAX_FIX_BYTES:
        raise UnsafePathError("dosya cok buyuk")
    bom = raw.startswith(b"\xef\xbb\xbf")
    text = raw[3:].decode("utf-8") if bom else raw.decode("utf-8")  # strict: no lossy rewrite
    return text, raw, bom


def _atomic_write(path: str, data: bytes, expected_sha: str) -> None:
    with open(path, "rb") as fh:
        if hashlib.sha256(fh.read()).hexdigest() != expected_sha:
            raise UnsafePathError("dosya taramadan sonra degismis, yazilmadi")
    fd, tmp = tempfile.mkstemp(prefix=".kalkan-fix-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        shutil.copymode(path, tmp)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


# -- tree-level API ------------------------------------------------------------------------
@dataclass
class FixReport:
    files: list[FileFix] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    written: list[str] = field(default_factory=list)

    @property
    def total_fixes(self) -> int:
        return sum(len(f.applied) for f in self.files if f.changed)


def plan_fixes(path: str, rules: Sequence[Rule], *, only: Sequence[str] = (),
               scan: Callable = scan_path, **scan_kwargs) -> FixReport:
    """Scan `path` and compute (but do not write) fixes."""
    root = path if os.path.isdir(path) else os.path.dirname(os.path.abspath(path))
    result = scan(path, rules, **scan_kwargs)
    rels = sorted({f.file for f in result.findings
                   if f.rule_id in _SIMPLE or f.rule_id == "IAC-GHA-004"})
    report = FixReport()
    for rel in rels:
        try:
            target = resolve_inside(root, rel)
            text, raw, bom = _read_text(target)
        except (UnsafePathError, UnicodeDecodeError, OSError) as e:
            report.errors.append(f"{rel}: atlandi: {e}")
            continue
        ff = fix_text(rel.replace("\\", "/"), text, rules, only)
        ff.sha256 = hashlib.sha256(raw).hexdigest()
        ff.bom = bom
        if ff.changed or ff.skipped:
            report.files.append(ff)
    return report


def apply_fixes(path: str, report: FixReport) -> FixReport:
    """Write the planned fixes. Re-validates every path; failures are recorded, not raised."""
    root = path if os.path.isdir(path) else os.path.dirname(os.path.abspath(path))
    for ff in report.files:
        if not ff.changed:
            continue
        try:
            target = resolve_inside(root, ff.relpath)
            data = ff.fixed.encode("utf-8")
            if ff.bom:
                data = b"\xef\xbb\xbf" + data
            _atomic_write(target, data, ff.sha256)
            report.written.append(ff.relpath)
        except (UnsafePathError, OSError) as e:
            report.errors.append(f"{ff.relpath}: yazilamadi: {e}")
    return report
