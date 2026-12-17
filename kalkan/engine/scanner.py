"""Tarayici: dosya basina kural secimi, Finding uretimi, kalkan:ignore, paralellik. (OZ-001/OZ-002)

Genel API:
    scan_path(root, rules, jobs=1, ...) -> ScanResult
    scan_file(path, relpath, rules) / scan_text(text, relpath, rules) -> FileOutcome / list[Finding]
Sonuclar (file, line, column, rule_id) ile deterministik siralanir.
"""
from __future__ import annotations

import concurrent.futures as cf
import os
import re
import time
from dataclasses import dataclass, field
from typing import Iterable, Sequence

from kalkan.engine.context import FileContext, Hit
from kalkan.engine.matcher import evaluate_rule, mask_value
from kalkan.engine.rule import Rule
from kalkan.models import Finding, ScanResult, ScanStats, compute_fingerprint
from kalkan.plugins import load_plugins
from kalkan.walker import DEFAULT_MAX_FILE_SIZE, FileEntry, Walker

_ID = r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+"
IGNORE_RE = re.compile(rf"kalkan:ignore(?:[ \t]+({_ID}(?:[ \t]*,[ \t]*{_ID})*))?")
ALL = "*"
SNIPPET_MAX = 240
CHUNK = 64


@dataclass
class FileOutcome:
    findings: list[Finding] = field(default_factory=list)
    suppressed: int = 0
    errors: list[str] = field(default_factory=list)


def parse_suppressions(ctx: FileContext) -> dict[int, set[str]]:
    """satir -> {kural_id | '*'}. Yorum ayni satirda ya da (yalnizca-yorum satiriysa) bir ust satirda olabilir."""
    if "kalkan:ignore" not in ctx.text:
        return {}
    out: dict[int, set[str]] = {}
    for i, line in enumerate(ctx.lines, start=1):
        if "kalkan:ignore" not in line:
            continue
        for mo in IGNORE_RE.finditer(line):
            ids = {x.strip() for x in mo.group(1).split(",")} if mo.group(1) else {ALL}
            prefix = line[: mo.start()].strip()
            comment_only = not prefix or set(prefix) <= set("#/*;-<!%'\"")
            # ayni satir her zaman; yalnizca-yorum satiriysa bir alt satir da
            for target in (i, i + 1) if comment_only else (i,):
                out.setdefault(target, set()).update(ids)
    return out


def _snippet(ctx: FileContext, hit: Hit, rule: Rule, raw: str) -> str:
    """Maskeli kurallarda guvenlik geregi satirin yalnizca eslesmeden onceki kisa kuyrugu + maske."""
    line = ctx.line_text(hit.line)
    before = line[: max(hit.column - 1, 0)][-30:]
    tail = "..." if len(line) > hit.column - 1 + len(raw) else ""
    return (before.lstrip() + mask_value(raw) + tail).strip()


def _to_finding(rule: Rule, ctx: FileContext, hit: Hit) -> Finding:
    raw = hit.match
    masked = rule.mask and bool(raw)
    if masked:
        match_out, snippet = mask_value(raw), _snippet(ctx, hit, rule, raw)
    else:
        match_out = raw[:SNIPPET_MAX]
        snippet = (hit.snippet if hit.snippet is not None else ctx.line_text(hit.line)).strip()[:SNIPPET_MAX]
    return Finding(
        rule_id=rule.id, title=rule.name, severity=hit.severity or rule.severity,
        category=rule.category, file=ctx.relpath, line=hit.line, column=hit.column,
        end_line=hit.end_line or hit.line, snippet=snippet, match=match_out,
        description=hit.message or rule.description, remediation=rule.remediation,
        references=list(rule.references), cwe=list(rule.cwe), tags=list(rule.tags),
        fingerprint=compute_fingerprint(rule.id, ctx.relpath, raw),
    )


def scan_context(ctx: FileContext, rules: Sequence[Rule]) -> FileOutcome:
    out = FileOutcome()
    applicable = [r for r in rules if r.applies_to(ctx.relpath)]
    if not applicable:
        return out
    supp = parse_suppressions(ctx)
    for rule in applicable:
        try:
            hits = evaluate_rule(rule, ctx)
        except Exception as e:  # tek bir kural taramayi dusurmesin
            out.errors.append(f"{rule.id}: {ctx.relpath}: {type(e).__name__}: {e}")
            continue
        for hit in hits:
            ids = supp.get(hit.line)
            if ids and (ALL in ids or rule.id in ids):
                out.suppressed += 1
                continue
            out.findings.append(_to_finding(rule, ctx, hit))
    return out


def scan_file(path: str, relpath: str, rules: Sequence[Rule]) -> FileOutcome:
    load_plugins()
    try:
        ctx = FileContext.from_path(path, relpath)
    except OSError as e:
        return FileOutcome(errors=[f"{relpath}: okunamadi: {e}"])
    return scan_context(ctx, rules)


def scan_text(text: str, relpath: str, rules: Sequence[Rule]) -> list[Finding]:
    """Bellekteki metni tarar (testler ve eklentiler icin)."""
    load_plugins()
    out = scan_context(FileContext(relpath, text), rules)
    return sorted(out.findings, key=lambda f: f.sort_key)


# -- paralellik --------------------------------------------------------------
_WORKER_RULES: Sequence[Rule] = ()


def _init_worker(rules: Sequence[Rule]) -> None:
    global _WORKER_RULES
    _WORKER_RULES = rules
    load_plugins()


def _scan_chunk(chunk: list[tuple[str, str]]) -> list[FileOutcome]:
    return [scan_file(p, r, _WORKER_RULES) for p, r in chunk]


def _chunks(entries: list[FileEntry], n: int) -> list[list[tuple[str, str]]]:
    pairs = [(e.path, e.relpath) for e in entries]
    return [pairs[i : i + n] for i in range(0, len(pairs), n)]


def scan_path(
    root: str,
    rules: Sequence[Rule],
    *,
    jobs: int = 1,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
    include_fixtures: bool = False,
    use_gitignore: bool = True,
    use_kalkanignore: bool = True,
    extra_ignore: Iterable[str] = (),
    executor: str = "process",
    progress=None,
) -> ScanResult:
    """`root` dizin ya da tek dosya. jobs<=0 -> CPU sayisi. executor: process|thread.
    progress: istege bagli cagrilabilir `progress(tamamlanan, toplam)` (OZ-011 ilerleme cubugu)."""
    t0 = time.perf_counter()
    load_plugins()
    walker = Walker(
        root, max_file_size=max_file_size, use_gitignore=use_gitignore,
        use_kalkanignore=use_kalkanignore, extra_ignore=extra_ignore,
        include_fixtures=include_fixtures,
    )
    entries = list(walker.walk())
    rules = list(rules)
    jobs = (os.cpu_count() or 1) if jobs <= 0 else jobs

    outcomes: list[FileOutcome] = []
    total = len(entries)

    def _tick(n: int) -> None:
        if progress is not None:
            progress(min(len(outcomes), total), total)

    if jobs == 1 or len(entries) < 2:
        for e in entries:
            outcomes.append(scan_file(e.path, e.relpath, rules))
            if progress is not None and (len(outcomes) % 25 == 0 or len(outcomes) == total):
                _tick(1)
    else:
        size = max(1, min(CHUNK, len(entries) // (jobs * 4) or 1))
        chunks = _chunks(entries, size)
        try:
            if executor == "thread":
                _init_worker(rules)
                with cf.ThreadPoolExecutor(max_workers=jobs) as ex:
                    for res in ex.map(_scan_chunk, chunks):
                        outcomes.extend(res)
                        _tick(len(res))
            else:
                with cf.ProcessPoolExecutor(max_workers=jobs, initializer=_init_worker,
                                            initargs=(rules,)) as ex:
                    for res in ex.map(_scan_chunk, chunks):
                        outcomes.extend(res)
                        _tick(len(res))
        except (OSError, cf.process.BrokenProcessPool, PermissionError):
            outcomes = [scan_file(e.path, e.relpath, rules) for e in entries]  # seri geri donus

    stats = ScanStats(
        files_scanned=len(entries), files_skipped=sum(walker.skipped.values()),
        rules_loaded=len(rules), skipped_reasons=dict(sorted(walker.skipped.items())),
    )
    findings: list[Finding] = []
    seen: set[tuple] = set()
    for o in outcomes:
        stats.findings_suppressed += o.suppressed
        stats.errors.extend(o.errors)
        for f in o.findings:
            k = (f.rule_id, f.file, f.line, f.column, f.fingerprint)
            if k not in seen:
                seen.add(k)
                findings.append(f)
    result = ScanResult(findings=findings, stats=stats, root=os.path.abspath(root))
    result.sort()
    stats.duration = time.perf_counter() - t0
    return result
