"""OZ-005: GitHub Actions is akisi check'leri (zizmor / StepSecurity / Checkov yaklasimi).

Dugum tabanli gezer; `on:` anahtari YAML 1.1'de True olarak okunsa da metin olarak eslenir.
"""
from __future__ import annotations

import re
from typing import Iterator

import yaml

from kalkan.engine.context import FileContext, Hit
from kalkan.plugins import register_check
from kalkan.plugins.iac_common import (hit_at, nget, nitems, nline, nseq, nstr, yaml_documents)


def workflows(ctx: FileContext) -> Iterator[yaml.Node]:
    for doc, root in yaml_documents(ctx):
        if isinstance(doc, dict) and "jobs" in doc and isinstance(root, yaml.MappingNode):
            yield root


def jobs(root: yaml.Node) -> Iterator[tuple[str, yaml.Node]]:
    for k, _kn, v in nitems(nget(root, "jobs")):
        if isinstance(v, yaml.MappingNode):
            yield k, v


def steps(job: yaml.Node) -> Iterator[yaml.Node]:
    for s in nseq(nget(job, "steps")):
        if isinstance(s, yaml.MappingNode):
            yield s


def triggers(root: yaml.Node) -> set[str]:
    on = nget(root, "on")
    if on is None:
        on = nget(root, "true")
    if isinstance(on, yaml.ScalarNode):
        return {on.value}
    if isinstance(on, yaml.SequenceNode):
        return {n.value for n in on.value if isinstance(n, yaml.ScalarNode)}
    return {k for k, _a, _b in nitems(on)}


# -- IAC-GHA-001 ----------------------------------------------------------------
_PR_HEAD = re.compile(r"github\.event\.pull_request\.head\.|github\.head_ref|refs/pull/|github\.event\.workflow_run\.head")


@register_check("gha_prt_checkout_head")
def gha_prt_checkout_head(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for root in workflows(ctx):
        if "pull_request_target" not in triggers(root):
            continue
        for _jn, job in jobs(root):
            for st in steps(job):
                uses = nstr(nget(st, "uses")) or ""
                if not uses.startswith("actions/checkout"):
                    continue
                w = nget(st, "with")
                for key in ("ref", "repository"):
                    val = nget(w, key)
                    if val is not None and _PR_HEAD.search(nstr(val) or ""):
                        hits.append(hit_at(ctx, val, "pull_request_target tetikleyicisinde PR'in (guvenilmeyen) "
                                                     "kodu checkout ediliyor."))
    return hits


# -- IAC-GHA-002 ----------------------------------------------------------------
_INJECT = re.compile(
    r"\$\{\{[^}]*?\b(?:github\.head_ref|github\.event\.(?:[A-Za-z_\[\]\*\.0-9]*?\.)?"
    r"(?:title|body|message|email|label|head_branch|page_name|default_branch|head\.ref|(?:author|committer)\.name))"
    r"\b[^}]*\}\}")


def _scalar_hits(ctx: FileContext, node: yaml.ScalarNode, rx: re.Pattern, msg: str) -> list[Hit]:
    hits = []
    text = node.value
    block = node.style in ("|", ">")
    for m in rx.finditer(text):
        off = text.count("\n", 0, m.start())
        line = nline(node) + (1 + off if block else 0)
        hits.append(Hit(line=line, column=1, match=m.group(0), message=msg))
    return hits


@register_check("gha_script_injection")
def gha_script_injection(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    msg = "Guvenilmeyen github.event.* ifadesi dogrudan betige enjekte ediliyor (script injection); env uzerinden gecirin."
    for root in workflows(ctx):
        for _jn, job in jobs(root):
            for st in steps(job):
                run = nget(st, "run")
                if isinstance(run, yaml.ScalarNode):
                    hits += _scalar_hits(ctx, run, _INJECT, msg)
                if (nstr(nget(st, "uses")) or "").startswith("actions/github-script"):
                    scr = nget(nget(st, "with"), "script")
                    if isinstance(scr, yaml.ScalarNode):
                        hits += _scalar_hits(ctx, scr, _INJECT, msg)
    return hits


# -- IAC-GHA-003 ----------------------------------------------------------------
_USES = re.compile(r"^([^/@\s]+)/([^@\s]+)@(\S+)$")
_FIRST_PARTY = {"actions", "github"}


def _uses_nodes(root: yaml.Node) -> Iterator[yaml.Node]:
    for _jn, job in jobs(root):
        u = nget(job, "uses")
        if u is not None:
            yield u
        for st in steps(job):
            u = nget(st, "uses")
            if u is not None:
                yield u


@register_check("gha_unpinned_action")
def gha_unpinned_action(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for root in workflows(ctx):
        for u in _uses_nodes(root):
            v = nstr(u) or ""
            m = _USES.match(v)
            if not m or m.group(1).lower() in _FIRST_PARTY:
                continue
            if not re.fullmatch(r"[0-9a-f]{40}", m.group(3)):
                hits.append(hit_at(ctx, u, f"Ucuncu taraf action '{v}' commit SHA ile sabitlenmemis.", match=v))
    return hits


# -- IAC-GHA-004 ----------------------------------------------------------------
@register_check("gha_permissions_write_all")
def gha_permissions_write_all(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for root in workflows(ctx):
        nodes = [nget(root, "permissions")] + [nget(j, "permissions") for _n, j in jobs(root)]
        for p in nodes:
            if isinstance(p, yaml.ScalarNode) and p.value.strip().lower() == "write-all":
                hits.append(hit_at(ctx, p, "permissions: write-all GITHUB_TOKEN'a tum yazma yetkilerini verir."))
    return hits


# -- IAC-GHA-005 ----------------------------------------------------------------
_ECHO_SECRET = re.compile(r"(?im)^[^\n#]*\b(?:echo|printf|cat|print|Write-Host|Write-Output)\b[^\n]*\$\{\{\s*secrets\.[^}]*\}\}[^\n]*$")


@register_check("gha_echo_secret")
def gha_echo_secret(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    msg = "Secret bir komut satirinda echo/yazdir ile kullaniliyor; log'lara sizabilir."
    for root in workflows(ctx):
        for _jn, job in jobs(root):
            for st in steps(job):
                run = nget(st, "run")
                if isinstance(run, yaml.ScalarNode):
                    for h in _scalar_hits(ctx, run, _ECHO_SECRET, msg):
                        h.match = re.search(r"\$\{\{\s*secrets\.[^}]*\}\}", h.match).group(0)  # type: ignore[union-attr]
                        hits.append(h)
    return hits


# -- IAC-GHA-006 ----------------------------------------------------------------
@register_check("gha_no_permissions")
def gha_no_permissions(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for root in workflows(ctx):
        if nget(root, "permissions") is not None:
            continue
        js = list(jobs(root))
        if js and all(nget(j, "permissions") is not None for _n, j in js):
            continue
        jn = nget(root, "jobs")
        hits.append(hit_at(ctx, jn if jn is not None else root,
                           "Acik 'permissions' tanimi yok; GITHUB_TOKEN depo varsayilan (genis) yetkisini alir.",
                           match="jobs"))
    return hits
