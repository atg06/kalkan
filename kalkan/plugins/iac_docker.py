"""OZ-005: Dockerfile IaC check'leri (Hadolint / Trivy DS / Checkov yaklasimi).

Basit ayristirici: cok satirli `\\` birlestirme, yorum satirlari, parser directive (`# escape=`),
heredoc govdeleri, FROM asamalari (multi-stage).
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

from kalkan.engine.context import FileContext, Hit
from kalkan.plugins import register_check
from kalkan.plugins.iac_common import is_literal_secret_value, is_secret_key

_HEREDOC = re.compile(r"<<-?\s*[\"']?([A-Za-z_][A-Za-z0-9_]*)[\"']?")


@dataclass
class Instr:
    cmd: str
    args: str
    line: int
    end_line: int


@dataclass
class Stage:
    frm: Instr
    image: str
    alias: str | None
    instrs: list[Instr] = field(default_factory=list)


def parse_dockerfile(text: str) -> list[Instr]:
    """Satir birlestirilmis talimat listesi. Yorumlar atlanir; heredoc govdesi args'a eklenir."""
    lines = text.split("\n")
    escape = "\\"
    for ln in lines:
        s = ln.strip()
        if not s:
            continue
        m = re.match(r"#\s*escape\s*=\s*(\S)\s*$", s, re.I)
        if m:
            escape = m.group(1)
            continue
        if not s.startswith("#"):
            break
        if not re.match(r"#\s*[A-Za-z]+\s*=", s):
            break
    out: list[Instr] = []
    i, n = 0, len(lines)
    while i < n:
        raw = lines[i].rstrip("\r")
        s = raw.strip()
        if not s or s.startswith("#"):
            i += 1
            continue
        start = i
        buf = raw.rstrip()
        while buf.endswith(escape):
            buf = buf[:-1].rstrip()
            i += 1
            if i >= n:
                break
            st = lines[i].strip()
            if not st or st.startswith("#"):  # yorum/bos satir devam zincirini bozmaz
                buf += " " + escape
                continue
            buf += " " + st
        parts = buf.strip().split(None, 1)
        cmd = parts[0].upper()
        args = parts[1] if len(parts) > 1 else ""
        # heredoc
        if cmd in ("RUN", "COPY", "ADD"):
            hm = _HEREDOC.search(args)
            if hm:
                tag = hm.group(1)
                body = []
                j = i + 1
                while j < n and lines[j].strip() != tag:
                    body.append(lines[j].rstrip("\r"))
                    j += 1
                args = args + "\n" + "\n".join(body)
                i = min(j, n - 1)
        out.append(Instr(cmd, args, start + 1, i + 1))
        i += 1
    return out


def stages(instrs: list[Instr]) -> list[Stage]:
    out: list[Stage] = []
    for ins in instrs:
        if ins.cmd == "FROM":
            toks = [t for t in ins.args.split() if not t.startswith("--")]
            image = toks[0] if toks else ""
            alias = toks[2] if len(toks) >= 3 and toks[1].upper() == "AS" else None
            out.append(Stage(ins, image, alias))
        elif out:
            out[-1].instrs.append(ins)
    return out


def _stage_by_alias(sts: list[Stage], image: str, before: int) -> Stage | None:
    for s in sts[:before]:
        if s.alias and s.alias.lower() == image.lower():
            return s
    return None


def _run_texts(instrs: list[Instr]) -> list[Instr]:
    return [i for i in instrs if i.cmd == "RUN"]


def _hit(ctx: FileContext, ins: Instr, message: str | None = None, match: str | None = None) -> Hit:
    return Hit(line=ins.line, column=1, end_line=ins.end_line,
               match=match or f"{ins.cmd} {ins.args}"[:200], message=message)


# -- IAC-DOCKER-001 -------------------------------------------------------------
def _effective_user(sts: list[Stage], idx: int, depth: int = 0) -> tuple[str | None, Instr | None]:
    st = sts[idx]
    for ins in reversed(st.instrs):
        if ins.cmd == "USER":
            return ins.args.strip().split()[0] if ins.args.strip() else "", ins
    base = _stage_by_alias(sts, st.image, idx)
    if base is not None and depth < 10:
        return _effective_user(sts, sts.index(base), depth + 1)
    return None, None


@register_check("docker_root_user")
def docker_root_user(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    sts = stages(parse_dockerfile(ctx.text))
    if not sts:
        return []
    user, ins = _effective_user(sts, len(sts) - 1)
    if user is None:
        f = sts[-1].frm
        return [_hit(ctx, f, "USER talimati yok: konteyner varsayilan olarak root calisir.")]
    base = user.split(":")[0].strip("\"'").lower()
    if base in ("root", "0") and ins is not None:
        return [_hit(ctx, ins, "Konteyner root kullanicisi ile calisiyor.")]
    return []


# -- IAC-DOCKER-002 -------------------------------------------------------------
@register_check("docker_latest_tag")
def docker_latest_tag(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    sts = stages(parse_dockerfile(ctx.text))
    hits = []
    for idx, st in enumerate(sts):
        img = st.image
        if not img or img.lower() == "scratch" or "@sha256:" in img or "$" in img:
            continue
        if _stage_by_alias(sts, img, idx) is not None:
            continue
        last = img.rsplit("/", 1)[-1]
        if ":" not in last:
            hits.append(_hit(ctx, st.frm, f"'{img}' imaji surum etiketi olmadan kullaniliyor (latest)."))
        elif last.split(":", 1)[1].lower() == "latest":
            hits.append(_hit(ctx, st.frm, f"'{img}' imaji :latest etiketi ile kullaniliyor."))
    return hits


# -- IAC-DOCKER-003 -------------------------------------------------------------
_ARCHIVE_RE = re.compile(r"(?i)\.(tar|tar\.gz|tgz|tar\.bz2|tbz2?|tar\.xz|txz)$")


@register_check("docker_add_instead_of_copy")
def docker_add_instead_of_copy(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for ins in parse_dockerfile(ctx.text):
        if ins.cmd != "ADD":
            continue
        a = ins.args.strip()
        if a.startswith("["):
            try:
                import json
                toks = [str(x) for x in json.loads(a)]
            except ValueError:
                toks = a.strip("[]").split()
        else:
            try:
                toks = shlex.split(a)
            except ValueError:
                toks = a.split()
        toks = [t for t in toks if not t.startswith("--")]
        srcs = toks[:-1] if len(toks) > 1 else toks
        if srcs and all(_ARCHIVE_RE.search(s) and not re.match(r"(?i)(https?|git)://", s) for s in srcs):
            continue
        hits.append(_hit(ctx, ins, "ADD yerine COPY kullanin (ADD uzak URL indirir / otomatik acar)."))
    return hits


# -- IAC-DOCKER-004 -------------------------------------------------------------
_CURL_SH = re.compile(
    r"(?is)\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:(?:/\S*/)?(?:ba|z|da|k)?sh|python[0-9.]*|perl|ruby)\b"
    r"|(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|(?:ba|z)?sh\s+-c\s+[\"']\$\(\s*(?:curl|wget)\b")


@register_check("docker_curl_pipe_sh")
def docker_curl_pipe_sh(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for ins in _run_texts(parse_dockerfile(ctx.text)):
        m = _CURL_SH.search(ins.args)
        if m:
            hits.append(_hit(ctx, ins, "Uzak betik indirilip dogrudan kabukta calistiriliyor (curl | sh).",
                             match=m.group(0).strip()[:200]))
    return hits


# -- IAC-DOCKER-005 -------------------------------------------------------------
_APT_INSTALL = re.compile(r"\bapt(?:-get)?\b(?:\s+-\S+(?:\s+\S+=\S+)?)*\s+install\b")


@register_check("docker_apt_no_recommends")
def docker_apt_no_recommends(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for ins in _run_texts(parse_dockerfile(ctx.text)):
        for seg in re.split(r"&&|;|\|\||\n", ins.args):
            if _APT_INSTALL.search(seg) and "--no-install-recommends" not in seg \
                    and not re.search(r"Install-Recommends[=\"' ]+(false|0)", seg, re.I):
                hits.append(_hit(ctx, ins, "apt-get install --no-install-recommends olmadan calisiyor.",
                                 match=seg.strip()[:200]))
                break
    return hits


# -- IAC-DOCKER-006 -------------------------------------------------------------
def _env_pairs(ins: Instr) -> list[tuple[str, str]]:
    a = ins.args.strip()
    if not a:
        return []
    if ins.cmd == "ARG":
        k, sep, v = a.partition("=")
        return [(k.strip(), v.strip().strip("\"'"))] if sep else []
    try:
        toks = shlex.split(a)
    except ValueError:
        toks = a.split()
    if toks and "=" not in toks[0]:  # ENV KEY value
        return [(toks[0], " ".join(toks[1:]))]
    return [tuple(t.split("=", 1)) for t in toks if "=" in t]  # type: ignore[misc]


@register_check("docker_secret_in_env")
def docker_secret_in_env(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for ins in parse_dockerfile(ctx.text):
        if ins.cmd not in ("ENV", "ARG"):
            continue
        for k, v in _env_pairs(ins):
            if is_secret_key(k) and is_literal_secret_value(v):
                hits.append(_hit(ctx, ins, f"{ins.cmd} {k} icinde acik metin sir var (imaj katmanlarinda kalir).",
                                 match=v))
    return hits


# -- IAC-DOCKER-007 -------------------------------------------------------------
def _has_healthcheck(sts: list[Stage], idx: int, depth: int = 0) -> bool:
    st = sts[idx]
    for ins in reversed(st.instrs):
        if ins.cmd == "HEALTHCHECK":
            return not ins.args.strip().upper().startswith("NONE")
    base = _stage_by_alias(sts, st.image, idx)
    if base is not None and depth < 10:
        return _has_healthcheck(sts, sts.index(base), depth + 1)
    return False


@register_check("docker_no_healthcheck")
def docker_no_healthcheck(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    sts = stages(parse_dockerfile(ctx.text))
    if not sts or _has_healthcheck(sts, len(sts) - 1):
        return []
    return [_hit(ctx, sts[-1].frm, "HEALTHCHECK talimati tanimli degil.")]


# -- IAC-DOCKER-008 -------------------------------------------------------------
@register_check("docker_sudo")
def docker_sudo(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for ins in _run_texts(parse_dockerfile(ctx.text)):
        m = re.search(r"(?<![\w./-])sudo\b(?!\s*(?:apt-get\s+)?install\s+sudo)", ins.args)
        if m and not re.search(r"\b(?:install|add|apk add)\b[^&;|]*\bsudo\b", ins.args):
            hits.append(_hit(ctx, ins, "RUN icinde sudo kullaniliyor.", match=ins.args[m.start():m.start() + 80]))
    return hits


# -- IAC-DOCKER-009 -------------------------------------------------------------
_CHMOD_777 = re.compile(r"\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777|a\+rwx|ugo\+rwx)\b")


@register_check("docker_chmod_777")
def docker_chmod_777(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for ins in _run_texts(parse_dockerfile(ctx.text)):
        m = _CHMOD_777.search(ins.args)
        if m:
            hits.append(_hit(ctx, ins, "Dosya/dizin izinleri herkese acik (chmod 777).", match=m.group(0)))
    return hits


# -- IAC-DOCKER-010 -------------------------------------------------------------
@register_check("docker_expose_ssh")
def docker_expose_ssh(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for ins in parse_dockerfile(ctx.text):
        if ins.cmd == "EXPOSE" and any(re.fullmatch(r"22(?:/(?:tcp|udp))?", t) for t in ins.args.split()):
            hits.append(_hit(ctx, ins, "SSH portu (22) disariya aciliyor."))
    return hits
