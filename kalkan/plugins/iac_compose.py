"""OZ-005: docker-compose check'leri (Checkov / Trivy yaklasimi). services.* altini inceler."""
from __future__ import annotations

import re
from typing import Callable, Iterator

from kalkan.engine.context import FileContext, Hit
from kalkan.plugins import register_check
from kalkan.plugins.iac_common import (best_node, hit_at, is_literal_secret_value, is_secret_key,
                                       yaml_documents)

_SOCK = re.compile(r"(?:^|[:\s])/?(?:var/)?run/docker\.sock")


def services(ctx: FileContext) -> Iterator[tuple]:
    """(kok_dugum, servis_adi, servis_dict)."""
    for doc, root in yaml_documents(ctx):
        svcs = doc.get("services") if isinstance(doc, dict) else None
        if isinstance(svcs, dict):
            for name, svc in svcs.items():
                if isinstance(svc, dict):
                    yield root, str(name), svc


def _flag(name: str, key: str, pred: Callable, msg: str) -> None:
    def check(ctx: FileContext, params: dict | None = None) -> list[Hit]:
        hits = []
        for root, sname, svc in services(ctx):
            if key in svc and pred(svc[key]):
                hits.append(hit_at(ctx, best_node(root, ["services", sname, key]), f"Servis '{sname}': {msg}"))
        return hits

    check.__name__ = name
    register_check(name)(check)


def _truthy(v) -> bool:
    return v is True or (isinstance(v, str) and v.strip().lower() in ("true", "yes", "1"))


_flag("compose_privileged", "privileged", _truthy, "privileged: true (tam ana makine yetkisi).")
_flag("compose_network_host", "network_mode", lambda v: str(v).strip().lower() == "host",
      "network_mode: host (ana makine agi paylasilir).")
_flag("compose_pid_host", "pid", lambda v: str(v).strip().lower() == "host",
      "pid: host (ana makine surec alani paylasilir).")


@register_check("compose_docker_sock")
def compose_docker_sock(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for root, sname, svc in services(ctx):
        vols = svc.get("volumes")
        if not isinstance(vols, list):
            continue
        for i, v in enumerate(vols):
            src = v.get("source", "") if isinstance(v, dict) else v
            if isinstance(src, str) and _SOCK.search(src):
                hits.append(hit_at(ctx, best_node(root, ["services", sname, "volumes", i]),
                                   f"Servis '{sname}': docker.sock baglaniyor (konteynerden ana makineye tam kontrol)."))
    return hits


@register_check("compose_plain_password_env")
def compose_plain_password_env(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for root, sname, svc in services(ctx):
        env = svc.get("environment")
        pairs: list[tuple[str, object, list]] = []
        if isinstance(env, dict):
            pairs = [(str(k), v, ["services", sname, "environment", k]) for k, v in env.items()]
        elif isinstance(env, list):
            for i, e in enumerate(env):
                if isinstance(e, str) and "=" in e:
                    k, v = e.split("=", 1)
                    pairs.append((k, v, ["services", sname, "environment", i]))
        for k, v, path in pairs:
            if is_secret_key(k) and is_literal_secret_value(v):
                hits.append(hit_at(ctx, best_node(root, path),
                                   f"Servis '{sname}': {k} ortam degiskeninde acik metin parola/sir.", match=str(v)))
    return hits


@register_check("compose_dangerous_cap_add")
def compose_dangerous_cap_add(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for root, sname, svc in services(ctx):
        caps = svc.get("cap_add")
        if isinstance(caps, list):
            bad = [str(c) for c in caps if str(c).upper().replace("CAP_", "") in ("SYS_ADMIN", "ALL")]
            if bad:
                hits.append(hit_at(ctx, best_node(root, ["services", sname, "cap_add"]),
                                   f"Servis '{sname}': tehlikeli capability: {', '.join(bad)}."))
    return hits
