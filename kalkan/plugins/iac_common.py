"""OZ-005: IaC check'leri icin ortak yardimcilar (YAML dugum gezgini, sir anahtari regex'i).

Bu modulde check KAYDEDILMEZ; yalnizca iac_*.py dosyalari tarafindan kullanilir.
"""
from __future__ import annotations

import re
from typing import Any, Iterator

import yaml

from kalkan.engine.context import FileContext, Hit

SECRET_KEY_RE = re.compile(
    r"(?i)(pass(?:word|wd)?|passphrase|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential)")
SECRET_KEY_EXCLUDE_RE = re.compile(r"(?i)(_file|_path|_url|_name|_id)$")


def is_secret_key(key: str) -> bool:
    return bool(SECRET_KEY_RE.search(key)) and not SECRET_KEY_EXCLUDE_RE.search(key)


def is_literal_secret_value(value: Any) -> bool:
    """Bos olmayan, degiskene/sablona referans vermeyen duz deger mi?"""
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return False
    s = str(value).strip()
    if not s or s.startswith("$") or "{{" in s or s.startswith("<") and s.endswith(">"):
        return False
    return True


def yaml_documents(ctx: FileContext) -> list[tuple[Any, yaml.Node]]:
    """[(duz_veri, kok_dugum)] - cok belgeli YAML; dugumler satir isaretlidir. Hatada []."""
    cached = getattr(ctx, "_iac_yaml_docs", None)
    if cached is not None:
        return cached
    out: list[tuple[Any, yaml.Node]] = []
    loader = yaml.SafeLoader(ctx.text)
    try:
        while loader.check_node():
            node = loader.get_node()
            out.append((loader.construct_document(node), node))
    except yaml.YAMLError:
        out = []
    finally:
        loader.dispose()
    ctx._iac_yaml_docs = out  # type: ignore[attr-defined]
    return out


# -- dugum gezgini ----------------------------------------------------------
def nget(node: yaml.Node | None, key: str) -> yaml.Node | None:
    r = nget_pair(node, key)
    return r[1] if r else None


def nget_pair(node: yaml.Node | None, key: str) -> tuple[yaml.Node, yaml.Node] | None:
    if isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            if isinstance(k, yaml.ScalarNode) and k.value == key:
                return k, v
    return None


def nitems(node: yaml.Node | None) -> list[tuple[str, yaml.Node, yaml.Node]]:
    """Mapping dugumunun (anahtar_metni, anahtar_dugumu, deger_dugumu) listesi."""
    if not isinstance(node, yaml.MappingNode):
        return []
    return [(k.value, k, v) for k, v in node.value if isinstance(k, yaml.ScalarNode)]


def nseq(node: yaml.Node | None) -> list[yaml.Node]:
    return list(node.value) if isinstance(node, yaml.SequenceNode) else []


def nstr(node: yaml.Node | None) -> str | None:
    return node.value if isinstance(node, yaml.ScalarNode) else None


def nline(node: yaml.Node) -> int:
    return node.start_mark.line + 1


def ncol(node: yaml.Node) -> int:
    return node.start_mark.column + 1


def hit_at(ctx: FileContext, node: yaml.Node, message: str | None = None, match: str | None = None) -> Hit:
    ln = nline(node)
    return Hit(line=ln, column=ncol(node), match=match if match is not None else (ctx.line_text(ln).strip() or ctx.name),
               message=message)


def node_path(root: yaml.Node | None, path: list) -> yaml.Node | None:
    """Yol boyunca iner (str anahtar / int indeks); bulunamazsa None."""
    cur = root
    for p in path:
        if cur is None:
            return None
        cur = nget(cur, p) if isinstance(p, str) else (
            cur.value[p] if isinstance(cur, yaml.SequenceNode) and 0 <= p < len(cur.value) else None)
    return cur


def best_node(root: yaml.Node, path: list) -> yaml.Node:
    """Yolun var olan en uzun on ekindeki dugum; son str anahtar varsa anahtar dugumu."""
    cur = root
    for i, p in enumerate(path):
        if isinstance(p, str):
            pair = nget_pair(cur, p)
            if pair is None:
                return cur
            cur = pair[0] if i == len(path) - 1 else pair[1]
        else:
            if isinstance(cur, yaml.SequenceNode) and 0 <= p < len(cur.value):
                cur = cur.value[p]
            else:
                return cur
    return cur


def iter_k8s_objects(ctx: FileContext) -> Iterator[tuple[yaml.Node, dict, list]]:
    """(kok_dugum, nesne, on_yol): apiVersion+kind tasiyan her nesne; `List` kinds acilir."""
    for doc, root in yaml_documents(ctx):
        if not isinstance(doc, dict):
            continue
        if doc.get("kind") == "List" and isinstance(doc.get("items"), list):
            for i, it in enumerate(doc["items"]):
                if isinstance(it, dict) and "kind" in it and "apiVersion" in it:
                    yield root, it, ["items", i]
        elif "kind" in doc and "apiVersion" in doc:
            yield root, doc, []
