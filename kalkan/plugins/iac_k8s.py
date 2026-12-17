"""OZ-005: Kubernetes manifest check'leri (Checkov CKV_K8S / kube-score / Trivy KSV yaklasimi).

Cok belgeli YAML desteklenir; `kind: List` acilir. Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet,
ReplicationController, Job ve CronJob is yuklerinde pod sablonu incelenir.
"""
from __future__ import annotations

from typing import Callable, Iterator

from kalkan.engine.context import FileContext, Hit
from kalkan.plugins import register_check
from kalkan.plugins.iac_common import best_node, hit_at, iter_k8s_objects

_POD_PATHS: dict[str, list[str]] = {
    "Pod": ["spec"],
    "Deployment": ["spec", "template", "spec"],
    "StatefulSet": ["spec", "template", "spec"],
    "DaemonSet": ["spec", "template", "spec"],
    "ReplicaSet": ["spec", "template", "spec"],
    "ReplicationController": ["spec", "template", "spec"],
    "Job": ["spec", "template", "spec"],
    "CronJob": ["spec", "jobTemplate", "spec", "template", "spec"],
}
_CONTAINER_KEYS = ("containers", "initContainers", "ephemeralContainers")


def _dig(obj, path):
    for p in path:
        if isinstance(obj, dict):
            obj = obj.get(p)
        else:
            return None
    return obj


def pod_specs(ctx: FileContext) -> Iterator[tuple]:
    """(kok_dugum, nesne, pod_yolu, podspec) uclusu."""
    for root, obj, prefix in iter_k8s_objects(ctx):
        sub = _POD_PATHS.get(obj.get("kind"))
        if sub is None:
            continue
        ps = _dig(obj, sub)
        if isinstance(ps, dict):
            yield root, obj, prefix + sub, ps


def containers(ctx: FileContext) -> Iterator[tuple]:
    """(kok_dugum, kapsayici_yolu, kapsayici, podspec)."""
    for root, _obj, ppath, ps in pod_specs(ctx):
        for key in _CONTAINER_KEYS:
            lst = ps.get(key)
            if isinstance(lst, list):
                for i, c in enumerate(lst):
                    if isinstance(c, dict):
                        yield root, ppath + [key, i], c, ps


def _sc(d) -> dict:
    sc = d.get("securityContext") if isinstance(d, dict) else None
    return sc if isinstance(sc, dict) else {}


def _cname(c: dict) -> str:
    return str(c.get("name", "?"))


def _container_check(name: str, pred: Callable[[dict, dict], tuple[list, str] | None]) -> None:
    """pred(kapsayici, podspec) -> (kapsayici_ici_yol, mesaj) | None  ile check kaydeder."""

    def check(ctx: FileContext, params: dict | None = None) -> list[Hit]:
        hits = []
        for root, cpath, c, ps in containers(ctx):
            r = pred(c, ps)
            if r:
                sub, msg = r
                node = best_node(root, cpath + sub)
                hits.append(hit_at(ctx, node, f"Kapsayici '{_cname(c)}': {msg}"))
        return hits

    check.__name__ = name
    register_check(name)(check)


def _p_privileged(c, ps):
    if _sc(c).get("privileged") is True:
        return ["securityContext", "privileged"], "privileged: true (tam ana makine yetkisi)."


def _p_priv_esc(c, ps):
    if _sc(c).get("allowPrivilegeEscalation") is not False:
        return ["securityContext", "allowPrivilegeEscalation"], \
            "allowPrivilegeEscalation false olarak ayarlanmamis."


def _p_non_root(c, ps):
    csc, psc = _sc(c), _sc(ps)
    eff = csc.get("runAsNonRoot", psc.get("runAsNonRoot"))
    user = csc.get("runAsUser", psc.get("runAsUser"))
    if eff is True or (isinstance(user, int) and not isinstance(user, bool) and user > 0 and eff is not False):
        return None
    return ["securityContext", "runAsNonRoot"], "runAsNonRoot: true ayarlanmamis (root calisabilir)."


def _p_caps(c, ps):
    caps = _dig(c, ["securityContext", "capabilities", "add"])
    if isinstance(caps, list):
        bad = [str(x) for x in caps if str(x).upper().replace("CAP_", "") in ("SYS_ADMIN", "ALL")]
        if bad:
            return ["securityContext", "capabilities", "add"], f"tehlikeli capability eklenmis: {', '.join(bad)}."


def _p_ro_root(c, ps):
    if _sc(c).get("readOnlyRootFilesystem") is not True:
        return ["securityContext", "readOnlyRootFilesystem"], "readOnlyRootFilesystem: true degil."


def _p_limits(c, ps):
    lim = _dig(c, ["resources", "limits"])
    missing = [k for k in ("cpu", "memory") if not (isinstance(lim, dict) and lim.get(k))]
    if missing:
        return ["resources", "limits"], f"kaynak limiti eksik: {', '.join(missing)}."


def _p_latest(c, ps):
    img = c.get("image")
    if not isinstance(img, str) or "{{" in img or "$" in img or "@sha256:" in img:
        return None
    last = img.rsplit("/", 1)[-1]
    if ":" not in last:
        return ["image"], f"'{img}' imaji etiketsiz (latest)."
    if last.split(":", 1)[1].lower() == "latest":
        return ["image"], f"'{img}' imaji :latest etiketli."


_container_check("k8s_privileged", _p_privileged)
_container_check("k8s_allow_privilege_escalation", _p_priv_esc)
_container_check("k8s_run_as_non_root_missing", _p_non_root)
_container_check("k8s_dangerous_capabilities", _p_caps)
_container_check("k8s_read_only_root_fs_missing", _p_ro_root)
_container_check("k8s_resource_limits_missing", _p_limits)
_container_check("k8s_latest_image", _p_latest)


def _pod_flag(name: str, key: str, label: str) -> None:
    def check(ctx: FileContext, params: dict | None = None) -> list[Hit]:
        hits = []
        for root, _obj, ppath, ps in pod_specs(ctx):
            if ps.get(key) is True:
                hits.append(hit_at(ctx, best_node(root, ppath + [key]), f"{key}: true - {label}"))
        return hits

    check.__name__ = name
    register_check(name)(check)


_pod_flag("k8s_host_network", "hostNetwork", "pod ana makinenin ag ad alanini paylasiyor.")
_pod_flag("k8s_host_pid", "hostPID", "pod ana makinenin surec ad alanini paylasiyor.")
_pod_flag("k8s_host_ipc", "hostIPC", "pod ana makinenin IPC ad alanini paylasiyor.")


@register_check("k8s_host_path")
def k8s_host_path(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for root, _obj, ppath, ps in pod_specs(ctx):
        vols = ps.get("volumes")
        if isinstance(vols, list):
            for i, v in enumerate(vols):
                if isinstance(v, dict) and "hostPath" in v:
                    hp = v["hostPath"]
                    path = hp.get("path") if isinstance(hp, dict) else hp
                    hits.append(hit_at(ctx, best_node(root, ppath + ["volumes", i, "hostPath"]),
                                       f"hostPath birimi ana makine dizinini baglar: {path}"))
    return hits


_NAMESPACED_WORKLOADS = set(_POD_PATHS) | {"Service", "ConfigMap", "Secret", "Ingress", "ServiceAccount"}


@register_check("k8s_default_namespace")
def k8s_default_namespace(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for root, obj, prefix in iter_k8s_objects(ctx):
        kind = obj.get("kind")
        md = obj.get("metadata")
        if not isinstance(md, dict):
            continue
        ns = md.get("namespace")
        if ns == "default":
            hits.append(hit_at(ctx, best_node(root, prefix + ["metadata", "namespace"]),
                               f"{kind} 'default' ad alaninda."))
        elif ns is None and kind in _POD_PATHS:
            hits.append(hit_at(ctx, best_node(root, prefix + ["metadata"]),
                               f"{kind} ad alani belirtmiyor (default'a duser)."))
    return hits


@register_check("k8s_secret_plain_stringdata")
def k8s_secret_plain_stringdata(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for root, obj, prefix in iter_k8s_objects(ctx):
        if obj.get("kind") != "Secret":
            continue
        sd = obj.get("stringData")
        if isinstance(sd, dict):
            for k, v in sd.items():
                if v not in (None, "") and "{{" not in str(v):
                    node = best_node(root, prefix + ["stringData", str(k)])
                    h = hit_at(ctx, node, f"Secret icinde '{k}' acik metin (stringData) olarak tutuluyor.",
                               match=str(v))
                    hits.append(h)
    return hits


def _rule_wildcards(rule: dict) -> list[str]:
    out = []
    for f in ("verbs", "resources", "apiGroups"):
        v = rule.get(f)
        if isinstance(v, list) and any(x == "*" for x in v):
            out.append(f)
    return out


@register_check("k8s_clusterrole_wildcard")
def k8s_clusterrole_wildcard(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for root, obj, prefix in iter_k8s_objects(ctx):
        if obj.get("kind") not in ("ClusterRole", "Role"):
            continue
        rules = obj.get("rules")
        if not isinstance(rules, list):
            continue
        for i, r in enumerate(rules):
            if isinstance(r, dict):
                w = _rule_wildcards(r)
                if w:
                    hits.append(hit_at(ctx, best_node(root, prefix + ["rules", i, w[0]]),
                                       f"{obj.get('kind')} '{_dig(obj, ['metadata', 'name'])}' joker (*) yetki veriyor: {', '.join(w)}."))
    return hits


@register_check("k8s_cluster_admin_binding")
def k8s_cluster_admin_binding(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for root, obj, prefix in iter_k8s_objects(ctx):
        if obj.get("kind") in ("ClusterRoleBinding", "RoleBinding") and \
                _dig(obj, ["roleRef", "name"]) == "cluster-admin":
            hits.append(hit_at(ctx, best_node(root, prefix + ["roleRef", "name"]),
                               "cluster-admin rolu baglaniyor (tam kume yetkisi)."))
    return hits

