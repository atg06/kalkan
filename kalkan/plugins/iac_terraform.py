"""OZ-005: Terraform (AWS) check'leri - Checkov CKV_AWS / tfsec / Trivy AVD yaklasimi.

`iac_hcl.parse_hcl` ile blok/atama duzeyinde ayristirilir. Cok dosyali modul iliskileri
(baska dosyadaki ayri kaynaklar) yalnizca ayni dosya icinde cozulur; bu bilinen bir sinirdir.
"""
from __future__ import annotations

import re
from typing import Iterator

from kalkan.engine.context import FileContext, Hit
from kalkan.plugins import register_check
from kalkan.plugins.iac_hcl import Attr, Block, Expr, parse_hcl, resources


def _root(ctx: FileContext) -> Block:
    r = getattr(ctx, "_iac_hcl", None)
    if r is None:
        r = parse_hcl(ctx.text)
        ctx._iac_hcl = r  # type: ignore[attr-defined]
    return r


def _res_hit(ctx: FileContext, b: Block, attr: Attr | None, msg: str, node: Block | None = None) -> Hit:
    if attr is not None:
        return Hit(line=attr.line, column=attr.col, match=ctx.line_text(attr.line).strip(), message=msg)
    tgt = node or b
    return Hit(line=tgt.line, column=tgt.col, match=f'{b.labels[0]}.{b.labels[1]}', message=msg)


def _is_true(v) -> bool:
    return v is True or (isinstance(v, str) and not isinstance(v, Expr) and v.lower() == "true")


def _is_false(v) -> bool:
    return v is False or (isinstance(v, str) and not isinstance(v, Expr) and v.lower() == "false")


def _mentions(b: Block, other: Block) -> bool:
    """other bloku, b kaynagina (ad ile) atifta bulunuyor mu?"""
    needle = f"{b.labels[0]}.{b.labels[1]}"
    return any(needle in a.raw for blk in other.walk() for a in blk.attrs.values())


# -- 001: S3 public ACL ---------------------------------------------------------
_PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}


@register_check("tf_s3_public_acl")
def tf_s3_public_acl(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for b in resources(_root(ctx), "aws_s3_bucket", "aws_s3_bucket_acl"):
        a = b.attr("acl")
        if a is not None and isinstance(a.value, str) and a.value in _PUBLIC_ACLS:
            hits.append(_res_hit(ctx, b, a, f"S3 ACL '{a.value}' kovayi herkese/kimligi dogrulanmis kullanicilara acar."))
    return hits


# -- 002: public access block kapali -----------------------------------------------
@register_check("tf_s3_public_access_block_off")
def tf_s3_public_access_block_off(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for b in resources(_root(ctx), "aws_s3_bucket_public_access_block"):
        for k in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"):
            a = b.attr(k)
            if a is not None and _is_false(a.value):
                hits.append(_res_hit(ctx, b, a, f"S3 public access block: {k} = false."))
    return hits


# -- 003: S3 sifreleme yok ---------------------------------------------------------
@register_check("tf_s3_no_encryption")
def tf_s3_no_encryption(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    root = _root(ctx)
    sse = list(resources(root, "aws_s3_bucket_server_side_encryption_configuration"))
    hits = []
    for b in resources(root, "aws_s3_bucket"):
        if b.sub("server_side_encryption_configuration"):
            continue
        if any(_mentions(b, s) for s in sse):
            continue
        hits.append(_res_hit(ctx, b, None, "S3 kovasi icin sunucu tarafi sifreleme yapilandirilmamis."))
    return hits


# -- 004/005: guvenlik grubu 0.0.0.0/0 + 22 / 3389 ---------------------------------------
def _open_cidrs(b: Block) -> list[Attr]:
    out = []
    for k in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"):
        a = b.attr(k)
        if a is None:
            continue
        v = a.value
        vals = v if isinstance(v, list) else [v]
        if any(isinstance(x, str) and not isinstance(x, Expr) and x in ("0.0.0.0/0", "::/0") for x in vals):
            out.append(a)
    return out


def _covers(b: Block, port: int) -> bool:
    proto = b.val("protocol", b.val("ip_protocol"))
    if str(proto) in ("-1", "all"):
        return True
    if proto is not None and str(proto).lower() not in ("tcp", "6"):
        return False
    lo, hi = b.val("from_port"), b.val("to_port")
    if not isinstance(lo, int) or not isinstance(hi, int):
        return False
    return lo <= port <= hi


def _sg_rules(root: Block) -> Iterator[tuple[Block, Block]]:
    """(kaynak, giris_kurali_blogu)"""
    for r in resources(root, "aws_security_group"):
        for ing in r.sub("ingress"):
            yield r, ing
    for r in resources(root, "aws_security_group_rule"):
        if str(r.val("type", "")).lower() == "ingress":
            yield r, r
    for r in resources(root, "aws_vpc_security_group_ingress_rule"):
        yield r, r


def _sg_check(name: str, port: int, label: str) -> None:
    def check(ctx: FileContext, params: dict | None = None) -> list[Hit]:
        hits = []
        for res, rule in _sg_rules(_root(ctx)):
            cidrs = _open_cidrs(rule)
            if cidrs and _covers(rule, port):
                hits.append(_res_hit(ctx, res, cidrs[0], f"{label} (port {port}) tum internete (0.0.0.0/0) acik."))
        return hits

    check.__name__ = name
    register_check(name)(check)


_sg_check("tf_sg_open_ssh", 22, "SSH")
_sg_check("tf_sg_open_rdp", 3389, "RDP")


# -- 006: RDS publicly_accessible ----------------------------------------------------
@register_check("tf_rds_public")
def tf_rds_public(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for b in resources(_root(ctx), "aws_db_instance", "aws_rds_cluster_instance"):
        a = b.attr("publicly_accessible")
        if a is not None and _is_true(a.value):
            hits.append(_res_hit(ctx, b, a, "RDS veritabani internetten erisilebilir (publicly_accessible = true)."))
    return hits


# -- 007: RDS sifrelenmemis ----------------------------------------------------------
@register_check("tf_rds_unencrypted")
def tf_rds_unencrypted(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for b in resources(_root(ctx), "aws_db_instance", "aws_rds_cluster"):
        if b.attr("replicate_source_db") is not None or b.attr("snapshot_identifier") is not None:
            continue
        a = b.attr("storage_encrypted")
        if a is None or _is_false(a.value):
            hits.append(_res_hit(ctx, b, a, "RDS depolama sifrelemesi kapali (storage_encrypted != true)."))
    return hits


# -- 008: EBS sifrelenmemis -----------------------------------------------------------
@register_check("tf_ebs_unencrypted")
def tf_ebs_unencrypted(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    root = _root(ctx)
    for b in resources(root, "aws_ebs_volume"):
        a = b.attr("encrypted")
        if a is None or _is_false(a.value):
            hits.append(_res_hit(ctx, b, a, "EBS birimi sifrelenmemis (encrypted != true)."))
    for b in resources(root, "aws_instance", "aws_launch_template", "aws_launch_configuration"):
        for t in ("root_block_device", "ebs_block_device"):
            for d in b.sub(t):
                a = d.attr("encrypted")
                if a is not None and _is_false(a.value):
                    hits.append(_res_hit(ctx, b, a, f"{t} sifrelemesi kapali (encrypted = false)."))
    return hits


# -- 009: IAM "*:*" ----------------------------------------------------------------------
_STAR = r'"\*(?::\*)?"'
_ACTION_STAR = re.compile(rf'(?i)"?Action"?\s*[=:]\s*(?:\[\s*)?{_STAR}')
_RES_STAR = re.compile(rf'(?i)"?Resource"?\s*[=:]\s*(?:\[\s*)?{_STAR}')


def _json_statements(raw: str) -> list[str]:
    return re.split(r"(?i)(?=\bEffect\b)", raw)


@register_check("tf_iam_wildcard_policy")
def tf_iam_wildcard_policy(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    root = _root(ctx)
    msg = 'IAM politikasi her kaynakta her eyleme izin veriyor (Action "*" + Resource "*").'
    for b in resources(root, "aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy",
                       "aws_iam_group_policy", "aws_iam_policy_attachment"):
        a = b.attr("policy")
        if a is None:
            continue
        for st in _json_statements(a.raw):
            if re.search(r'(?i)Effect"?\s*[=:]\s*"Deny"', st):
                continue
            if _ACTION_STAR.search(st) and _RES_STAR.search(st):
                hits.append(_res_hit(ctx, b, a, msg))
                break
    for b in root.blocks:
        if b.type == "data" and b.labels[:1] == ["aws_iam_policy_document"]:
            for st in b.sub("statement"):
                eff = str(st.val("effect", "Allow")).lower()
                acts, res = st.val("actions"), st.val("resources")
                if eff == "allow" and isinstance(acts, list) and isinstance(res, list) \
                        and any(x in ("*", "*:*") for x in acts) and "*" in res:
                    a = st.attr("actions")
                    hits.append(Hit(line=a.line, column=a.col, match=ctx.line_text(a.line).strip(), message=msg))
    return hits


# -- 010-012: logging kapali -----------------------------------------------------------------
@register_check("tf_cloudtrail_logging_off")
def tf_cloudtrail_logging_off(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for b in resources(_root(ctx), "aws_cloudtrail"):
        a = b.attr("enable_logging")
        if a is not None and _is_false(a.value):
            hits.append(_res_hit(ctx, b, a, "CloudTrail gunlugu kapali (enable_logging = false)."))
    return hits


@register_check("tf_s3_no_logging")
def tf_s3_no_logging(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    root = _root(ctx)
    logs = list(resources(root, "aws_s3_bucket_logging"))
    hits = []
    for b in resources(root, "aws_s3_bucket"):
        if b.sub("logging") or any(_mentions(b, s) for s in logs):
            continue
        # erisim gunlugu tutan hedef kovanin kendisi (acl = log-delivery-write) hari tutulur
        if str(b.val("acl", "")) == "log-delivery-write":
            continue
        hits.append(_res_hit(ctx, b, None, "S3 erisim gunlugu (logging) yapilandirilmamis."))
    return hits


@register_check("tf_lb_access_logs_off")
def tf_lb_access_logs_off(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for b in resources(_root(ctx), "aws_lb", "aws_alb", "aws_elb"):
        blocks = b.sub("access_logs")
        if not blocks:
            hits.append(_res_hit(ctx, b, None, "Yuk dengeleyici erisim gunlukleri (access_logs) tanimli degil."))
            continue
        for al in blocks:
            a = al.attr("enabled")
            if a is not None and _is_false(a.value):
                hits.append(_res_hit(ctx, b, a, "Yuk dengeleyici erisim gunlukleri kapali (enabled = false)."))
    return hits


# -- 013: KMS anahtar rotasyonu ---------------------------------------------------------------
@register_check("tf_kms_rotation_off")
def tf_kms_rotation_off(ctx: FileContext, params: dict | None = None) -> list[Hit]:
    hits = []
    for b in resources(_root(ctx), "aws_kms_key"):
        spec = b.val("customer_master_key_spec", "SYMMETRIC_DEFAULT")
        if isinstance(spec, str) and spec != "SYMMETRIC_DEFAULT":
            continue
        a = b.attr("enable_key_rotation")
        if a is None or _is_false(a.value):
            hits.append(_res_hit(ctx, b, a, "KMS anahtar rotasyonu kapali (enable_key_rotation != true)."))
    return hits
