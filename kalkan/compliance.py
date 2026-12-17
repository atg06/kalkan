"""Compliance mapping (v0.2): findings -> OWASP Top 10 (2021), CWE Top 25 (2024), CIS Docker,
CIS Kubernetes and PCI-DSS v4.0 controls.

The mapping is INDICATIVE: it tells a reviewer which control families a finding touches. It is
not an audit result and not a certification. Static data only; nothing here touches the network.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Iterable

from kalkan.models import Finding

FRAMEWORKS = {
    "owasp": "OWASP Top 10 (2021)",
    "cwe25": "CWE Top 25 (2024)",
    "cis-docker": "CIS Docker Benchmark",
    "cis-k8s": "CIS Kubernetes Benchmark",
    "pci-dss": "PCI-DSS v4.0",
}

# -- OWASP Top 10 2021 -----------------------------------------------------------------------
OWASP = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}
_OWASP_BY_CWE: dict[str, list[str]] = {}
for _cat, _cwes in {
    "A01": [200, 250, 269, 276, 284, 346, 540, 548, 644, 668, 732, 942],
    "A02": [256, 311, 312, 319, 324, 326, 327, 328, 614],
    "A03": [77, 94],
    "A04": [209, 546, 770],
    "A05": [183, 215, 489, 693, 1188],
    "A06": [1104, 1357, 1395],
    "A07": [258, 287, 306, 307, 521, 798],
    "A08": [494, 829],
    "A09": [532, 778],
}.items():
    for _n in _cwes:
        _OWASP_BY_CWE.setdefault(f"CWE-{_n}", []).append(_cat)

# -- CWE Top 25 (2024 edition) ---------------------------------------------------------------
CWE_TOP25 = {
    79, 787, 89, 352, 22, 125, 78, 416, 862, 434, 94, 20, 77, 287, 269, 502, 200, 863, 918, 119,
    476, 798, 190, 400, 306,
}

# -- CIS Docker / Kubernetes (rule id -> section) --------------------------------------------
CIS_DOCKER = {
    "4.1": "Ensure a user for the container has been created",
    "4.2": "Ensure containers use only trusted base images",
    "4.9": "Ensure COPY is used instead of ADD in Dockerfiles",
    "4.10": "Ensure secrets are not stored in Dockerfiles",
    "4.6": "Ensure HEALTHCHECK instructions have been added",
    "5.3": "Ensure Linux kernel capabilities are restricted within containers",
    "5.4": "Ensure privileged containers are not used",
    "5.6": "Ensure sshd is not run within containers",
    "5.9": "Ensure the host's network namespace is not shared",
    "5.15": "Ensure the host's process namespace is not shared",
    "5.31": "Ensure the Docker socket is not mounted inside any containers",
}
_CIS_DOCKER_BY_RULE = {
    "IAC-DOCKER-001": ["4.1"], "IAC-DOCKER-002": ["4.2"], "IAC-DOCKER-003": ["4.9"],
    "IAC-DOCKER-006": ["4.10"], "IAC-DOCKER-007": ["4.6"], "IAC-DOCKER-010": ["5.6"],
    "IAC-COMPOSE-001": ["5.4"], "IAC-COMPOSE-002": ["5.31"], "IAC-COMPOSE-003": ["5.9"],
    "IAC-COMPOSE-004": ["4.10"], "IAC-COMPOSE-005": ["5.15"], "IAC-COMPOSE-006": ["5.3"],
}
CIS_K8S = {
    "5.1.1": "Ensure that the cluster-admin role is only used where required",
    "5.1.3": "Minimize wildcard use in Roles and ClusterRoles",
    "5.2.2": "Minimize the admission of privileged containers",
    "5.2.3": "Minimize the admission of containers wishing to share the host process ID namespace",
    "5.2.4": "Minimize the admission of containers wishing to share the host IPC namespace",
    "5.2.5": "Minimize the admission of containers wishing to share the host network namespace",
    "5.2.6": "Minimize the admission of containers with allowPrivilegeEscalation",
    "5.2.7": "Minimize the admission of root containers",
    "5.2.9": "Minimize the admission of containers with added capabilities",
    "5.4.2": "Consider external secret storage",
    "5.7.4": "The default namespace should not be used",
}
_CIS_K8S_BY_RULE = {
    "IAC-K8S-001": ["5.2.2"], "IAC-K8S-002": ["5.2.6"], "IAC-K8S-003": ["5.2.7"],
    "IAC-K8S-004": ["5.2.5"], "IAC-K8S-005": ["5.2.3"], "IAC-K8S-006": ["5.2.4"],
    "IAC-K8S-008": ["5.2.9"], "IAC-K8S-012": ["5.7.4"], "IAC-K8S-013": ["5.4.2"],
    "IAC-K8S-014": ["5.1.3"], "IAC-K8S-015": ["5.1.1"],
}

# -- PCI-DSS v4.0 ----------------------------------------------------------------------------
PCI = {
    "1.3.1": "Inbound traffic to the CDE is restricted",
    "2.2.1": "Configuration standards are developed, implemented and maintained",
    "2.2.4": "Only necessary services, protocols and functions are enabled",
    "2.2.7": "Non-console administrative access is encrypted with strong cryptography",
    "3.5.1": "Stored account data is rendered unreadable",
    "4.2.1": "Strong cryptography protects data in transit over open, public networks",
    "6.2.4": "Software engineering techniques prevent common attacks",
    "6.3.2": "An inventory of bespoke and third-party software components is maintained",
    "6.3.3": "Known vulnerabilities are addressed by installing patches",
    "7.2.2": "Access is assigned by job function and least privilege",
    "8.3.1": "All user access is authenticated by at least one factor",
    "8.3.6": "Passwords meet minimum complexity requirements",
    "8.6.2": "Passwords for application and system accounts are not hard-coded",
    "10.2.1": "Audit logs are enabled and active",
}
_PCI_BY_RULE = {
    "CFG-NGX-004": ["4.2.1"], "CFG-NGX-005": ["4.2.1"], "CFG-NGX-006": ["4.2.1"],
    "CFG-SSH-004": ["2.2.7"], "CFG-SSH-006": ["2.2.7"], "CFG-SSH-007": ["2.2.7"],
    "CFG-SSH-001": ["7.2.2"], "CFG-SSH-002": ["8.3.1"], "CFG-SSH-003": ["8.3.6"],
    "CFG-RDS-002": ["1.3.1"], "CFG-MGO-001": ["1.3.1"], "CFG-MGO-002": ["8.3.1"],
    "IAC-TF-004": ["1.3.1"], "IAC-TF-005": ["1.3.1"], "IAC-TF-006": ["1.3.1"],
    "IAC-COMPOSE-003": ["1.3.1"], "IAC-K8S-004": ["1.3.1"],
    "IAC-TF-003": ["3.5.1"], "IAC-TF-007": ["3.5.1"], "IAC-TF-008": ["3.5.1"],
    "IAC-TF-010": ["10.2.1"], "IAC-TF-011": ["10.2.1"], "IAC-TF-012": ["10.2.1"],
    "CFG-ENV-001": ["8.6.2"], "IAC-DOCKER-006": ["8.6.2"], "IAC-COMPOSE-004": ["8.6.2"],
    "IAC-K8S-013": ["8.6.2"],
    "CFG-DJG-001": ["6.2.4"], "CFG-DJG-003": ["6.2.4"], "CFG-FLK-001": ["6.2.4"],
    "CFG-PHP-001": ["6.2.4"], "CFG-CORS-001": ["6.2.4"], "DEMO-DEBUG-001": ["6.2.4"],
    "IAC-GHA-001": ["6.2.4"], "IAC-GHA-002": ["6.2.4"], "IAC-GHA-003": ["6.3.2"],
    "DEP-VULN-001": ["6.3.3", "6.3.2"],
    "CFG-NGX-003": ["2.2.4"], "CFG-APA-002": ["2.2.4"], "CFG-SSH-005": ["2.2.4"],
    "CFG-SPR-001": ["2.2.4"], "CFG-SPR-002": ["2.2.4"], "IAC-DOCKER-010": ["2.2.4"],
}
_PCI_CATEGORY_DEFAULT = {"secrets": ["8.6.2"], "config": ["2.2.1"], "iac": ["2.2.1"], "deps": ["6.3.2"]}


def _uniq(items: Iterable[str]) -> list[str]:
    seen: dict[str, None] = {}
    for i in items:
        seen.setdefault(i)
    return list(seen)


def controls_for(rule_id: str, category: str, cwes: Iterable[str]) -> dict[str, list[str]]:
    """framework -> sorted control ids for one rule. Frameworks with no control are omitted."""
    cwes = list(cwes)
    out: dict[str, list[str]] = {}
    owasp = _uniq(c for w in cwes for c in _OWASP_BY_CWE.get(w, []))
    if category == "secrets":
        owasp = _uniq(owasp + ["A07"])
    if owasp:
        out["owasp"] = sorted(owasp)
    top = [w for w in cwes if w.startswith("CWE-") and w[4:].isdigit() and int(w[4:]) in CWE_TOP25]
    if top:
        out["cwe25"] = sorted(set(top), key=lambda w: int(w[4:]))
    if rule_id in _CIS_DOCKER_BY_RULE:
        out["cis-docker"] = list(_CIS_DOCKER_BY_RULE[rule_id])
    if rule_id in _CIS_K8S_BY_RULE:
        out["cis-k8s"] = list(_CIS_K8S_BY_RULE[rule_id])
    pci = _PCI_BY_RULE.get(rule_id) or _PCI_CATEGORY_DEFAULT.get(category)
    if pci:
        out["pci-dss"] = list(pci)
    return out


def control_title(framework: str, control: str) -> str:
    table = {"owasp": OWASP, "cis-docker": CIS_DOCKER, "cis-k8s": CIS_K8S, "pci-dss": PCI}.get(framework)
    if table is not None:
        return table.get(control, "")
    if framework == "cwe25":
        return "In the CWE Top 25 most dangerous software weaknesses"
    return ""


@dataclass
class ControlHit:
    control: str
    title: str
    findings: int = 0
    rules: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)


@dataclass
class ComplianceReport:
    frameworks: dict[str, list[ControlHit]] = field(default_factory=dict)
    total_findings: int = 0

    def to_dict(self) -> dict:
        return {
            "note": "Indicative mapping, not an audit or certification.",
            "total_findings": self.total_findings,
            "frameworks": {
                fw: {"name": FRAMEWORKS[fw], "controls": [
                    {"control": c.control, "title": c.title, "findings": c.findings,
                     "rules": c.rules, "files": c.files} for c in hits]}
                for fw, hits in self.frameworks.items()},
        }


def _sort_control(c: str):
    parts = c.replace("CWE-", "").replace("A", "").split(".")
    return [int(p) if p.isdigit() else 0 for p in parts]


def build_report(findings: Iterable[Finding], frameworks: Iterable[str] | None = None) -> ComplianceReport:
    wanted = list(frameworks) if frameworks else list(FRAMEWORKS)
    for fw in wanted:
        if fw not in FRAMEWORKS:
            raise ValueError(f"bilinmeyen cerceve: {fw!r} (gecerli: {', '.join(FRAMEWORKS)})")
    findings = list(findings)
    acc: dict[str, dict[str, ControlHit]] = {fw: {} for fw in wanted}
    for f in findings:
        mapped = controls_for(f.rule_id, f.category, f.cwe)
        for fw in wanted:
            for ctl in mapped.get(fw, []):
                hit = acc[fw].setdefault(ctl, ControlHit(ctl, control_title(fw, ctl)))
                hit.findings += 1
                if f.rule_id not in hit.rules:
                    hit.rules.append(f.rule_id)
                if f.file not in hit.files:
                    hit.files.append(f.file)
    rep = ComplianceReport(total_findings=len(findings))
    for fw in wanted:
        hits = sorted(acc[fw].values(), key=lambda h: _sort_control(h.control))
        for h in hits:
            h.rules.sort()
            h.files.sort()
        rep.frameworks[fw] = hits
    return rep


def render_text(rep: ComplianceReport) -> str:
    out = [f"Uyumluluk raporu ({rep.total_findings} bulgu) - gosterge niteligindedir, denetim degildir.", ""]
    for fw, hits in rep.frameworks.items():
        out.append(f"{FRAMEWORKS[fw]}: {len(hits)} kontrol etkilendi")
        for h in hits:
            out.append(f"  {h.control:<8} {h.findings:>3} bulgu  {h.title}  [{', '.join(h.rules)}]")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def _cell(x: object) -> str:
    return str(x).replace("|", "\\|").replace("\n", " ")


def render_markdown(rep: ComplianceReport) -> str:
    out = ["# KALKAN Uyumluluk Raporu", "",
           f"Toplam bulgu: {rep.total_findings}. Eslestirme gosterge niteligindedir; denetim ya da sertifika degildir.", ""]
    for fw, hits in rep.frameworks.items():
        out += [f"## {FRAMEWORKS[fw]}", ""]
        if not hits:
            out += ["Etkilenen kontrol yok.", ""]
            continue
        out += ["| Kontrol | Baslik | Bulgu | Kurallar |", "|---|---|---|---|"]
        for h in hits:
            out.append(f"| {_cell(h.control)} | {_cell(h.title)} | {h.findings} | {_cell(', '.join(h.rules))} |")
        out.append("")
    return "\n".join(out)


def render_json(rep: ComplianceReport) -> str:
    return json.dumps(rep.to_dict(), indent=2, ensure_ascii=False) + "\n"


RENDERERS = {"terminal": render_text, "markdown": render_markdown, "json": render_json}
