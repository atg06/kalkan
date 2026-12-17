"""KALKAN veri modelleri: Severity, Finding, ScanStats, ScanResult. (OZ-001)

Tum moduller (secret, IaC, bagimlilik, raporlayicilar, baseline) bu modelleri paylasir.
Finding.file her zaman tarama kokune gore POSIX bicimli goreli yoldur.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any, Iterable


class Severity(IntEnum):
    """Siralanabilir siddet: INFO < LOW < MEDIUM < HIGH < CRITICAL."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.label

    @classmethod
    def parse(cls, value: "Severity | str | int") -> "Severity":
        if isinstance(value, Severity):
            return value
        if isinstance(value, int) and not isinstance(value, bool):
            try:
                return cls(value)
            except ValueError:
                raise ValueError(f"gecersiz siddet: {value!r}") from None
        if isinstance(value, str):
            try:
                return cls[value.strip().upper()]
            except KeyError:
                pass
        raise ValueError(
            f"gecersiz siddet: {value!r} (gecerli: {', '.join(s.label for s in cls)})"
        )


SEVERITY_NAMES = tuple(s.label for s in Severity)


def normalize_match(text: str) -> str:
    """Parmak izi icin eslesmeyi normalize eder (bosluk farklari etkisiz)."""
    return " ".join((text or "").split())


def compute_fingerprint(rule_id: str, relpath: str, match: str) -> str:
    """sha256(rule_id + relpath + normalize(match)). Satir numarasindan bagimsizdir."""
    raw = "\x00".join((rule_id, relpath, normalize_match(match)))
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    file: str
    line: int
    column: int = 1
    end_line: int | None = None
    snippet: str = ""
    match: str = ""  # maskeli olabilir (rule.mask)
    description: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        self.severity = Severity.parse(self.severity)
        if self.end_line is None:
            self.end_line = self.line
        if not self.fingerprint:
            self.fingerprint = compute_fingerprint(self.rule_id, self.file, self.match)

    @property
    def sort_key(self) -> tuple:
        return (self.file, self.line, self.column, self.rule_id, self.fingerprint)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.label
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        d = dict(d)
        d["severity"] = Severity.parse(d["severity"])
        names = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in d.items() if k in names})


@dataclass
class ScanStats:
    files_scanned: int = 0
    files_skipped: int = 0
    rules_loaded: int = 0
    duration: float = 0.0
    findings_suppressed: int = 0
    baseline_suppressed: int = 0  # OZ-010: baseline ile bastirilan bulgu sayisi
    skipped_reasons: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["duration"] = round(self.duration, 4)
        return d


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    stats: ScanStats = field(default_factory=ScanStats)
    root: str = ""

    def sort(self) -> None:
        self.findings.sort(key=lambda f: f.sort_key)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.label: 0 for s in reversed(list(Severity))}
        for f in self.findings:
            counts[f.severity.label] += 1
        return counts

    def counts_by_category(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.category] = out.get(f.category, 0) + 1
        return dict(sorted(out.items()))

    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    def filtered(self, min_severity: Severity) -> "ScanResult":
        return ScanResult(
            [f for f in self.findings if f.severity >= min_severity], self.stats, self.root
        )

    def exceeds(self, threshold: Severity | None) -> bool:
        m = self.max_severity()
        return threshold is not None and m is not None and m >= threshold

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "stats": self.stats.to_dict(),
            "summary": self.counts_by_severity(),
            "findings": [f.to_dict() for f in self.findings],
        }


def severity_counts(findings: Iterable[Finding]) -> dict[str, int]:
    return ScanResult(list(findings)).counts_by_severity()
