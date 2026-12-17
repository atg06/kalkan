"""Kural modeli: Rule, Matcher, KuralHatasi. (OZ-002)

YAML -> Rule donusumu ve dogrulama `kalkan.engine.loader` icindedir.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from kalkan.models import Severity
from kalkan.walker import GlobSet

RULE_ID_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$")
MATCHER_TYPES = ("regex", "keyword", "entropy", "path", "yaml-path", "json-path")
OPS = ("equals", "not-equals", "exists", "missing", "contains", "regex", "gt", "lt")
CHARSETS = ("hex", "base64", "any")

LANGUAGE_GLOBS: dict[str, list[str]] = {
    "python": ["*.py", "*.pyi"],
    "javascript": ["*.js", "*.jsx", "*.mjs", "*.cjs"],
    "typescript": ["*.ts", "*.tsx"],
    "go": ["*.go"],
    "java": ["*.java"],
    "ruby": ["*.rb"],
    "php": ["*.php"],
    "shell": ["*.sh", "*.bash", "*.zsh"],
    "yaml": ["*.yml", "*.yaml"],
    "json": ["*.json"],
    "toml": ["*.toml"],
    "terraform": ["*.tf", "*.tfvars"],
    "dockerfile": ["Dockerfile", "Dockerfile.*", "*.dockerfile"],
    "xml": ["*.xml"],
    "ini": ["*.ini", "*.cfg", "*.conf"],
    "markdown": ["*.md"],
}


class KuralHatasi(Exception):
    """Gecersiz kural. Dosya, alan (ornegin `matchers[1].regex[0]`) ve kural kimligini tasir."""

    def __init__(self, message: str, *, file: str | None = None, field: str | None = None,
                 rule_id: str | None = None):
        self.message = message
        self.file = file
        self.field = field
        self.rule_id = rule_id
        parts = []
        if file:
            parts.append(str(file))
        if rule_id:
            parts.append(f"kural {rule_id}")
        if field:
            parts.append(f"alan '{field}'")
        prefix = ": ".join(parts)
        super().__init__(f"{prefix}: {message}" if prefix else message)


RuleError = KuralHatasi  # Ingilizce takma ad


@dataclass
class Matcher:
    type: str
    negative: bool = False
    report: bool = True  # False + matchers-condition: and -> yalnizca kosul icin sayilir
    # regex
    regex: list[re.Pattern[str]] = field(default_factory=list)
    group: int | str = 0
    case_insensitive: bool = False
    # keyword
    words: list[str] = field(default_factory=list)
    # entropy
    min_entropy: float = 0.0
    min_length: int = 8
    charset: str = "any"
    group_of: list[re.Pattern[str]] = field(default_factory=list)
    # path
    globs: list[str] = field(default_factory=list)
    # yaml-path / json-path
    path: str = ""
    op: str = "exists"
    value: Any = None
    value_re: re.Pattern[str] | None = None
    # dahili
    _globset: GlobSet | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.globs:
            self._globset = GlobSet(self.globs)


@dataclass
class Rule:
    id: str
    name: str
    severity: Severity
    category: str
    description: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    globs: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    languages: list[str] = field(default_factory=list)
    matchers: list[Matcher] = field(default_factory=list)
    condition: str = "or"
    mask: bool = False
    kind: str = "yaml"  # "yaml" | "python"
    check: str | None = None
    params: dict[str, Any] = field(default_factory=dict)
    source: str = ""
    _include: GlobSet = field(init=False, repr=False, default=None)  # type: ignore[assignment]
    _exclude: GlobSet = field(init=False, repr=False, default=None)  # type: ignore[assignment]

    def __post_init__(self) -> None:
        patterns = list(self.globs)
        for lang in self.languages:
            patterns.extend(LANGUAGE_GLOBS[lang])
        self._include = GlobSet(patterns)
        self._exclude = GlobSet(self.exclude)

    def applies_to(self, relpath: str) -> bool:
        """scope: globs/languages birlesimi (bos ise tum dosyalar) eksi exclude."""
        if self._include and not self._include.match(relpath):
            return False
        return not (self._exclude and self._exclude.match(relpath))
