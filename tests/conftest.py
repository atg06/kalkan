"""Test yardimcilari (OZ-001/OZ-002)."""
import copy

import pytest

from kalkan.engine.loader import parse_rule
from kalkan.engine.scanner import scan_text


def make_rule(matchers, *, rid="TST-RULE-001", cond="or", mask=False, severity="medium",
              scope=None, **extra):
    d = {"id": rid, "category": "test",
         "info": {"name": "Test kurali", "severity": severity, "description": "d", "remediation": "r"},
         "matchers": copy.deepcopy(matchers), "matchers-condition": cond}
    if mask:
        d["mask"] = True
    if scope:
        d["scope"] = scope
    d.update(extra)
    return parse_rule(d, "test.yaml")


@pytest.fixture
def run():
    def _run(rule, text, relpath="a.txt"):
        return scan_text(text, relpath, [rule])
    return _run


@pytest.fixture
def tree(tmp_path):
    """Dosya agaci kurucu: tree({'a/b.py': 'x'}) -> kok yolu."""
    def _build(files, root=None):
        base = root or tmp_path
        for rel, content in files.items():
            p = base / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                p.write_bytes(content)
            else:
                p.write_text(content, encoding="utf-8")
        return base
    return _build
