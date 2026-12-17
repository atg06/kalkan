"""OZ-003: tum yerlesik kurallar kendi pos/neg fixture'larini gecmeli (otomatik kapsam).

Diger ajanlar kalkan/rules/<kategori>/ altina kural + tests/<RULE-ID>/{pos*,neg*} ekledikce
bu dosya degistirilmeden onlari da kapsar.
"""
import pytest

from kalkan.engine.loader import load_rules
from kalkan.engine.ruletest import test_rule as run_rule_test

RULES = load_rules()


def test_builtin_ids_unique_and_well_formed():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids)) and ids


@pytest.mark.parametrize("rule", RULES, ids=[r.id for r in RULES])
def test_builtin_rule_passes_own_fixtures(rule):
    res = run_rule_test(rule)
    assert not res.problems, f"{rule.id}: {res.problems}"
    bad = [f"{f.name}: beklenen {f.expected}, bulgu {f.findings}" for f in res.fixtures if not f.ok]
    assert not bad, f"{rule.id}: " + "; ".join(bad)


@pytest.mark.parametrize("rule", RULES, ids=[r.id for r in RULES])
def test_builtin_rule_metadata_quality(rule):
    assert rule.description and rule.remediation, f"{rule.id}: description/remediation zorunlu"
    assert rule.category and rule.source
