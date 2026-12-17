"""OZ-003: kural test sistemi (pos/neg fixture) mekanigi."""
from kalkan.engine.loader import load_rules_dir
from kalkan.engine.ruletest import test_rule as run_rule_test
from kalkan.engine.ruletest import test_rules as run_rule_tests

RULE = """\
id: TST-FIX-001
category: cat
info: {name: n, severity: low, description: d, remediation: r}
scope: {globs: ["Dockerfile"]}
matchers:
  - {type: keyword, words: [BAD]}
"""


def setup(tmp_path):
    (tmp_path / "cat").mkdir()
    (tmp_path / "cat" / "r.yaml").write_text(RULE)
    return tmp_path / "cat" / "tests" / "TST-FIX-001"


def test_dir_fixture_form_and_pass(tmp_path):
    t = setup(tmp_path)
    (t / "pos1").mkdir(parents=True)
    (t / "pos1" / "Dockerfile").write_text("BAD\n")
    (t / "neg1").mkdir()
    (t / "neg1" / "Dockerfile").write_text("GOOD\n")
    (rule,) = load_rules_dir(tmp_path)
    res = run_rule_test(rule)
    assert res.ok and res.n_pos == 1 and res.n_neg == 1


def test_wrong_fixture_fails(tmp_path):
    t = setup(tmp_path)
    t.mkdir(parents=True)
    (t / "pos1").mkdir()
    (t / "pos1" / "Dockerfile").write_text("fine\n")  # bulgu cikmaz -> hata
    (t / "neg1").mkdir()
    (t / "neg1" / "Dockerfile").write_text("BAD\n")  # bulgu cikar -> hata
    (rule,) = load_rules_dir(tmp_path)
    res = run_rule_test(rule)
    assert not res.ok and [f.ok for f in res.fixtures] == [False, False]


def test_missing_tests_dir_and_missing_neg(tmp_path):
    setup(tmp_path)
    (rule,) = load_rules_dir(tmp_path)
    assert not run_rule_test(rule).ok
    t = tmp_path / "cat" / "tests" / "TST-FIX-001" / "pos1"
    t.mkdir(parents=True)
    (t / "Dockerfile").write_text("BAD")
    res = run_rule_tests([rule])[0]
    assert not res.ok and any("negatif" in p for p in res.problems)
