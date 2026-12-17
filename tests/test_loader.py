"""OZ-002: kural yukleyici ve dogrulama testleri."""
import pytest
import yaml

from kalkan.engine.loader import load_rule_file, load_rules, load_rules_dir, parse_rule
from kalkan.engine.rule import KuralHatasi
from tests.conftest import make_rule

BASE = {"id": "TST-A-001", "category": "test",
        "info": {"name": "n", "severity": "low"},
        "matchers": [{"type": "keyword", "words": ["x"]}]}


def bad(mutate):
    import copy
    d = copy.deepcopy(BASE)
    mutate(d)
    with pytest.raises(KuralHatasi) as ei:
        parse_rule(d, "kural.yaml")
    return ei.value


def test_valid_rule_loads():
    r = parse_rule(BASE, "k.yaml")
    assert r.id == "TST-A-001" and r.condition == "or" and not r.mask


@pytest.mark.parametrize("rid", ["lower-001", "NOHYPHEN", "A--B", "SEC_AWS_001", 5])
def test_bad_id(rid):
    e = bad(lambda d: d.update(id=rid))
    assert e.field == "id" and e.file == "kural.yaml"


def test_missing_info_name_and_severity():
    assert bad(lambda d: d["info"].pop("name")).field == "info.name"
    assert bad(lambda d: d["info"].pop("severity")).field == "info.severity"
    assert bad(lambda d: d["info"].update(severity="yok")).field == "info.severity"


def test_unknown_key_reports_field():
    e = bad(lambda d: d.update(matcherz=[]))
    assert e.field == "matcherz"
    assert "kural.yaml" in str(e) and "matcherz" in str(e)


def test_bad_regex_points_to_matcher_index():
    e = bad(lambda d: d["matchers"].append({"type": "regex", "regex": ["ok", "(unclosed"]}))
    assert e.field == "matchers[1].regex[1]" and e.rule_id == "TST-A-001"


def test_regex_group_validation():
    e = bad(lambda d: d["matchers"].__setitem__(0, {"type": "regex", "regex": ["a(b)"], "group": 3}))
    assert e.field == "matchers[0].group"


def test_bad_matcher_type_condition_and_scope():
    assert bad(lambda d: d["matchers"].__setitem__(0, {"type": "foo"})).field == "matchers[0].type"
    assert bad(lambda d: d.update({"matchers-condition": "xor"})).field == "matchers-condition"
    assert bad(lambda d: d.update(scope={"languages": ["klingon"]})).field == "scope.languages"
    assert bad(lambda d: d.pop("matchers")).field == "matchers"
    assert bad(lambda d: d.update(category="Buyuk")).field == "category"


def test_entropy_and_path_and_op_validation():
    assert bad(lambda d: d["matchers"].__setitem__(0, {"type": "entropy", "min": 99})).field == "matchers[0].min"
    assert bad(lambda d: d["matchers"].__setitem__(0, {"type": "entropy", "min": 3, "charset": "x"})).field == "matchers[0].charset"
    assert bad(lambda d: d["matchers"].__setitem__(0, {"type": "path"})).field == "matchers[0]"
    assert bad(lambda d: d["matchers"].__setitem__(0, {"type": "yaml-path", "path": "a", "op": "zzz"})).field == "matchers[0].op"
    assert bad(lambda d: d["matchers"].__setitem__(0, {"type": "yaml-path", "path": "a", "op": "equals"})).field == "matchers[0].value"
    assert bad(lambda d: d["matchers"].__setitem__(0, {"type": "yaml-path", "path": "a[", "op": "exists"})).field == "matchers[0].path"
    assert bad(lambda d: d["matchers"].__setitem__(0, {"type": "yaml-path", "path": "a", "op": "gt", "value": "x"})).field == "matchers[0].value"


def test_python_kind_requires_registered_check():
    e = bad(lambda d: (d.pop("matchers"), d.update(kind="python", check="yok_boyle_check")))
    assert e.field == "check"
    e = bad(lambda d: d.update(kind="python", check="x"))
    assert e.field == "matchers"


def test_invalid_yaml_file_and_empty_file(tmp_path):
    p = tmp_path / "bozuk.yaml"
    p.write_text("id: [unclosed\n")
    with pytest.raises(KuralHatasi) as ei:
        load_rule_file(p)
    assert "bozuk.yaml" in str(ei.value)
    p.write_text("")
    with pytest.raises(KuralHatasi):
        load_rule_file(p)


def test_multi_doc_and_rules_list(tmp_path):
    a = yaml.safe_dump(BASE)
    b = yaml.safe_dump({**BASE, "id": "TST-A-002"})
    (tmp_path / "m.yaml").write_text(a + "---\n" + b)
    (tmp_path / "l.yaml").write_text(yaml.safe_dump({"rules": [{**BASE, "id": "TST-A-003"}]}))
    assert sorted(r.id for r in load_rules_dir(tmp_path)) == ["TST-A-001", "TST-A-002", "TST-A-003"]


def test_duplicate_ids_rejected(tmp_path):
    (tmp_path / "a.yaml").write_text(yaml.safe_dump(BASE))
    (tmp_path / "b.yaml").write_text(yaml.safe_dump(BASE))
    with pytest.raises(KuralHatasi) as ei:
        load_rules([tmp_path], builtin=False)
    assert ei.value.field == "id"


def test_category_inferred_from_dir_and_tests_dir_skipped(tmp_path):
    d = {k: v for k, v in BASE.items() if k != "category"}
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "r.yaml").write_text(yaml.safe_dump(d))
    (tmp_path / "web" / "tests" / "X").mkdir(parents=True)
    (tmp_path / "web" / "tests" / "X" / "fixture.yaml").write_text("bu: kural degil")
    rules = load_rules_dir(tmp_path)
    assert [r.category for r in rules] == ["web"]


def test_builtin_rules_load():
    ids = [r.id for r in load_rules()]
    assert "DEMO-TODO-001" in ids and "DEMO-DEBUG-001" in ids
    assert ids == sorted(ids)


def test_scope_applies_to():
    r = make_rule([{"type": "keyword", "words": ["x"]}],
                  scope={"globs": ["*.py"], "exclude": ["vendor/**"], "languages": ["yaml"]})
    assert r.applies_to("a/b.py") and r.applies_to("c.yml")
    assert not r.applies_to("vendor/x.py") and not r.applies_to("a.txt")
