"""OZ-002: matcher `report: false` (on filtre) davranisi."""
import pytest

from kalkan.engine.rule import KuralHatasi

from .conftest import make_rule

PRE = {"type": "keyword", "words": ["import boto3"], "report": False}
MAIN = {"type": "regex", "regex": [r"(AKIA[A-Z0-9]{4})"], "group": 1}


def test_varsayilan_report_true_iki_eslesme_de_raporlanir(run):
    rule = make_rule([{"type": "keyword", "words": ["import boto3"]}, MAIN], cond="and")
    res = run(rule, "import boto3\nk = 'AKIAABCD'\n")
    assert sorted(f.line for f in res) == [1, 2]


def test_and_report_false_yalniz_kosul_icin_sayilir(run):
    rule = make_rule([PRE, MAIN], cond="and")
    res = run(rule, "import boto3\nk = 'AKIAABCD'\n")
    assert [f.line for f in res] == [2]


def test_and_report_false_kosul_saglanmazsa_bulgu_yok(run):
    rule = make_rule([PRE, MAIN], cond="and")
    assert run(rule, "k = 'AKIAABCD'\n") == []


def test_and_yalniz_report_false_dosya_duzeyi_bulgu(run):
    rule = make_rule([PRE, {"type": "keyword", "words": ["zzz"], "negative": True}], cond="and")
    res = run(rule, "import boto3\n")
    assert len(res) == 1 and res[0].line == 1


def test_or_kosulunda_report_false_etkisiz(run):
    rule = make_rule([PRE, MAIN], cond="or")
    res = run(rule, "import boto3\n")
    assert [f.line for f in res] == [1]


def test_report_bool_olmali():
    with pytest.raises(KuralHatasi) as e:
        make_rule([{"type": "keyword", "words": ["a"], "report": "hayir"}])
    assert "report" in str(e.value)


def test_mevcut_yerlesik_kurallar_report_kullanmiyor_ya_da_gecerli():
    from kalkan.engine.loader import load_rules

    for r in load_rules():
        for m in r.matchers:
            assert isinstance(m.report, bool)
