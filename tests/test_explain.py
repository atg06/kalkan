"""OZ-011: kalkan explain."""
from click.testing import CliRunner

from kalkan.cli import main


def run(*args):
    return CliRunner().invoke(main, list(args), catch_exceptions=False)


def test_explain_alanlar():
    r = run("explain", "DEMO-DEBUG-001")
    assert r.exit_code == 0
    for s in ("DEMO-DEBUG-001", "Siddet:", "Aciklama:", "Duzeltme:", "Referanslar:", "Ornek", "DEBUG = True"):
        assert s in r.output


def test_explain_kucuk_harf():
    assert run("explain", "demo-todo-001").exit_code == 0


def test_explain_bilinmeyen_kural_cikis_2():
    assert run("explain", "YOK-YOK-999").exit_code == 2


def test_explain_sirlar_maskeli():
    r = run("explain", "SEC-AWS-001")
    assert r.exit_code == 0 and "AKIA***" in r.output
    assert "AKIA" "IOSFODNN7EXAMPLE" not in r.output


def test_explain_tum_gizli_kurallarda_ham_sir_yok():
    from kalkan.engine.loader import load_rules
    from kalkan.commands.explain import positive_example
    from kalkan.engine.context import FileContext
    from kalkan.engine.matcher import evaluate_rule

    for rule in load_rules():
        if rule.category != "secrets":
            continue
        for rel, text in positive_example(rule):
            for h in evaluate_rule(rule, FileContext(rel, text)):
                # maskeli metinde ham deger (>=12 karakter) kalmamali
                assert not (len(h.match) >= 12 and h.match in text and "***" not in h.match), rule.id
