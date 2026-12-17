"""OZ-011: CLI uctan uca testleri ve cikis kodlari."""
import json

import pytest
from click.testing import CliRunner

from kalkan.cli import main

DEMO_TESTS = "kalkan/rules/demo/tests"


@pytest.fixture
def runner():
    return CliRunner()


def invoke(runner, *args):
    return runner.invoke(main, list(args), catch_exceptions=False)


@pytest.fixture
def proj(tree, tmp_path):
    return tree({"app/settings.py": "DEBUG = True\n# TODO: temizle\n", "app/ok.py": "x = 1\n"})


def test_version(runner):
    r = invoke(runner, "version")
    assert r.exit_code == 0 and r.output.startswith("kalkan ")
    assert invoke(runner, "--version").exit_code == 0


def test_scan_json_stdout(runner, proj):
    r = invoke(runner, "scan", str(proj), "--format", "json")
    assert r.exit_code == 0
    doc = json.loads(r.output)
    assert {f["rule_id"] for f in doc["findings"]} == {"DEMO-DEBUG-001", "DEMO-TODO-001"}
    assert doc["stats"]["files_scanned"] == 2 and doc["summary"]["low"] == 1
    assert doc["findings"][0]["file"] == "app/settings.py"


def test_scan_terminal_default_no_ansi_when_piped(runner, proj):
    r = invoke(runner, "scan", str(proj))
    assert r.exit_code == 0 and "DEMO-DEBUG-001" in r.output and "TOPLAM" in r.output
    assert "\x1b[" not in r.output


def test_scan_terminal_forced_color(runner, proj):
    r = invoke(runner, "scan", str(proj), "--color")
    assert "\x1b[" in r.output


def test_output_file(runner, proj, tmp_path):
    out = tmp_path / "rapor.json"
    r = invoke(runner, "scan", str(proj), "-f", "json", "-o", str(out))
    assert r.exit_code == 0 and json.loads(out.read_text())["findings"]


def test_severity_filter(runner, proj):
    doc = json.loads(invoke(runner, "scan", str(proj), "-f", "json", "--severity", "low").output)
    assert [f["rule_id"] for f in doc["findings"]] == ["DEMO-DEBUG-001"]


def test_fail_on_exit_codes(runner, proj):
    assert invoke(runner, "scan", str(proj), "-f", "json", "--fail-on", "low").exit_code == 1
    assert invoke(runner, "scan", str(proj), "-f", "json", "--fail-on", "medium").exit_code == 0
    assert invoke(runner, "scan", str(proj), "-f", "json").exit_code == 0


def test_only_category_and_no_builtin(runner, proj):
    d = json.loads(invoke(runner, "scan", str(proj), "-f", "json", "--only-category", "nope").output)
    assert d["findings"] == [] and d["stats"]["rules_loaded"] == 0
    d = json.loads(invoke(runner, "scan", str(proj), "-f", "json", "--no-builtin").output)
    assert d["stats"]["rules_loaded"] == 0


def test_custom_rules_dir_multiple(runner, proj, tree, tmp_path):
    for n in ("a", "b"):
        tree({f"{n}/c/r.yaml": f"id: CUS-{n.upper()}-001\ninfo: {{name: n, severity: high}}\nmatchers:\n  - {{type: keyword, words: [x]}}\n"},
             root=tmp_path / f"rd_{n}")
    r = invoke(runner, "scan", str(proj), "-f", "json", "--no-builtin",
               "--rules-dir", str(tmp_path / "rd_a"), "--rules-dir", str(tmp_path / "rd_b"))
    assert json.loads(r.output)["stats"]["rules_loaded"] == 2


def test_jobs_option(runner, proj):
    a = json.loads(invoke(runner, "scan", str(proj), "-f", "json", "-j", "1").output)["findings"]
    b = json.loads(invoke(runner, "scan", str(proj), "-f", "json", "-j", "3").output)["findings"]
    assert a == b


def test_fixtures_excluded_then_included(runner):
    d = json.loads(invoke(runner, "scan", DEMO_TESTS, "-f", "json").output)
    assert d["stats"]["files_scanned"] == 0 and d["findings"] == []
    d = json.loads(invoke(runner, "scan", DEMO_TESTS, "-f", "json", "--include-fixtures").output)
    assert d["stats"]["files_scanned"] == 8 and len(d["findings"]) == 4
    r = invoke(runner, "scan", DEMO_TESTS, "--format", "terminal", "--include-fixtures")
    assert "DEMO-TODO-001" in r.output


def test_usage_errors_exit_2(runner, tmp_path):
    assert runner.invoke(main, ["scan", str(tmp_path / "yok")]).exit_code == 2
    assert runner.invoke(main, ["scan", str(tmp_path), "--format", "xml"]).exit_code == 2
    assert runner.invoke(main, ["scan", str(tmp_path), "--fail-on", "felaket"]).exit_code == 2


def test_invalid_rule_exit_2_with_file_and_field(runner, proj, tmp_path):
    d = tmp_path / "rd"
    d.mkdir()
    (d / "bad.yaml").write_text("id: kucuk\ninfo: {name: n, severity: low}\nmatchers: []\n")
    r = runner.invoke(main, ["scan", str(proj), "--rules-dir", str(d)])
    assert r.exit_code == 2
    assert "bad.yaml" in r.output and "id" in r.output


def test_rules_list(runner):
    r = invoke(runner, "rules", "list")
    assert r.exit_code == 0 and "DEMO-TODO-001" in r.output
    data = json.loads(invoke(runner, "rules", "list", "-f", "json").output)
    assert {x["id"] for x in data} >= {"DEMO-TODO-001", "DEMO-DEBUG-001"}


def test_rules_validate_ok_and_bad(runner, tmp_path):
    assert invoke(runner, "rules", "validate").exit_code == 0
    bad = tmp_path / "bad.yaml"
    bad.write_text("id: X\n")
    r = runner.invoke(main, ["rules", "validate", str(bad)])
    assert r.exit_code == 2 and "bad.yaml" in r.output


def test_rules_test_command(runner):
    r = invoke(runner, "rules", "test")
    assert r.exit_code == 0 and "PASS DEMO-TODO-001" in r.output
    r = invoke(runner, "rules", "test", "--rule", "DEMO-DEBUG-001", "-v")
    assert "pos1.py" in r.output and "1/1" in r.output


def test_rules_test_fails_without_fixtures(runner, tmp_path):
    d = tmp_path / "rd" / "c"
    d.mkdir(parents=True)
    (d / "r.yaml").write_text("id: CUS-NOFIX-001\ninfo: {name: n, severity: low}\nmatchers:\n  - {type: keyword, words: [x]}\n")
    args = ["rules", "test", "--no-builtin", "--rules-dir", str(tmp_path / "rd")]
    assert runner.invoke(main, args).exit_code == 1
    assert runner.invoke(main, args + ["--allow-missing"]).exit_code == 0
