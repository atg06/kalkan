"""OZ-011: .kalkan.yaml, kalkan init, --disable-rule/--enable-only/--exclude."""
import json

import pytest
from click.testing import CliRunner

from kalkan.cli import main
from kalkan.config import ConfigHatasi, load_config


def run(*args):
    return CliRunner().invoke(main, list(args), catch_exceptions=False)


def ids(r):
    return {f["rule_id"] for f in json.loads(r.stdout)["findings"]}


@pytest.fixture
def proj(tree):
    return tree({"app/settings.py": "DEBUG = True\n# TODO: x\n", "gen/g.py": "DEBUG = True\n"})


def test_config_disable_ve_exclude(proj):
    (proj / ".kalkan.yaml").write_text("format: json\ndisable-rules: [DEMO-TODO-001]\nexclude: ['gen/**']\n")
    r = run("scan", str(proj))
    doc = json.loads(r.stdout)
    assert {f["rule_id"] for f in doc["findings"]} == {"DEMO-DEBUG-001"}
    assert {f["file"] for f in doc["findings"]} == {"app/settings.py"}


def test_config_severity_ve_fail_on_cli_ezer(proj):
    (proj / ".kalkan.yaml").write_text("format: json\nseverity: medium\nfail-on: info\n")
    r = run("scan", str(proj))
    assert r.exit_code == 0 and json.loads(r.stdout)["findings"] == []
    r = run("scan", str(proj), "--severity", "info", "--fail-on", "low")
    assert r.exit_code == 1  # CLI ezdi (format yine json)
    assert ids(r)


def test_cli_format_config_formati_ezer(proj):
    (proj / ".kalkan.yaml").write_text("format: json\n")
    r = run("scan", str(proj), "-f", "terminal")
    assert "TOPLAM" in r.output


def test_config_rules_dir_goreli(proj):
    (proj / "kurallar").mkdir()
    (proj / "kurallar" / "x.yaml").write_text(
        "id: CUS-FOO-001\ncategory: custom\ninfo: {name: Foo, severity: low, description: d, remediation: r}\n"
        "matchers:\n  - type: keyword\n    words: [DEBUG]\n")
    (proj / ".kalkan.yaml").write_text("format: json\nrules-dir: kurallar\n")
    assert "CUS-FOO-001" in ids(run("scan", str(proj)))


@pytest.mark.parametrize("body", ["bilinmeyen: 1\n", "severity: korkunc\n", "exclude: 5\n", "- liste\n",
                                  "rules-dir: [yok]\n", "format: yok\n", "a: [\n"])
def test_gecersiz_config_cikis_2(proj, body):
    (proj / ".kalkan.yaml").write_text(body)
    assert run("scan", str(proj)).exit_code == 2


def test_load_config_hatasi(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("fail-on: 3\n")
    with pytest.raises(ConfigHatasi):
        load_config(str(f))


def test_init_yazar_ve_ezmez(tmp_path):
    r = run("init", str(tmp_path))
    assert r.exit_code == 0 and (tmp_path / ".kalkan.yaml").exists() and (tmp_path / ".kalkanignore").exists()
    (tmp_path / ".kalkan.yaml").write_text("severity: high\n")
    r = run("init", str(tmp_path))
    assert r.exit_code == 0 and "atlandi" in r.output
    assert (tmp_path / ".kalkan.yaml").read_text() == "severity: high\n"


def test_init_cikti_gecerli_config(tmp_path):
    run("init", str(tmp_path))
    cfg = load_config(str(tmp_path / ".kalkan.yaml"), ["terminal", "json"])
    assert cfg.fail_on == "high" and "*.min.js" in cfg.exclude
    assert run("scan", str(tmp_path)).exit_code == 0


def test_disable_rule_ve_enable_only(proj):
    r = run("scan", str(proj), "-f", "json", "--disable-rule", "DEMO-TODO-001", "--disable-rule", "demo-debug-001")
    assert ids(r) == set()
    r = run("scan", str(proj), "-f", "json", "--enable-only", "DEMO-TODO-001")
    assert ids(r) == {"DEMO-TODO-001"}
    r = run("scan", str(proj), "-f", "json", "--enable-only", "config")  # etiket
    assert "DEMO-DEBUG-001" in ids(r) and "DEMO-TODO-001" not in ids(r)


def test_exclude_bayragi(proj):
    r = run("scan", str(proj), "-f", "json", "--exclude", "gen/**")
    assert {f["file"] for f in json.loads(r.stdout)["findings"]} == {"app/settings.py"}
