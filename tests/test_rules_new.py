"""v0.2: `kalkan rules new` scaffold."""
import os

import pytest
from click.testing import CliRunner

from kalkan.cli import main


def run(*args, code=0):
    r = CliRunner().invoke(main, list(args), catch_exceptions=False)
    assert r.exit_code == code, r.output
    return r


def test_scaffold_passes_validate_and_test(tmp_path):
    d = str(tmp_path / "rules")
    run("rules", "new", "ACME-DEMO-001", "--dir", d)
    assert os.path.isfile(os.path.join(d, "acme-demo-001.yaml"))
    assert "1 kural dogrulandi, 0 hata" in run("rules", "validate", d).output
    out = run("rules", "test", "--rules-dir", d, "--no-builtin").output
    assert "ACME-DEMO-001" in out


def test_scaffold_with_dockerfile_glob(tmp_path):
    d = str(tmp_path / "r")
    run("rules", "new", "ACME-DOCK-001", "--dir", d, "--glob", "Dockerfile", "--category", "iac")
    run("rules", "test", "--rules-dir", d, "--no-builtin")


@pytest.mark.parametrize("bad", ["lower-001", "../EVIL-001", "A", "A-B/../../C", "X-1;rm", "", "A-" + "B" * 80])
def test_bad_ids_rejected(tmp_path, bad):
    d = tmp_path / "rules"
    if bad:
        run("rules", "new", bad, "--dir", str(d), code=2)
    assert not d.exists() or not any(d.iterdir())


def test_refuses_overwrite(tmp_path):
    d = str(tmp_path / "rules")
    run("rules", "new", "ACME-DEMO-001", "--dir", d)
    p = os.path.join(d, "acme-demo-001.yaml")
    open(p, "w").write("keep me")
    run("rules", "new", "ACME-DEMO-001", "--dir", d, code=2)
    assert open(p).read() == "keep me"


@pytest.mark.parametrize("glob", ["../x", "/etc/*", 'a"b', "a\nb"])
def test_bad_globs_rejected(tmp_path, glob):
    run("rules", "new", "ACME-DEMO-002", "--dir", str(tmp_path / "r"), "--glob", glob, code=2)


def test_name_cannot_inject_yaml(tmp_path):
    d = str(tmp_path / "r")
    run("rules", "new", "ACME-DEMO-003", "--dir", d, "--name", 'x"\nseverity: critical\nevil: 1')
    assert "1 kural dogrulandi, 0 hata" in run("rules", "validate", d).output
