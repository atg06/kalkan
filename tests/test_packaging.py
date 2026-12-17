"""v0.2: Docker image, GitHub Action and pre-commit hook definitions."""
import os
import re

import yaml

ROOT = os.path.dirname(os.path.dirname(__file__))


def _p(*a):
    return os.path.join(ROOT, *a)


def test_action_yaml_is_valid_and_injection_safe():
    d = yaml.safe_load(open(_p("action.yml"), encoding="utf-8"))
    assert d["runs"]["using"] == "composite" and {"path", "fail-on", "format"} <= set(d["inputs"])
    for step in d["runs"]["steps"]:
        run = step.get("run", "")
        # user-controlled inputs must reach the shell through env vars, never be interpolated into the script
        assert "${{ inputs." not in run and "github.event" not in run
    assert any("kalkan scan" in s.get("run", "") for s in d["runs"]["steps"])


def test_precommit_hook_matches_a_real_command():
    d = yaml.safe_load(open(_p(".pre-commit-hooks.yaml"), encoding="utf-8"))
    h = d[0]
    assert h["id"] == "kalkan" and h["entry"] == "kalkan hook" and h["pass_filenames"] is True
    from click.testing import CliRunner
    from kalkan.cli import main
    assert CliRunner().invoke(main, ["hook", "--help"]).exit_code == 0


def test_dockerfile_basics():
    t = open(_p("Dockerfile"), encoding="utf-8").read()
    assert re.search(r"^USER\s+(?!root)\S+", t, re.M), "must not run as root"
    assert 'ENTRYPOINT ["kalkan"]' in t and "pip install" in t
    assert "curl" not in t and "ADD http" not in t
    assert os.path.isfile(_p(".dockerignore"))


def test_version_consistent():
    import kalkan
    assert kalkan.__version__ == "0.2.0"
    assert 'version = "0.2.0"' in open(_p("pyproject.toml"), encoding="utf-8").read()
