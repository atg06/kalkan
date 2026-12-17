"""v0.2: watch mode and pre-commit hook entry point."""
import os

import pytest
import yaml
from click.testing import CliRunner

from kalkan.cli import main
from kalkan.commands.watch import snapshot, watch_loop
from kalkan.engine.loader import load_rules


def run(*args, code=0):
    r = CliRunner().invoke(main, list(args), catch_exceptions=False)
    assert r.exit_code == code, r.output
    return r


def test_snapshot_prunes_and_detects_change(tmp_path):
    (tmp_path / "a.txt").write_text("1")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("x")
    s1 = snapshot(str(tmp_path))
    assert list(s1) == ["a.txt"]
    (tmp_path / "a.txt").write_text("22")
    assert snapshot(str(tmp_path)) != s1


def test_watch_rescans_only_on_change_and_reports_delta(tmp_path):
    (tmp_path / "settings.py").write_text("INSTALLED_APPS = []\nDEBUG = False\n")
    rules = load_rules((), builtin=True)
    events, step = [], {"n": 0}

    def fake_sleep(_):
        step["n"] += 1
        if step["n"] == 2:  # change on the second wait
            (tmp_path / "settings.py").write_text("INSTALLED_APPS = []\nDEBUG = True\n")

    n = watch_loop(str(tmp_path), rules, interval=0, max_cycles=4, sleep=fake_sleep,
                   on_result=lambda r, new, fixed: events.append((len(r.findings), len(new), len(fixed))))
    assert n == 2  # initial scan + one rescan after the change
    assert events[0][1:] == (0, 0) and events[1][1] >= 1


def test_watch_cli_runs_bounded(tmp_path):
    (tmp_path / "a.txt").write_text("hello")
    r = run("watch", str(tmp_path), "--interval", "0.2", "--max-cycles", "1")
    assert "0 bulgu" in r.output


def test_hook_flags_bad_files_only(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "ok.py").write_text("x = 1\n")
    (tmp_path / "k.py").write_text('KEY = "AKIA' 'FVZDSYLCUCEX7YRP"\n')
    assert run("hook", "ok.py").exit_code == 0
    r = run("hook", "ok.py", "k.py", "missing.py", code=1)
    assert "k.py:1" in r.output
    assert run("hook", "k.py", "--fail-on", "critical").exit_code in (0, 1)


def test_hook_ignores_symlinks(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "k.py").write_text('KEY = "AKIA' 'FVZDSYLCUCEX7YRP"\n')
    try:
        os.symlink(tmp_path / "k.py", tmp_path / "link.py")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    assert run("hook", "link.py").exit_code == 0
