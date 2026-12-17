"""OZ-011: --quiet, --no-color, --stats, ilerleme cubugu ve cikis kodlari."""
import json

import pytest
from click.testing import CliRunner

from kalkan.cli import _Progress, main


def run(*args, env=None):
    return CliRunner().invoke(main, list(args), catch_exceptions=False, env=env)


@pytest.fixture
def proj(tree):
    return tree({"app/settings.py": "DEBUG = True\n", "ok.py": "x = 1\n"})


def test_quiet_terminal_tek_satir(proj):
    r = run("scan", str(proj), "--quiet")
    assert r.exit_code == 0 and r.stdout.strip() == "1 bulgu"


def test_quiet_json_degismez_ve_uyari_yok(proj, tmp_path):
    r = run("scan", str(proj), "-q", "-f", "json")
    assert json.loads(r.stdout)["findings"]
    out = tmp_path / "r.json"
    r = run("scan", str(proj), "-q", "-f", "json", "-o", str(out))
    assert "rapor yazildi" not in r.output and out.exists()


def test_no_color_ve_color(proj):
    assert "\x1b[" not in run("scan", str(proj), "--no-color").output
    assert "\x1b[" in run("scan", str(proj), "--color").output


def test_stats(proj):
    r = run("scan", str(proj), "--stats", "-f", "json")
    assert "istatistik: dosya=2" in r.stderr and "istatistik" not in r.stdout


def test_cikis_kodlari(proj):
    assert run("scan", str(proj)).exit_code == 0
    assert run("scan", str(proj), "--fail-on", "low").exit_code == 1
    assert run("scan", str(proj), "--fail-on", "high").exit_code == 0
    assert run("scan", "/yok/yol").exit_code == 2
    assert run("scan", str(proj), "--severity", "bogus").exit_code == 2
    assert run("explain", "X-Y-1").exit_code == 2


def test_progress_yalniz_etkinse_ve_buyukse(capsys):
    p = _Progress(False)
    p(500, 500)
    assert capsys.readouterr().err == ""
    p = _Progress(True)
    p(1, 10)  # kucuk agac
    assert capsys.readouterr().err == ""
    p(50, 500)
    assert "50/500" in capsys.readouterr().err
    p.finish()


def test_progress_tty_degilse_yazmaz(tree):
    files = {f"d/f{i}.py": "x = 1\n" for i in range(250)}
    root = tree(files)
    r = run("scan", str(root), "-q")  # CliRunner stderr TTY degil
    assert r.exit_code == 0 and "#" not in r.output


def test_scanner_progress_callback(tree):
    from kalkan.engine.loader import load_rules
    from kalkan.engine.scanner import scan_path

    root = tree({f"f{i}.py": "x = 1\n" for i in range(60)})
    calls = []
    scan_path(str(root), load_rules(), progress=lambda d, t: calls.append((d, t)))
    assert calls and calls[-1] == (60, 60)
