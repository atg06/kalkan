"""OZ-010: baseline yazma/okuma/bastirma."""
import json

import pytest
from click.testing import CliRunner

from kalkan.baseline import BaselineHatasi, apply_baseline, load_baseline
from kalkan.cli import main

AWS = "AWS_ACCESS_KEY_ID=AKIA" "IOSFODNN7EXAMPLE\n"


def run(*args):
    return CliRunner().invoke(main, list(args), catch_exceptions=False)


@pytest.fixture
def proj(tree):
    return tree({"app/settings.py": "DEBUG = True\n", ".env": AWS})


def test_baseline_yazar_ve_sir_icermez(proj, tmp_path):
    out = tmp_path / "b.json"
    r = run("baseline", str(proj), "--output", str(out))
    assert r.exit_code == 0
    raw = out.read_text()
    assert "AKIA" "IOSFODNN7EXAMPLE" not in raw
    doc = json.loads(raw)
    assert doc["version"] == 1 and len(doc["findings"]) >= 2
    f = doc["findings"][0]
    assert set(f) == {"fingerprint", "rule_id", "file", "line", "recorded_at"}
    assert len(f["fingerprint"]) == 64


def test_scan_baseline_bastirir_ve_yeniler_kalir(proj, tmp_path):
    out = tmp_path / "b.json"
    run("baseline", str(proj), "-o", str(out))
    r = run("scan", str(proj), "-f", "json", "--baseline", str(out), "--fail-on", "low")
    doc = json.loads(r.stdout)
    assert r.exit_code == 0 and doc["findings"] == []
    assert doc["stats"]["baseline_suppressed"] >= 2
    (proj / "new.py").write_text("DEBUG = True\n")
    r = run("scan", str(proj), "-f", "json", "--baseline", str(out), "--fail-on", "low")
    doc = json.loads(r.stdout)
    assert r.exit_code == 1 and {f["file"] for f in doc["findings"]} == {"new.py"}


def test_baseline_otomatik_kullanilmaz(proj):
    run("baseline", str(proj), "-o", str(proj / ".kalkan-baseline.json"))
    doc = json.loads(run("scan", str(proj), "-f", "json").stdout)
    assert doc["findings"] and doc["stats"]["baseline_suppressed"] == 0


def test_baseline_satir_kaymasina_dayanikli(proj, tmp_path):
    out = tmp_path / "b.json"
    run("baseline", str(proj), "-o", str(out))
    (proj / "app/settings.py").write_text("# yeni\n\nDEBUG = True\n")
    doc = json.loads(run("scan", str(proj), "-f", "json", "--baseline", str(out)).stdout)
    assert doc["findings"] == []


def test_gecersiz_baseline_cikis_2(proj, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert run("scan", str(proj), "--baseline", str(bad)).exit_code == 2
    bad.write_text('{"findings": [{"rule_id": "X"}]}')
    assert run("scan", str(proj), "--baseline", str(bad)).exit_code == 2
    with pytest.raises(BaselineHatasi):
        load_baseline(str(bad))


def test_baseline_olmayan_dosya_cikis_2(proj):
    assert run("scan", str(proj), "--baseline", "/yok/b.json").exit_code == 2


def test_apply_baseline_sayar(proj):
    from kalkan.engine.loader import load_rules
    from kalkan.engine.scanner import scan_path

    res = scan_path(str(proj), load_rules())
    fps = {f.fingerprint for f in res.findings}
    n = len(res.findings)
    assert apply_baseline(res, fps) == n and res.findings == [] and res.stats.baseline_suppressed == n
