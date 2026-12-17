"""K-010: `kalkan scan --advisory-db DIR` + terminalde baseline bastirma sayisi."""
import json
import os

from click.testing import CliRunner

from kalkan.cli import main
from kalkan.deps import db as advdb

ADV = {
    "id": "KALKAN-TEST-9001", "summary": "sahte ozel kayit",
    "database_specific": {"severity": "CRITICAL"},
    "affected": [{"package": {"ecosystem": "PyPI", "name": "kalkan-ozel-paket"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}],
}


def _proj(tree, tmp_path):
    adv = tmp_path / "adv"
    adv.mkdir()
    (adv / "x.json").write_text(json.dumps(ADV), encoding="utf-8")
    proj = tree({"proj/requirements.txt": "kalkan-ozel-paket==1.0\n"}, root=tmp_path) / "proj"
    return proj, adv


def run(*args):
    return CliRunner().invoke(main, list(args), catch_exceptions=False)


def test_advisory_db_bayragi_ozel_kaydi_bulur(tree, tmp_path):
    proj, adv = _proj(tree, tmp_path)
    r = run("scan", str(proj), "-f", "json")
    assert "KALKAN-TEST-9001" not in r.stdout
    r = run("scan", str(proj), "-f", "json", "--advisory-db", str(adv))
    ids = [f for f in json.loads(r.stdout)["findings"] if f["rule_id"] == "DEP-VULN-001"]
    assert ids and "KALKAN-TEST-9001" in ids[0]["description"]
    assert ids[0]["severity"] == "critical"


def test_advisory_db_process_pool_ile_de_calisir(tree, tmp_path):
    proj, adv = _proj(tree, tmp_path)
    (proj / "b.txt").write_text("x\n")
    r = run("scan", str(proj), "-f", "json", "--advisory-db", str(adv), "--jobs", "2")
    assert any(f["rule_id"] == "DEP-VULN-001" for f in json.loads(r.stdout)["findings"])


def test_advisory_db_env_sizmaz(tree, tmp_path):
    proj, adv = _proj(tree, tmp_path)
    before = os.environ.get(advdb.ENV_VAR)
    run("scan", str(proj), "--advisory-db", str(adv))
    assert os.environ.get(advdb.ENV_VAR) == before
    r = run("scan", str(proj), "-f", "json")
    assert "KALKAN-TEST-9001" not in r.stdout


def test_advisory_db_olmayan_dizin_kullanim_hatasi(tmp_path):
    r = run("scan", str(tmp_path), "--advisory-db", str(tmp_path / "yok"))
    assert r.exit_code == 2


def test_terminal_baseline_bastirilan_sayisi(tree, tmp_path):
    proj = tree({"p/settings.py": "DEBUG = True\n"}, root=tmp_path) / "p"
    bl = tmp_path / "bl.json"
    run("baseline", str(proj), "-o", str(bl), "-q")
    r = run("scan", str(proj), "--baseline", str(bl), "--no-color")
    assert "1 bulgu baseline ile bastirildi" in r.output
    r = run("scan", str(proj), "--no-color")
    assert "baseline ile bastirildi" not in r.output
