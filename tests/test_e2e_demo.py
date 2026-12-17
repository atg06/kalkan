"""G-09: examples/vulnerable-app uctan uca demo testi (tum OZ'ler)."""
import json
import re
import atexit
import shutil
import tempfile
from html.parser import HTMLParser
from pathlib import Path

import pytest
from click.testing import CliRunner

from kalkan.cli import main
from kalkan.engine.loader import load_rules
from kalkan.engine.scanner import scan_path
from kalkan.materialize import materialize_tree
from kalkan.score import compute_score

REPO = Path(__file__).resolve().parent.parent
_TMP = tempfile.mkdtemp(prefix="kalkan-demo-")
atexit.register(shutil.rmtree, _TMP, True)
# the repo stores the demo with token-shaped values broken up (see kalkan/materialize.py)
DEMO = materialize_tree(REPO / "examples" / "vulnerable-app", Path(_TMP) / "vulnerable-app")
FORMATS = ["terminal", "json", "sarif", "markdown", "html"]

# Demo agacindaki SAHTE sirlarin ham degerleri: hicbir ciktida gecmemeli.
RAW_SECRETS = [
    "AKIA" "FVZDSYLCUCEX7YRP", "ghp_" "rGYpTUhZzCaq6pmlwKQ7OgJpcgCSOp1WIIfR", "sk_live_" "t5zaFfTQV1KJU2vMTySXGdBzFBX7",
    "xoxb-" "967175396727-1625311839065-EmzTxHq7SJqUExFnJdlErQOe",
    "SG." "5c2L8NTJz0yrPzlI4lKurU.Mp-39ZLNKw6FMmjLxpKjok1Hl6HTqhOYl3Z2sWQPPw0",
    "sk-proj-" "NegvFd3pKB7Cyc5-pgpCOUFYt7MQq1x-J1b98RWHxCMnzhIVOn-YAKUfEvNXbKEUYq-DGWxdDhdFq-Zc",
    "PyIEu2nsMGWR43", "Zq8!vK3#mP9$xL2w", "g24X2JWCmeNbaLlb", "+ddtRi21MfQwJ6B4bow2GBVQU3ZzZR8cQEf+NYWv0JTvvrgBCfgWErSI3LzcW5vI",
]


def run(*args):
    return CliRunner().invoke(main, [str(a) for a in args], catch_exceptions=False)


@pytest.fixture(scope="module")
def result():
    return scan_path(str(DEMO), load_rules())


@pytest.fixture
def app(tmp_path):
    dst = tmp_path / "app"
    shutil.copytree(DEMO, dst)
    return dst


def test_demo_dizini_var():
    assert (DEMO / "Dockerfile").is_file() and (DEMO / "k8s" / "deployment.yaml").is_file()


def test_her_kategoriden_bulgu(result):
    cats = {f.category for f in result.findings}
    assert {"secrets", "iac", "deps", "config"} <= cats
    assert result.stats.errors == []
    by_cat = result.counts_by_category()
    assert by_cat["iac"] >= 30 and by_cat["config"] >= 10 and by_cat["secrets"] >= 8 and by_cat["deps"] >= 5


def test_her_iac_alt_turu_ve_bagimlilik_turleri(result):
    ids = {f.rule_id for f in result.findings}
    for prefix in ("IAC-DOCKER", "IAC-K8S", "IAC-COMPOSE", "IAC-GHA", "IAC-TF", "CFG-SSH", "CFG-NGX"):
        assert any(i.startswith(prefix) for i in ids), prefix
    assert {"DEP-VULN-001", "DEP-TYPO-001", "DEP-PIN-001", "DEP-GIT-001"} <= ids
    assert {"SEC-AWS-001", "SEC-GITHUB-001", "SEC-STRIPE-001", "SEC-KEY-001"} <= ids


def test_vuln_bulgulari_sahte_kalkan_demo_paketleri(result):
    vul = " ".join(f.description for f in result.findings if f.rule_id == "DEP-VULN-001")
    for pkg in ("kalkan-demo-lib", "kalkan-demo-npm", "kalkan-demo-crit"):
        assert pkg in vul


def test_satir_ici_bastirma_calisir(result):
    assert result.stats.findings_suppressed >= 1
    assert not [f for f in result.findings if f.rule_id == "DEMO-DEBUG-001" and f.file == "main.py"]


@pytest.mark.parametrize("fmt", FORMATS)
def test_tum_formatlar_hatasiz_ve_ham_sir_yok(fmt, tmp_path):
    out = tmp_path / f"rapor.{fmt}"
    r = run("scan", DEMO, "-f", fmt, "-o", out)
    assert r.exit_code == 0, r.output
    text = out.read_text(encoding="utf-8")
    assert text.strip()
    for raw in RAW_SECRETS:
        assert raw not in text, f"{fmt}: ham sir sizdi: {raw[:6]}***"
    # stdout ciktisi da temiz
    r2 = run("scan", DEMO, "-f", fmt, "--no-color")
    for raw in RAW_SECRETS:
        assert raw not in r2.stdout


def test_json_yapisi(tmp_path):
    r = run("scan", DEMO, "-f", "json")
    doc = json.loads(r.stdout)
    assert doc["tool"]["name"] == "kalkan" and doc["findings"]
    assert sum(doc["summary"].values()) == len(doc["findings"])


def test_sarif_yapisi_ve_rule_index_tutarli():
    doc = json.loads(run("scan", DEMO, "-f", "sarif").stdout)
    assert doc["version"] == "2.1.0"
    run0 = doc["runs"][0]
    rules = run0["tool"]["driver"]["rules"]
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))
    assert run0["results"]
    for res in run0["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["partialFingerprints"]["kalkanFingerprint/v1"]
        loc = res["locations"][0]["physicalLocation"]
        assert loc["region"]["startLine"] >= 1 and not loc["artifactLocation"]["uri"].startswith("/")


class _Collect(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ext = []
        self.tags = set()

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        for k, v in attrs:
            if k in ("src", "href") and v and re.match(r"https?://", v):
                self.ext.append(v)


def test_html_tek_dosya_dis_kaynaksiz():
    text = run("scan", DEMO, "-f", "html").stdout
    assert text.lstrip().lower().startswith("<!doctype html")
    p = _Collect()
    p.feed(text)
    assert {"html", "body"} <= p.tags and p.ext == []


def test_markdown_bolumleri():
    text = run("scan", DEMO, "-f", "markdown").stdout
    assert text.startswith("# KALKAN") and "## Bulgular" in text and "**Skor:**" in text


def test_skor_ve_not_deterministik(result):
    a = compute_score(result.findings)
    again = scan_path(str(DEMO), load_rules(), jobs=2)
    b = compute_score(again.findings)
    assert (a.score, a.grade, a.to_dict()) == (b.score, b.grade, b.to_dict())
    assert [f.fingerprint for f in result.findings] == [f.fingerprint for f in again.findings]
    assert a.grade == "F" and a.score < 10  # kasitli olarak cok zayif demo


def test_baseline_sonrasi_yeni_bulgu_yok_ve_yenisi_gorunur(app, tmp_path):
    bl = tmp_path / "bl.json"
    assert run("baseline", app, "-o", bl, "-q").exit_code == 0
    blt = bl.read_text(encoding="utf-8")
    for raw in RAW_SECRETS:
        assert raw not in blt
    r = run("scan", app, "-f", "json", "--baseline", bl, "--fail-on", "info")
    doc = json.loads(r.stdout)
    assert doc["findings"] == [] and r.exit_code == 0
    assert doc["stats"]["baseline_suppressed"] > 50
    # yeni bir bulgu eklenince yalnizca o gorunur
    (app / "extra" ).mkdir()
    (app / "extra" / "settings.py").write_text("INSTALLED_APPS = []\nDEBUG = True\n", encoding="utf-8")
    r = run("scan", app, "-f", "json", "--baseline", bl, "--fail-on", "high")
    doc = json.loads(r.stdout)
    assert {f["file"] for f in doc["findings"]} == {"extra/settings.py"} and r.exit_code == 1


def test_cikis_kodlari(app, tmp_path):
    assert run("scan", app).exit_code == 0
    assert run("scan", app, "--fail-on", "critical").exit_code == 1
    assert run("scan", app, "--severity", "critical", "--fail-on", "critical").exit_code == 1
    clean = tmp_path / "temiz"
    clean.mkdir()
    (clean / "a.py").write_text("x = 1\n")
    assert run("scan", clean, "--fail-on", "info").exit_code == 0
    bad = tmp_path / "kotu"
    bad.mkdir()
    (bad / "r.yaml").write_text("id: yanlis\ninfo: {}\n")
    assert run("scan", clean, "--rules-dir", bad).exit_code == 2


def test_sbom_demo():
    doc = json.loads(run("sbom", DEMO, "--with-vulnerabilities").stdout)
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5"
    names = {c["name"] for c in doc["components"]}
    assert {"kalkan-demo-lib", "kalkan-demo-npm"} <= names
    assert doc["vulnerabilities"]


def test_proje_kokunde_examples_taranmaz():
    root = REPO
    res = scan_path(str(root), [r for r in load_rules() if r.id == "DEP-VULN-001"])
    assert not [f for f in res.findings if f.file.startswith("examples/")]


def test_ornek_raporlar_mevcut_ve_temiz():
    rep = REPO / "examples" / "reports"
    for name in ("report.html", "report.sarif", "report.md", "sbom.json"):
        text = (rep / name).read_text(encoding="utf-8")
        assert text.strip()
        for raw in RAW_SECRETS:
            assert raw not in text
    assert json.loads((rep / "report.sarif").read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert json.loads((rep / "sbom.json").read_text(encoding="utf-8"))["specVersion"] == "1.5"
