"""v0.2: compliance mapping (OWASP / CWE Top 25 / CIS Docker+K8s / PCI-DSS)."""
import atexit
import json
import os
import shutil
import tempfile

import pytest
from click.testing import CliRunner

from kalkan import compliance as cp
from kalkan.cli import main
from kalkan.engine.loader import load_rules
from kalkan.materialize import materialize_tree
from kalkan.models import Finding

_REPO = os.path.join(os.path.dirname(__file__), "..")
_TMP = tempfile.mkdtemp(prefix="kalkan-demo-")
atexit.register(shutil.rmtree, _TMP, True)
EXAMPLE = str(materialize_tree(os.path.join(_REPO, "examples", "vulnerable-app"), os.path.join(_TMP, "vulnerable-app")))
RULES = load_rules((), builtin=True)


def test_every_builtin_cwe_maps_to_an_owasp_category():
    missing = {c for r in RULES for c in r.cwe if c not in cp._OWASP_BY_CWE}
    assert not missing, f"CWE without OWASP mapping: {sorted(missing)}"


def test_every_builtin_rule_maps_to_at_least_one_framework():
    unmapped = [r.id for r in RULES if r.category != "demo" and not cp.controls_for(r.id, r.category, r.cwe)]
    assert not unmapped


def test_mapping_tables_reference_known_controls_and_rules():
    ids = {r.id for r in RULES}
    for table, titles in ((cp._CIS_DOCKER_BY_RULE, cp.CIS_DOCKER), (cp._CIS_K8S_BY_RULE, cp.CIS_K8S),
                          (cp._PCI_BY_RULE, cp.PCI)):
        assert set(table) <= ids
        for ctls in table.values():
            assert set(ctls) <= set(titles)
    assert all(c in cp.OWASP for cats in cp._OWASP_BY_CWE.values() for c in cats)


def test_secret_rule_hits_pci_hardcoded_credentials_and_owasp_a07():
    m = cp.controls_for("SEC-AWS-001", "secrets", ["CWE-798"])
    assert m["pci-dss"] == ["8.6.2"] and "A07" in m["owasp"]
    assert m["cwe25"] == ["CWE-798"]


def test_docker_and_k8s_specific_controls():
    assert cp.controls_for("IAC-COMPOSE-001", "iac", ["CWE-250"])["cis-docker"] == ["5.4"]
    assert cp.controls_for("IAC-K8S-001", "iac", ["CWE-250"])["cis-k8s"] == ["5.2.2"]
    assert "cis-k8s" not in cp.controls_for("IAC-DOCKER-001", "iac", ["CWE-250"])


def _finding(rule_id, category, cwe, file="a.py"):
    return Finding(rule_id=rule_id, title="t", severity="high", category=category, file=file, line=1,
                   match="x", cwe=cwe)


def test_build_report_counts_and_sorts():
    fs = [_finding("IAC-K8S-001", "iac", ["CWE-250"], "k.yaml"), _finding("IAC-K8S-002", "iac", ["CWE-269"]),
          _finding("IAC-K8S-002", "iac", ["CWE-269"], "b.yaml")]
    rep = cp.build_report(fs, ["cis-k8s", "cwe25"])
    assert set(rep.frameworks) == {"cis-k8s", "cwe25"}
    k8s = {h.control: h for h in rep.frameworks["cis-k8s"]}
    assert k8s["5.2.2"].findings == 1 and k8s["5.2.6"].findings == 2
    assert [h.control for h in rep.frameworks["cis-k8s"]] == ["5.2.2", "5.2.6"]
    assert k8s["5.2.6"].files == ["a.py", "b.yaml"]


def test_unknown_framework_rejected():
    with pytest.raises(ValueError):
        cp.build_report([], ["nope"])


def test_renderers_escape_and_roundtrip():
    rep = cp.build_report([_finding("SEC-AWS-001", "secrets", ["CWE-798"])])
    assert json.loads(cp.render_json(rep))["frameworks"]["pci-dss"]["controls"][0]["control"] == "8.6.2"
    assert "| 8.6.2 |" in cp.render_markdown(rep)
    assert "8.6.2" in cp.render_text(rep)
    assert "not an audit" in cp.render_json(rep)


def test_cli_compliance_on_example_app():
    r = CliRunner().invoke(main, ["compliance", EXAMPLE, "-f", "json"], catch_exceptions=False)
    assert r.exit_code == 0
    data = json.loads(r.output)
    assert set(data["frameworks"]) == set(cp.FRAMEWORKS)
    assert data["frameworks"]["owasp"]["controls"] and data["frameworks"]["pci-dss"]["controls"]


def test_cli_framework_filter_and_output_file(tmp_path):
    out = tmp_path / "c.md"
    r = CliRunner().invoke(main, ["compliance", EXAMPLE, "--framework", "cis-docker", "-f", "markdown",
                                  "-o", str(out)], catch_exceptions=False)
    assert r.exit_code == 0
    text = out.read_text(encoding="utf-8")
    assert "CIS Docker" in text and "OWASP" not in text
