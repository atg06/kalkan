"""OZ-007: CycloneDX 1.5 SBOM."""
import json
import re

from click.testing import CliRunner

from kalkan.cli import main
from kalkan.deps.parsers import Package
from kalkan.deps.sbom import build_sbom, collect_packages, purl


def P(eco, name, ver, file="f", **kw):
    return Package(eco, name, ver, file, 1, **kw)


def test_purls():
    assert purl(P("PyPI", "Foo_Bar", "1.0")) == "pkg:pypi/foo-bar@1.0"
    assert purl(P("npm", "@scope/pkg", "1.0.0")) == "pkg:npm/%40scope/pkg@1.0.0"
    assert purl(P("Go", "github.com/a/b", "v1.2.3")) == "pkg:golang/github.com/a/b@v1.2.3"
    assert purl(P("crates.io", "serde", "1.0.0")) == "pkg:cargo/serde@1.0.0"
    assert purl(P("Packagist", "v/p", "1.2.3")) == "pkg:composer/v/p@1.2.3"
    assert purl(P("RubyGems", "rack", "2.2.4")) == "pkg:gem/rack@2.2.4"


def test_bom_structure_and_determinism():
    pk = [P("npm", "b", "1.0.0", "x/package-lock.json"), P("PyPI", "a", "1.0", "requirements.txt"),
          P("npm", "b", "1.0.0", "a/package-lock.json", dev=True)]
    b1 = build_sbom(pk, project_name="demo", timestamp="2024-01-01T00:00:00Z")
    b2 = build_sbom(list(reversed(pk)), project_name="demo", timestamp="2024-01-01T00:00:00Z")
    assert b1 == b2
    assert b1["bomFormat"] == "CycloneDX" and b1["specVersion"] == "1.5" and b1["version"] == 1
    assert re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", b1["serialNumber"])
    assert b1["metadata"]["tools"]["components"][0]["name"] == "kalkan"
    assert [c["purl"] for c in b1["components"]] == ["pkg:npm/b@1.0.0", "pkg:pypi/a@1.0"]
    c = b1["components"][0]
    assert c["type"] == "library" and c["bom-ref"] == c["purl"] and c["scope"] == "required"
    assert [o["location"] for o in c["evidence"]["occurrences"]] == ["a/package-lock.json", "x/package-lock.json"]


def test_cli_sbom(tree, tmp_path, monkeypatch):
    root = tree({"requirements.txt": "kalkan-demo-lib==1.3.0\nflask>=2\n", "go.mod": "module m\nrequire github.com/a/b v1.0.0\n",
                 "package.json": '{"dependencies": {"x": "^1"}}'})
    out = tmp_path / "sbom.json"
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    r = CliRunner().invoke(main, ["sbom", str(root), "--output", str(out), "--with-vulnerabilities"])
    assert r.exit_code == 0, r.output
    bom = json.loads(out.read_text())
    assert [c["purl"] for c in bom["components"]] == ["pkg:golang/github.com/a/b@v1.0.0", "pkg:pypi/kalkan-demo-lib@1.3.0"]
    assert bom["metadata"]["timestamp"] == "2023-11-14T22:13:20Z"
    assert bom["vulnerabilities"][0]["id"] == "KALKAN-TEST-0001"
    assert bom["vulnerabilities"][0]["affects"] == [{"ref": "pkg:pypi/kalkan-demo-lib@1.3.0"}]
    r2 = CliRunner().invoke(main, ["sbom", str(root), "--output", str(out), "--with-vulnerabilities"])
    assert json.loads(out.read_text()) == bom


def test_collect_skips_manifests_and_unpinned(tree):
    root = tree({"requirements.txt": "flask>=2\n", "package.json": '{"dependencies": {"a": "1.0.0"}}'})
    assert collect_packages(str(root)) == []
