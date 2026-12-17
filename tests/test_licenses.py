"""v0.2: dependency license audit."""
import json
import os

import pytest
from click.testing import CliRunner

from kalkan import licenses as L
from kalkan.cli import main


def run(*args, code=0):
    r = CliRunner().invoke(main, list(args), catch_exceptions=False)
    assert r.exit_code == code, r.output
    return r


@pytest.mark.parametrize("expr,status", [
    ("MIT", "ok"), ("Apache-2.0", "ok"), ("GPL-3.0-only", "deny"), ("AGPL-3.0-or-later", "deny"),
    ("GPL-2.0+", "deny"), ("(MIT OR GPL-3.0-only)", "ok"), ("MIT AND GPL-3.0-only", "deny"),
    ("LGPL-3.0-only", "review"), ("MPL-2.0", "review"), ("", "unknown"), ("UNLICENSED", "unknown"),
    ("SEE LICENSE IN LICENSE.txt", "unknown"), ("GNU General Public License v3 (GPLv3)", "deny"),
    ("MIT License", "ok"), ("SSPL-1.0", "deny"),
])
def test_classify(expr, status):
    assert L.classify(expr) == status


def test_allow_overrides_deny():
    assert L.classify("GPL-3.0-only", allow=("GPL-3.0-only",)) == "ok"


def _tree(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {
        "": {"name": "root"},
        "node_modules/left": {"version": "1.0.0", "license": "MIT"},
        "node_modules/copyl": {"version": "2.0.0", "license": "GPL-3.0"},
        "node_modules/nolic": {"version": "0.1.0"}}}))
    nm = tmp_path / "node_modules" / "scoped"
    nm.mkdir(parents=True)
    (nm / "package.json").write_text(json.dumps({"name": "scoped", "version": "3.0.0", "license": "ISC"}))
    di = tmp_path / "venv" / "lib" / "site-packages" / "foo-1.0.dist-info"
    di.mkdir(parents=True)
    (di / "METADATA").write_text("Name: Foo_Bar\nVersion: 1.0\nLicense-Expression: AGPL-3.0-only\n\nbody")
    (tmp_path / "composer.lock").write_text(json.dumps({"packages": [
        {"name": "v/p", "version": "1.2.3", "license": ["MIT", "GPL-2.0-or-later"]}]}))


def test_collect_all_sources(tmp_path):
    _tree(tmp_path)
    got = {(e.ecosystem, e.name): e for e in L.audit(str(tmp_path))}
    assert got[("npm", "left")].status == "ok"
    assert got[("npm", "copyl")].status == "deny"
    assert got[("npm", "nolic")].status == "unknown"
    assert got[("npm", "scoped")].license == "ISC"
    assert got[("PyPI", "foo-bar")].status == "deny"
    assert got[("Packagist", "v/p")].status == "ok"  # dual MIT OR GPL


def test_cli_exit_codes_and_json(tmp_path):
    _tree(tmp_path)
    r = run("licenses", str(tmp_path), code=1)
    assert "DENY" in r.output and "yasakli" in r.output
    data = json.loads(run("licenses", str(tmp_path), "-f", "json", "--allow", "GPL-3.0", "--allow", "AGPL-3.0-only").output)
    assert any(d["name"] == "copyl" and d["status"] == "ok" for d in data)
    run("licenses", str(tmp_path), "--allow", "GPL-3.0", "--allow", "AGPL-3.0-only", "--fail-on-unknown", code=1)


def test_license_map_fills_unknown(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {"node_modules/x": {"version": "1"}}}))
    m = tmp_path / "map.json"
    m.write_text(json.dumps({"npm:x": "MIT"}))
    run("licenses", str(tmp_path), "--license-map", str(m), "--fail-on-unknown")
    m.write_text("[1,2]")
    run("licenses", str(tmp_path), "--license-map", str(m), code=2)
    m.write_text("not json")
    run("licenses", str(tmp_path), "--license-map", str(m), code=2)


def test_bad_json_and_pasted_license_text_are_safe(tmp_path):
    (tmp_path / "package-lock.json").write_text("{broken")
    di = tmp_path / "a-1.dist-info"
    di.mkdir()
    (di / "METADATA").write_text("Name: a\nVersion: 1\nLicense: " + "x" * 500 + "\n")
    got = L.audit(str(tmp_path))
    assert got[0].status == "unknown"


def test_size_limit_and_symlink_not_followed(tmp_path):
    big = tmp_path / "package-lock.json"
    big.write_text(" " * (L.MAX_FILE + 10))
    assert L.audit(str(tmp_path)) == []
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "composer.lock").write_text(json.dumps({"packages": [{"name": "a/b", "version": "1", "license": "MIT"}]}))
    root = tmp_path / "root"
    root.mkdir()
    try:
        os.symlink(outside, root / "link", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    assert L.audit(str(root)) == []
