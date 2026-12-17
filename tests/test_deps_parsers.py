"""OZ-006: kilit/manifest ayristiricilari, advisory DB ve bagimlilik kurallari."""
import json

from kalkan.deps import db as advdb
from kalkan.deps.parsers import parse_text
from kalkan.deps.typo import find_typosquat, levenshtein, levenshtein_le1
from kalkan.engine.loader import load_rules
from kalkan.engine.scanner import scan_path


def names(pkgs):
    return {(p.name, p.version) for p in pkgs}


def test_requirements():
    t = """# yorum
-r base.txt
--index-url https://x.invalid/simple
Flask[async]==2.3.2  # sabit
Django>=4.0
requests==2.31.0 \\
    --hash=sha256:abc
foo_bar.baz===1.0 ; python_version < "3.9"
-e git+https://example.invalid/o/r.git#egg=editable_pkg
mylib @ https://example.invalid/mylib.zip
"""
    p = parse_text("requirements.txt", t)
    by = {x.name: x for x in p}
    assert by["flask"].version == "2.3.2" and by["flask"].line == 4 and by["flask"].pinned
    assert by["django"].version == "" and not by["django"].pinned
    assert by["requests"].version == "2.31.0"
    assert by["foo-bar-baz"].version == "1.0"
    assert by["editable-pkg"].kind == "git"
    assert by["mylib"].kind == "url"
    assert "base.txt" not in by


def test_poetry_and_cargo_lock():
    poetry = '[[package]]\nname = "Foo_Bar"\nversion = "1.2.3"\n\n[[package]]\nname = "gitpkg"\nversion = "0.1"\n[package.source]\ntype = "git"\nurl = "https://x.invalid/r"\n'
    p = parse_text("poetry.lock", poetry)
    assert names(p) == {("foo-bar", "1.2.3"), ("gitpkg", "0.1")}
    assert {x.name: x.kind for x in p}["gitpkg"] == "git"
    assert p[0].line == 2
    cargo = '[[package]]\nname = "local"\nversion = "0.1.0"\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n[[package]]\nname = "g"\nversion = "0.2.0"\nsource = "git+https://x.invalid/g#abc"\n'
    c = parse_text("Cargo.lock", cargo)
    assert names(c) == {("serde", "1.0.0"), ("g", "0.2.0")}
    assert {x.name: x.kind for x in c}["g"] == "git"


def test_pipfile_lock():
    d = {"default": {"Requests": {"version": "==2.31.0"}, "gp": {"git": "https://x.invalid/g.git", "ref": "abc"}},
         "develop": {"pytest": {"version": "==7.0.0"}}}
    p = parse_text("Pipfile.lock", json.dumps(d, indent=2))
    by = {x.name: x for x in p}
    assert by["requests"].version == "2.31.0" and by["pytest"].dev and by["gp"].kind == "git"


def test_package_lock_v1_v2_v3():
    v1 = {"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0", "dev": True}}}}}
    assert names(parse_text("package-lock.json", json.dumps(v1, indent=1))) == {("a", "1.0.0"), ("b", "2.0.0")}
    for lv in (2, 3):
        v = {"lockfileVersion": lv, "packages": {
            "": {"name": "root"}, "node_modules/a": {"version": "1.0.0"},
            "node_modules/a/node_modules/@s/b": {"version": "2.0.0", "dev": True},
            "node_modules/g": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/o/g.git#abc"},
            "node_modules/l": {"resolved": "pkg", "link": True}}}
        if lv == 2:
            v["dependencies"] = {"a": {"version": "1.0.0"}}
        p = parse_text("package-lock.json", json.dumps(v, indent=2))
        assert names(p) == {("a", "1.0.0"), ("@s/b", "2.0.0"), ("g", "1.0.0")}
        assert {x.name: x.kind for x in p}["g"] == "git"


def test_yarn_lock_v1():
    t = '''# yarn lockfile v1


"@scope/pkg@^1.0.0", "@scope/pkg@^1.1.0":
  version "1.2.0"
  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-1.2.0.tgz#abc"

lodash@^4.17.0:
  version "4.17.21"

gitdep@github:o/r:
  version "0.0.1"
  resolved "git+https://github.com/o/r.git#abc"
'''
    p = parse_text("yarn.lock", t)
    assert names(p) == {("@scope/pkg", "1.2.0"), ("lodash", "4.17.21"), ("gitdep", "0.0.1")}
    assert {x.name: x.kind for x in p}["gitdep"] == "git"


def test_pnpm_lock_variants():
    v5 = "lockfileVersion: 5.4\npackages:\n  /lodash/4.17.21:\n    resolution: {}\n  /@babel/core/7.0.0_peer:\n    dev: true\n"
    assert names(parse_text("pnpm-lock.yaml", v5)) == {("lodash", "4.17.21"), ("@babel/core", "7.0.0")}
    v9 = "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {}\n  '@babel/core@7.0.0(x@1)':\n    a: 1\nsnapshots:\n  zzz@1.0.0:\n    a: 1\n"
    assert names(parse_text("pnpm-lock.yaml", v9)) == {("lodash", "4.17.21"), ("@babel/core", "7.0.0")}


def test_go_mod_and_sum():
    mod = "module m\n\ngo 1.21\n\nrequire (\n\tgithub.com/a/b v1.2.3\n\tgithub.com/c/d v2.0.0+incompatible // indirect\n)\nrequire github.com/e/f v0.1.0\n"
    assert names(parse_text("go.mod", mod)) == {("github.com/a/b", "v1.2.3"), ("github.com/c/d", "v2.0.0+incompatible"), ("github.com/e/f", "v0.1.0")}
    s = "github.com/a/b v1.2.3 h1:x=\ngithub.com/a/b v1.2.3/go.mod h1:y=\n"
    assert names(parse_text("go.sum", s)) == {("github.com/a/b", "v1.2.3")}


def test_composer_and_gemfile():
    c = {"packages": [{"name": "v/p", "version": "v1.2.3"}], "packages-dev": [{"name": "v/d", "version": "2.0.0"}]}
    p = parse_text("composer.lock", json.dumps(c, indent=2))
    assert names(p) == {("v/p", "1.2.3"), ("v/d", "2.0.0")} and {x.name: x.dev for x in p}["v/d"]
    g = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.4)\n    nokogiri (1.13.0-x86_64-linux)\n      mini_portile2 (~> 2.8)\n\nGIT\n  remote: https://x.invalid/r.git\n  specs:\n    mygem (0.1.0)\n\nPLATFORMS\n  ruby\n"
    gp = parse_text("Gemfile.lock", g)
    assert names(gp) == {("rack", "2.2.4"), ("nokogiri", "1.13.0"), ("mygem", "0.1.0")}
    assert {x.name: x.kind for x in gp}["mygem"] == "git"


def test_bozuk_dosyalar_bos_doner():
    for f in ("package-lock.json", "composer.lock", "Pipfile.lock", "poetry.lock", "Cargo.lock"):
        assert parse_text(f, "{ bozuk") == []
    assert parse_text("README.md", "x") == []


def test_advisory_db_builtin_and_user(tmp_path):
    db = advdb.get_db(extra=[])
    assert len(db) >= 6 and all(a.id.startswith("KALKAN-TEST-") for a in db.advisories.values())
    pkg = parse_text("requirements.txt", "kalkan-demo-lib==1.3.0")[0]
    m = db.match(pkg)
    assert m and m[0].fixed == ["1.4.2"] and m[0].advisory.severity.label == "high"
    assert advdb.get_db(extra=[]).match(parse_text("requirements.txt", "kalkan-demo-lib==1.4.2")[0]) == []
    crit = db.match(parse_text("requirements.txt", "kalkan-demo-crit==1.0")[0])
    assert crit[0].advisory.severity.label == "critical"  # CVSS 10.0
    (tmp_path / "u.json").write_text(json.dumps([{"id": "USR-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "Mine"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2"}]}]}]}]))
    udb = advdb.get_db(extra=[str(tmp_path)])
    assert udb.match(parse_text("requirements.txt", "mine==1.0")[0])[0].advisory.id == "USR-1"


def test_advisory_db_env(tmp_path, monkeypatch):
    (tmp_path / "e.json").write_text(json.dumps({"id": "ENV-1", "affected": [{"package": {"ecosystem": "npm", "name": "envpkg"},
        "versions": ["1.0.0"]}]}))
    monkeypatch.setenv(advdb.ENV_VAR, str(tmp_path))
    advdb.set_extra_dirs([])
    assert "ENV-1" in advdb.get_db().advisories


def test_typo_helpers():
    assert levenshtein_le1("reqests", "requests") and not levenshtein_le1("requests", "requests")
    assert levenshtein("kitten", "sitting") == 3
    assert find_typosquat("PyPI", "reqests") == "requests"
    assert find_typosquat("PyPI", "requests") is None
    assert find_typosquat("npm", "expresss") == "express"
    assert find_typosquat("npm", "abc") is None


def test_dep_rules_end_to_end(tree):
    root = tree({
        "app/requirements.txt": "kalkan-demo-lib==1.3.0\nflask>=2\nreqests==1.0\nx @ git+https://e.invalid/x.git\n",
        "web/package.json": '{"dependencies": {"left": "github:o/r"}}',
    })
    rules = load_rules(categories=["deps"])
    res = scan_path(str(root), rules)
    ids = {f.rule_id for f in res.findings}
    assert {"DEP-VULN-001", "DEP-PIN-001", "DEP-TYPO-001", "DEP-GIT-001", "DEP-LOCK-001"} <= ids
    vuln = next(f for f in res.findings if f.rule_id == "DEP-VULN-001")
    assert vuln.severity.label == "high" and "1.4.2" in vuln.description
