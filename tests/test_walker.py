"""OZ-001: dizin yuruyucu testleri."""
from kalkan.walker import GlobSet, IgnoreSet, Walker, glob_to_regex


def rels(root, **kw):
    return [e.relpath for e in Walker(str(root), **kw).walk()]


def test_default_excludes(tree, tmp_path):
    tree({"a.py": "x=1", "node_modules/m.js": "x", ".git/config": "x", "venv/lib.py": "x",
          "src/b.py": "y=2"})
    assert rels(tmp_path) == ["a.py", "src/b.py"]


def test_gitignore_and_kalkanignore(tree, tmp_path):
    tree({".gitignore": "*.log\nbuild/\n!keep.log\n", ".kalkanignore": "secret_dir\n",
          "a.log": "x", "keep.log": "x", "build/o.py": "x", "secret_dir/z.py": "x", "ok.py": "x"})
    got = rels(tmp_path)
    assert "ok.py" in got and "keep.log" in got
    assert "a.log" not in got and "build/o.py" not in got and "secret_dir/z.py" not in got


def test_nested_gitignore_scoped_to_its_dir(tree, tmp_path):
    tree({"sub/.gitignore": "x.txt\n", "sub/x.txt": "1", "x.txt": "2"})
    got = rels(tmp_path)
    assert "x.txt" in got and "sub/x.txt" not in got


def test_binary_detection(tree, tmp_path):
    tree({"bin.dat": b"abc\x00def", "text.txt": "merhaba"})
    w = Walker(str(tmp_path))
    assert [e.relpath for e in w.walk()] == ["text.txt"]
    assert w.skipped["binary"] == 1


def test_max_file_size(tree, tmp_path):
    tree({"big.txt": "a" * 3000, "small.txt": "a"})
    w = Walker(str(tmp_path), max_file_size=1000)
    assert [e.relpath for e in w.walk()] == ["small.txt"]
    assert w.skipped["too_large"] == 1


def test_fixtures_excluded_by_default(tree, tmp_path):
    tree({"rules/x/tests/R-1/pos1.py": "k", "rules/x/a.yaml": "y", "src/a.py": "z"})
    assert "rules/x/tests/R-1/pos1.py" not in rels(tmp_path)
    assert "rules/x/tests/R-1/pos1.py" in rels(tmp_path, include_fixtures=True)


def test_fixture_exclusion_when_root_is_inside_tests(tree, tmp_path):
    tree({"rules/demo/tests/R-1/pos1.py": "k"})
    root = tmp_path / "rules/demo/tests"
    assert rels(root) == []
    assert rels(root, include_fixtures=True) == ["R-1/pos1.py"]


def test_single_file_root(tree, tmp_path):
    tree({"one.py": "x=1"})
    assert rels(tmp_path / "one.py") == ["one.py"]


def test_deterministic_order(tree, tmp_path):
    tree({f"d{i % 3}/f{i}.txt": "x" for i in range(20)})
    got = rels(tmp_path)
    assert got == rels(tmp_path) and len(got) == 20
    assert [r.split("/")[0] for r in got] == sorted(r.split("/")[0] for r in got)


def test_ignore_patterns_unit():
    s = IgnoreSet(["/root_only.txt", "docs/*.md", "**/tmp", "# c", "", "*.py[co]"])
    assert s.match("root_only.txt", False) is True
    assert s.match("sub/root_only.txt", False) is None
    assert s.match("docs/a.md", False) is True
    assert s.match("docs/x/a.md", False) is None
    assert s.match("a/b/tmp", True) is True
    assert s.match("m.pyc", False) is True


def test_globset_floating():
    g = GlobSet(["Dockerfile*", ".github/workflows/*.yml", "**/*.tf"])
    assert g.match("a/b/Dockerfile.dev") and g.match("x/.github/workflows/ci.yml")
    assert g.match("main.tf") and g.match("m/n/main.tf")
    assert not g.match("readme.md")
    assert glob_to_regex("*.py").match("deep/er/a.py")


def test_large_tree_walk(tree, tmp_path):
    tree({f"d{i % 50}/f{i}.txt": "x" for i in range(2000)})
    assert len(rels(tmp_path)) == 2000
