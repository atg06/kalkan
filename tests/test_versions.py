"""OZ-006: surum karsilastirma ve OSV aralik degerlendirmesi."""
import pytest

from kalkan.deps.versions import (InvalidVersion, compare, compare_go, compare_pep440, compare_semver,
                                  eval_osv_range, is_affected, sort_versions)

SEMVER = [
    ("1.0.0", "2.0.0", -1), ("1.2.3", "1.2.3", 0), ("1.10.0", "1.9.0", 1), ("1.0.0-alpha", "1.0.0", -1),
    ("1.0.0-alpha", "1.0.0-alpha.1", -1), ("1.0.0-alpha.1", "1.0.0-alpha.beta", -1),
    ("1.0.0-alpha.beta", "1.0.0-beta", -1), ("1.0.0-beta.2", "1.0.0-beta.11", -1),
    ("1.0.0-beta.11", "1.0.0-rc.1", -1), ("1.0.0-rc.1", "1.0.0", -1), ("1.0.0+build1", "1.0.0+build2", 0),
    ("v1.2.0", "1.2.0", 0), ("1.0", "1.0.0", 0), ("2", "1.99.99", 1), ("0.0.1", "0.0.2", -1),
]
PEP = [
    ("1.0", "1.0.0", 0), ("1.0a1", "1.0", -1), ("1.0a1", "1.0b1", -1), ("1.0b2", "1.0rc1", -1),
    ("1.0rc1", "1.0", -1), ("1.0", "1.0.post1", -1), ("1.0.dev1", "1.0a1", -1), ("1.0.post1.dev1", "1.0.post1", -1),
    ("1!0.5", "9.9", 1), ("1.0+local", "1.0", 1), ("1.0-1", "1.0.post1", 0), ("1.0alpha1", "1.0a1", 0),
    ("2.0.0", "10.0.0", -1), ("1.0.0c1", "1.0.0rc1", 0), ("1.1", "1.0.9", 1),
]
GO = [
    ("v1.2.3", "v1.2.4", -1), ("v2.0.0+incompatible", "v1.9.9", 1), ("v1.0.0", "v1.0.0+incompatible", 0),
    ("v0.0.0-20210101000000-abcdef123456", "v0.0.1", -1), ("v1.0.0-rc1", "v1.0.0", -1),
]


@pytest.mark.parametrize("a,b,exp", SEMVER)
def test_semver(a, b, exp):
    assert compare_semver(a, b) == exp
    assert compare_semver(b, a) == -exp


@pytest.mark.parametrize("a,b,exp", PEP)
def test_pep440(a, b, exp):
    assert compare_pep440(a, b) == exp
    assert compare_pep440(b, a) == -exp


@pytest.mark.parametrize("a,b,exp", GO)
def test_go(a, b, exp):
    assert compare_go(a, b) == exp


def test_case_count():
    assert len(SEMVER) + len(PEP) + len(GO) >= 25


def test_ecosystem_dispatch_and_gems():
    assert compare("PyPI", "1.0rc1", "1.0") == -1
    assert compare("npm", "1.0.0-rc.1", "1.0.0") == -1
    assert compare("Go", "v1.0.0", "v1.0.1") == -1
    assert compare("RubyGems", "1.0.0.pre1", "1.0.0") == -1
    assert compare("RubyGems", "1.10", "1.9") == 1


def test_invalid():
    with pytest.raises(InvalidVersion):
        compare("PyPI", "not a version", "1.0")
    with pytest.raises(InvalidVersion):
        compare_semver("abc", "1.0.0")


def test_sort_versions():
    assert sort_versions("PyPI", ["1.0", "1.0rc1", "0.9", "1.0.post1"]) == ["0.9", "1.0rc1", "1.0", "1.0.post1"]


def _r(events, t="SEMVER"):
    return {"type": t, "events": events}


def test_osv_range_basic():
    r = _r([{"introduced": "0"}, {"fixed": "1.4.2"}])
    assert eval_osv_range(r, "npm", "1.4.1").affected
    assert not eval_osv_range(r, "npm", "1.4.2").affected
    assert eval_osv_range(r, "npm", "1.4.1").fixed == ["1.4.2"]


def test_osv_range_multi_and_last_affected():
    r = _r([{"introduced": "2.0.0"}, {"fixed": "2.3.1"}, {"introduced": "3.0.0"}, {"last_affected": "3.0.4"}])
    assert not eval_osv_range(r, "npm", "1.9.9").affected
    assert eval_osv_range(r, "npm", "2.0.0").affected
    assert not eval_osv_range(r, "npm", "2.3.1").affected
    assert not eval_osv_range(r, "npm", "2.9.0").affected
    assert eval_osv_range(r, "npm", "3.0.4").affected
    assert not eval_osv_range(r, "npm", "3.0.5").affected


def test_osv_ecosystem_range_uses_pep440():
    r = _r([{"introduced": "0"}, {"fixed": "1.0"}], "ECOSYSTEM")
    assert eval_osv_range(r, "PyPI", "1.0rc1").affected
    assert not eval_osv_range(r, "PyPI", "1.0.post1").affected


def test_osv_git_range_ignored_and_versions_list():
    assert not eval_osv_range(_r([{"introduced": "0"}], "GIT"), "npm", "1.0.0").affected
    assert is_affected({"versions": ["1.0.0"]}, "npm", "1.0.0").affected
    assert not is_affected({"ranges": [_r([{"introduced": "0"}, {"fixed": "1.0.0"}])]}, "npm", "garbage").affected
