"""Skor testleri (OZ-012)."""
from kalkan.models import Finding
from kalkan.score import compute_score, grade_for


def F(sev, file="a.py", cat="secrets", rid="X-1", m="m"):
    return Finding(rule_id=rid, title="t", severity=sev, category=cat, file=file, line=1, match=m)


def test_empty_is_100_A():
    s = compute_score([])
    assert (s.score, s.grade, s.total_weight) == (100, "A", 0)


def test_weights_and_formula():
    s = compute_score([F("critical"), F("high"), F("medium"), F("low"), F("info")])
    assert s.total_weight == 40
    assert s.score == 45 and s.grade == "D"


def test_info_only_is_100():
    assert compute_score([F("info")]).score == 100


def test_monotonic_decay():
    scores = [compute_score([F("high", m=str(i)) for i in range(n)]).score for n in range(0, 12)]
    assert scores == sorted(scores, reverse=True) and scores[-1] >= 0


def test_grade_boundaries():
    assert [grade_for(x) for x in (100, 90, 89, 75, 74, 60, 59, 40, 39, 0)] == list("AABBCCDDFF")


def test_deterministic_and_order_independent():
    fs = [F("high", "a.py", "iac"), F("low", "b.py", "deps"), F("critical", "a.py", "iac")]
    assert compute_score(fs).to_dict() == compute_score(list(reversed(fs))).to_dict()


def test_categories_and_risky_files():
    fs = [F("critical", "a.py", "iac"), F("low", "b.py", "deps"), F("low", "b.py", "deps")]
    s = compute_score(fs)
    assert s.by_category == {"deps": {"count": 2, "weight": 2}, "iac": {"count": 1, "weight": 25}}
    assert s.risky_files[0]["file"] == "a.py" and s.risky_files[0]["max_severity"] == "critical"
    assert s.by_severity["low"] == 2


def test_top_10_limit():
    s = compute_score([F("low", f"f{i}.py") for i in range(25)])
    assert len(s.risky_files) == 10
