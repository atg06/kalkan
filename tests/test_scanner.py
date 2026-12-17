"""OZ-001/OZ-002: tarayici, kalkan:ignore, python kind, paralellik testleri."""
import pytest

from kalkan.engine.context import Hit
from kalkan.engine.loader import load_rules, parse_rule
from kalkan.engine.scanner import scan_path
from kalkan.plugins import register_check
from tests.conftest import make_rule

KW = [{"type": "keyword", "words": ["BADTHING"]}]


def test_inline_ignore_same_line_and_previous_line(run):
    r = make_rule(KW)
    text = ("BADTHING 1  # kalkan:ignore\n"
            "# kalkan:ignore TST-RULE-001\nBADTHING 2\n"
            "BADTHING 3\n")
    f = run(r, text)
    assert [x.line for x in f] == [4]


def test_ignore_specific_other_rule_does_not_suppress(run):
    r = make_rule(KW)
    assert len(run(r, "BADTHING  # kalkan:ignore OTHER-RULE-9\n")) == 1
    assert run(r, "BADTHING  # kalkan:ignore OTHER-RULE-9, TST-RULE-001\n") == []


def test_ignore_does_not_reach_two_lines_below(run):
    r = make_rule(KW)
    assert len(run(r, "# kalkan:ignore\nx\nBADTHING\n")) == 1


def test_suppressed_count_in_stats(tree, tmp_path):
    tree({"a.txt": "BADTHING # kalkan:ignore\nBADTHING\n"})
    res = scan_path(str(tmp_path), [make_rule(KW)])
    assert len(res.findings) == 1 and res.stats.findings_suppressed == 1


def test_scan_path_stats_and_relative_paths(tree, tmp_path):
    tree({"a.txt": "BADTHING", "d/b.txt": "BADTHING\nBADTHING", "bin": b"\x00\x01", ".git/x": "BADTHING"})
    res = scan_path(str(tmp_path), [make_rule(KW)])
    assert [(f.file, f.line) for f in res.findings] == [("a.txt", 1), ("d/b.txt", 1), ("d/b.txt", 2)]
    assert res.stats.files_scanned == 2 and res.stats.files_skipped == 1
    assert res.stats.rules_loaded == 1 and res.stats.duration >= 0


def test_scope_filters_files(tree, tmp_path):
    tree({"a.py": "BADTHING", "b.txt": "BADTHING"})
    res = scan_path(str(tmp_path), [make_rule(KW, scope={"globs": ["*.py"]})])
    assert [f.file for f in res.findings] == ["a.py"]


def test_deterministic_sorting(tree, tmp_path):
    tree({f"d{i % 4}/f{i}.txt": "BADTHING\nBADTHING" for i in range(30)})
    rule = make_rule(KW)
    res = scan_path(str(tmp_path), [rule])
    keys = [(f.file, f.line, f.rule_id) for f in res.findings]
    assert keys == sorted(keys)


@pytest.mark.parametrize("executor", ["process", "thread"])
def test_parallel_equals_serial(tree, tmp_path, executor):
    tree({f"d{i % 7}/f{i}.py": f"x\nBADTHING {i}\nDEBUG = True\n" for i in range(150)})
    rules = [make_rule(KW)] + [r for r in load_rules() if r.id == "DEMO-DEBUG-001"]
    serial = scan_path(str(tmp_path), rules, jobs=1)
    par = scan_path(str(tmp_path), rules, jobs=4, executor=executor)
    assert [f.to_dict() for f in serial.findings] == [f.to_dict() for f in par.findings]
    assert len(serial.findings) == 300 and par.stats.files_scanned == 150


@register_check("test_only_check")
def _check(ctx, params):
    word = params.get("word", "boom")
    return [Hit(line=i + 1, match=word, message=f"{word} bulundu") for i, l in enumerate(ctx.lines) if word in l]


@register_check("test_only_check_ctx_only")
def _check_ctx(ctx):
    return [ctx.file_hit()]


def test_python_kind_rule(run):
    r = parse_rule({"id": "TST-PY-001", "category": "test", "kind": "python", "check": "test_only_check",
                    "params": {"word": "kaboom"}, "info": {"name": "n", "severity": "high"}}, "x.yaml")
    f = run(r, "a\nkaboom!\n")
    assert len(f) == 1 and f[0].line == 2 and f[0].description == "kaboom bulundu"


def test_python_kind_ctx_only_signature(run):
    r = parse_rule({"id": "TST-PY-002", "category": "test", "kind": "python", "check": "test_only_check_ctx_only",
                    "info": {"name": "n", "severity": "low"}}, "x.yaml")
    assert len(run(r, "x")) == 1


def test_register_check_duplicate_rejected():
    with pytest.raises(ValueError):
        register_check("test_only_check")(lambda ctx: [])


def test_broken_check_reported_not_fatal(tree, tmp_path):
    @register_check("test_only_crash")
    def crash(ctx):
        raise RuntimeError("patladi")
    r = parse_rule({"id": "TST-PY-003", "category": "test", "kind": "python", "check": "test_only_crash",
                    "info": {"name": "n", "severity": "low"}}, "x.yaml")
    tree({"a.txt": "x"})
    res = scan_path(str(tmp_path), [r, make_rule(KW)])
    assert res.findings == [] and "patladi" in res.stats.errors[0]


def test_trailing_ignore_on_code_line_does_not_leak_to_next_line(run):
    r = make_rule(KW)
    assert [x.line for x in run(r, "BADTHING a  # kalkan:ignore\nBADTHING b\n")] == [2]
