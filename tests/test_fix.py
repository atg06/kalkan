"""v0.2: auto-fix (diff by default, --apply writes) and its path-safety guarantees."""
import os
import shutil
import sys

import pytest
from click.testing import CliRunner

from kalkan.cli import main
from kalkan.engine.loader import load_rules
from kalkan.engine.scanner import scan_path, scan_text
from kalkan.fixes import (UnsafePathError, apply_fixes, fix_text, fixable_rule_ids, plan_fixes,
                          resolve_inside)

EXAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples", "vulnerable-app")


@pytest.fixture(scope="module")
def rules():
    return load_rules((), builtin=True)


DJ = "INSTALLED_APPS = []\nDEBUG = True\n"
DJF = "INSTALLED_APPS = []\nDEBUG = False\n"


def run(*args):
    return CliRunner().invoke(main, list(args), catch_exceptions=False)


# one trigger per fixer: (relpath, text, rule id)
CASES = [
    ("settings.py", DJ, "CFG-DJG-001"),
    ("app.py", "app.run(debug=True)\n", "CFG-FLK-001"),
    ("nginx.conf", "server {\n  server_tokens on;\n}\n", "CFG-NGX-001"),
    ("nginx.conf", "server {\n  autoindex on;\n}\n", "CFG-NGX-003"),
    ("php.ini", "display_errors = On\n", "CFG-PHP-001"),
    ("php.ini", "expose_php = On\n", "CFG-PHP-002"),
    ("httpd.conf", "ServerSignature On\n", "CFG-APA-001"),
    ("sshd_config", "PermitRootLogin yes\n", "CFG-SSH-001"),
    ("sshd_config", "PasswordAuthentication yes\n", "CFG-SSH-002"),
    ("sshd_config", "PermitEmptyPasswords yes\n", "CFG-SSH-003"),
    ("sshd_config", "Protocol 1\n", "CFG-SSH-004"),
    ("sshd_config", "X11Forwarding yes\n", "CFG-SSH-005"),
    ("redis.conf", "bind 0.0.0.0\n", "CFG-RDS-002"),
    ("docker-compose.yml", "services:\n  a:\n    image: x:1\n    privileged: true\n", "IAC-COMPOSE-001"),
    ("main.tf", 'resource "aws_db_instance" "d" {\n  storage_encrypted = false\n}\n', "IAC-TF-007"),
    ("main.tf", 'resource "aws_db_instance" "d" {\n  publicly_accessible = true\n}\n', "IAC-TF-006"),
    (".github/workflows/ci.yml",
     "on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
     "IAC-GHA-004"),
]


@pytest.mark.parametrize("rel,text,rid", CASES, ids=[c[2] for c in CASES])
def test_each_fixer_removes_its_finding(rules, rel, text, rid):
    assert rid in {f.rule_id for f in scan_text(text, rel, rules)}, "fixture must trigger the rule"
    ff = fix_text(rel, text, rules)
    assert ff.changed, ff.skipped
    assert rid in {a.rule_id for a in ff.applied}
    assert rid not in {f.rule_id for f in scan_text(ff.fixed, rel, rules)}


def test_k8s_fixers(rules):
    text = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n  namespace: prod\nspec:\n  hostNetwork: true\n"
            "  hostPID: true\n  containers:\n    - name: c\n      image: x:1\n      securityContext:\n"
            "        privileged: true\n        allowPrivilegeEscalation: true\n")
    ff = fix_text("pod.yaml", text, rules)
    ids = {a.rule_id for a in ff.applied}
    assert {"IAC-K8S-001", "IAC-K8S-002", "IAC-K8S-004", "IAC-K8S-005"} <= ids
    left = {f.rule_id for f in scan_text(ff.fixed, "pod.yaml", rules)}
    assert not left & {"IAC-K8S-001", "IAC-K8S-002", "IAC-K8S-004", "IAC-K8S-005"}


def test_every_fixable_rule_is_a_real_rule(rules):
    ids = {r.id for r in rules}
    assert set(fixable_rule_ids()) <= ids


def test_crlf_and_bom_preserved(rules, tmp_path):
    p = tmp_path / "settings.py"
    p.write_bytes(b"\xef\xbb\xbfINSTALLED_APPS = []\r\nDEBUG = True\r\nX = 1\r\n")
    rep = plan_fixes(str(tmp_path), rules)
    apply_fixes(str(tmp_path), rep)
    assert p.read_bytes() == b"\xef\xbb\xbfINSTALLED_APPS = []\r\nDEBUG = False\r\nX = 1\r\n"


def test_gha_fix_keeps_indent_and_crlf(rules):
    ff = fix_text(".github/workflows/a.yml", "on: push\r\npermissions: write-all\r\njobs: {}\r\n", rules)
    assert ff.fixed == "on: push\r\npermissions:\r\n  contents: read\r\njobs: {}\r\n"


def test_unfixable_findings_left_alone(rules):
    text = "FROM python:latest\n"
    ff = fix_text("Dockerfile", text, rules)
    assert not ff.changed and ff.fixed == text


def test_suppressed_findings_not_fixed(rules):
    text = "INSTALLED_APPS = []\nDEBUG = True  # kalkan:ignore CFG-DJG-001\n"
    assert not fix_text("settings.py", text, rules).changed


def test_only_filter(rules):
    text = "PermitRootLogin yes\nX11Forwarding yes\n"
    ff = fix_text("sshd_config", text, rules, only=["CFG-SSH-005"])
    assert "PermitRootLogin yes" in ff.fixed and "X11Forwarding no" in ff.fixed


def test_fix_is_idempotent(rules):
    ff = fix_text("settings.py", DJ, rules)
    again = fix_text("settings.py", ff.fixed, rules)
    assert not again.changed


def test_verification_failure_leaves_file_untouched(rules, monkeypatch):
    import kalkan.fixes as fx

    monkeypatch.setitem(fx._COMPILED, "CFG-DJG-001", (fx.re.compile(r"DEBUG = True"), "DEBUG = True  "))
    ff = fix_text("settings.py", DJ, rules)
    assert not ff.changed and ff.skipped


# -- CLI -------------------------------------------------------------------------------------
def test_cli_dry_run_never_writes(tmp_path):
    p = tmp_path / "settings.py"
    p.write_text(DJ)
    r = run("fix", str(tmp_path))
    assert r.exit_code == 0
    assert "-DEBUG = True" in r.output and "+DEBUG = False" in r.output
    assert p.read_text() == DJ


def test_cli_apply_writes_and_rescan_is_clean(tmp_path):
    p = tmp_path / "settings.py"
    p.write_text(DJ)
    assert run("fix", str(tmp_path), "--apply").exit_code == 0
    assert p.read_text() == DJF
    assert "CFG-DJG-001" not in {f.rule_id for f in scan_path(str(tmp_path), load_rules((), builtin=True)).findings}


def test_cli_fix_single_file(tmp_path):
    p = tmp_path / "settings.py"
    p.write_text(DJ)
    assert run("fix", str(p), "--apply").exit_code == 0
    assert p.read_text() == DJF


def test_cli_list_and_unknown_rule(tmp_path):
    assert "CFG-DJG-001" in run("fix", str(tmp_path), "--list").output
    assert run("fix", str(tmp_path), "--rule", "NOPE-001").exit_code == 2


def test_example_app_fixed_end_to_end(tmp_path, rules):
    dst = tmp_path / "app"
    shutil.copytree(EXAMPLE, dst)
    before = scan_path(str(dst), rules, include_fixtures=False)
    assert run("fix", str(dst), "--apply").exit_code == 0
    after = scan_path(str(dst), rules)
    assert len(after.findings) < len(before.findings)
    left = {f.rule_id for f in after.findings} & set(fixable_rule_ids())
    assert not left, left


# -- path safety (security pass) -----------------------------------------------------------
@pytest.mark.parametrize("bad", ["../x.py", "a/../../x.py", "/etc/passwd", "", "a\x00b"])
def test_resolve_inside_rejects_escapes(tmp_path, bad):
    (tmp_path / "x.py").write_text("x")
    with pytest.raises(UnsafePathError):
        resolve_inside(str(tmp_path / "sub"), bad)


def test_resolve_inside_rejects_directory_and_root(tmp_path):
    (tmp_path / "d").mkdir()
    with pytest.raises(UnsafePathError):
        resolve_inside(str(tmp_path), "d")
    with pytest.raises(UnsafePathError):
        resolve_inside(str(tmp_path), ".")


def test_resolve_inside_rejects_symlink(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text(DJ)
    root = tmp_path / "root"
    root.mkdir()
    link = root / "settings.py"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(UnsafePathError):
        resolve_inside(str(root), "settings.py")
    # and the CLI must not rewrite the target of the link
    run("fix", str(root), "--apply")
    assert outside.read_text() == DJ


def test_apply_refuses_forged_report_paths(tmp_path, rules):
    from kalkan.fixes import FileFix, FixReport

    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    root = tmp_path / "root"
    root.mkdir()
    rep = FixReport(files=[FileFix("../victim.txt", "keep", "pwned", sha256="0" * 64)])
    apply_fixes(str(root), rep)
    assert victim.read_text() == "keep" and rep.errors and not rep.written


def test_apply_refuses_when_file_changed_since_scan(tmp_path, rules):
    p = tmp_path / "settings.py"
    p.write_text(DJ)
    rep = plan_fixes(str(tmp_path), rules)
    p.write_text(DJ + "# edited meanwhile\n")
    apply_fixes(str(tmp_path), rep)
    assert "edited meanwhile" in p.read_text() and "True" in p.read_text() and rep.errors


def test_non_utf8_file_skipped_not_corrupted(tmp_path, rules):
    p = tmp_path / "settings.py"
    data = b"# \xff\xfe broken\nINSTALLED_APPS = []\nDEBUG = True\n"
    p.write_bytes(data)
    rep = plan_fixes(str(tmp_path), rules)
    apply_fixes(str(tmp_path), rep)
    assert p.read_bytes() == data


def test_no_shell_or_eval_in_fix_module():
    import kalkan.fixes as fx

    src = open(fx.__file__, encoding="utf-8").read()
    for bad in ("subprocess", "os.system", "eval(", "exec(", "shell=True"):
        assert bad not in src


def test_file_mode_preserved(tmp_path, rules):
    if sys.platform == "win32":
        pytest.skip("posix modes only")
    p = tmp_path / "settings.py"
    p.write_text(DJ)
    p.chmod(0o640)
    apply_fixes(str(tmp_path), plan_fixes(str(tmp_path), rules))
    assert (p.stat().st_mode & 0o777) == 0o640
