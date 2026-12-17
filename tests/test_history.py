"""v0.2: scan history (track / history / diff / serve)."""
import json
import sqlite3
import threading
import urllib.error
import urllib.request

import pytest
from click.testing import CliRunner

from kalkan import history as hist
from kalkan.cli import main
from kalkan.engine.loader import load_rules
from kalkan.engine.scanner import scan_path

DJ = "INSTALLED_APPS = []\nDEBUG = True\n"


def run(*args, code=0):
    r = CliRunner().invoke(main, list(args), catch_exceptions=False)
    assert r.exit_code == code, r.output
    return r


@pytest.fixture
def proj(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "settings.py").write_text(DJ)
    return root


def test_track_records_scan_and_never_stores_secrets(proj, tmp_path):
    (proj / "k.py").write_text('KEY = "AKIA' 'IOSFODNN7EXAMPLE"\n')
    db = tmp_path / "h.db"
    r = run("track", str(proj), "--db", str(db), "--label", "v1")
    assert "tarama #1 kaydedildi" in r.output
    raw = db.read_bytes()
    assert b"AKIA" b"IOSFODNN7EXAMPLE" not in raw
    con = hist.connect(str(db), create=False)
    row = con.execute("SELECT * FROM scans").fetchone()
    assert row["label"] == "v1" and row["total"] >= 1
    cols = [c[1] for c in con.execute("PRAGMA table_info(findings)")]
    assert "snippet" not in cols and "match" not in cols


def test_track_twice_reports_new_and_fixed(proj, tmp_path):
    db = str(tmp_path / "h.db")
    run("track", str(proj), "--db", db)
    (proj / "settings.py").write_text("INSTALLED_APPS = []\nDEBUG = False\n")
    (proj / "sshd_config").write_text("PermitRootLogin yes\n")
    r = run("track", str(proj), "--db", db)
    assert "1 yeni" in r.output and "2 duzelen" in r.output


def test_diff_lists_changes_and_fail_on_new(proj, tmp_path):
    db = str(tmp_path / "h.db")
    run("track", str(proj), "--db", db)
    (proj / "sshd_config").write_text("PermitRootLogin yes\n")
    run("track", str(proj), "--db", db)
    r = run("diff", "--db", db, "--fail-on-new", code=1)
    assert "CFG-SSH-001" in r.output and r.output.startswith("#1 -> #2")
    data = json.loads(run("diff", "--db", db, "-f", "json", "--from", "1", "--to", "2", "--fail-on-new", code=1).output)
    assert data["from"] == 1 and data["to"] == 2 and data["new"][0]["rule_id"] == "CFG-SSH-001"
    assert run("diff", "--db", db, "--from", "2", "--to", "2").exit_code == 0


def test_diff_errors(tmp_path, proj):
    db = str(tmp_path / "h.db")
    run("diff", "--db", db, code=2)  # no database
    run("track", str(proj), "--db", db)
    run("diff", "--db", db, code=2)  # only one scan
    run("diff", "--db", db, "--from", "1", "--to", "99", code=2)


def test_history_table_and_json(proj, tmp_path):
    db = str(tmp_path / "h.db")
    run("track", str(proj), "--db", db, "--label", "alpha")
    assert "alpha" in run("history", "--db", db).output
    assert json.loads(run("history", "--db", db, "-f", "json").output)[0]["label"] == "alpha"


def test_default_db_location_is_excluded_from_scans(proj, monkeypatch):
    monkeypatch.chdir(proj)
    run("track", str(proj))
    assert (proj / ".kalkan" / "history.db").is_file()
    res = scan_path(str(proj), load_rules((), builtin=True))
    assert not any(".kalkan" in f.file for f in res.findings) and res.stats.files_scanned == 1


def test_corrupt_db_is_reported(tmp_path):
    p = tmp_path / "bad.db"
    p.write_bytes(b"this is not sqlite" * 50)
    with pytest.raises(hist.HistoryError):
        hist.connect(str(p))


def test_sql_is_parameterised(tmp_path, proj):
    db = str(tmp_path / "h.db")
    run("track", str(proj), "--db", db, "--label", "x'); DROP TABLE scans;--")
    con = sqlite3.connect(db)
    assert con.execute("SELECT count(*) FROM scans").fetchone()[0] == 1


# -- dashboard ---------------------------------------------------------------------------------
@pytest.fixture
def server(proj, tmp_path):
    db = str(tmp_path / "h.db")
    run("track", str(proj), "--db", db, "--label", "<script>alert(1)</script>")
    run("track", str(proj), "--db", db)
    srv = hist.make_server(db, "127.0.0.1", 0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def get(srv, path, headers=None):
    req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}{path}", headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), dict(e.headers)


def test_dashboard_renders_trend_and_escapes_labels(server):
    code, body, hdrs = get(server, "/")
    assert code == 200 and "<polyline" in body and "KALKAN" in body
    assert "<script>alert(1)" not in body and "&lt;script&gt;" in body
    assert "default-src 'none'" in hdrs["Content-Security-Policy"] and hdrs["X-Content-Type-Options"] == "nosniff"


def test_api_endpoints(server):
    assert len(json.loads(get(server, "/api/scans")[1])) == 2
    d = json.loads(get(server, "/api/diff")[1])
    assert d["from"] == 1 and d["to"] == 2
    assert get(server, "/api/diff?from=abc")[0] == 400
    assert get(server, "/api/diff?from=1;DROP")[0] == 400
    assert get(server, "/nope")[0] == 404


def test_server_is_read_only_and_rejects_foreign_host(server):
    req = urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}/", data=b"x", method="POST")
    with pytest.raises(urllib.error.HTTPError) as ei:
        urllib.request.urlopen(req, timeout=5)
    assert ei.value.code == 405
    assert get(server, "/", {"Host": "evil.example"})[0] == 403


def test_server_refuses_non_loopback_bind(tmp_path, proj):
    db = str(tmp_path / "h.db")
    run("track", str(proj), "--db", db)
    with pytest.raises(hist.HistoryError):
        hist.make_server(db, "0.0.0.0", 0)
    srv = hist.make_server(db, "0.0.0.0", 0, allow_remote=True)
    srv.server_close()


def test_serve_without_db_fails_cleanly(tmp_path):
    run("serve", "--db", str(tmp_path / "none.db"), "--port", "0", code=2)


def test_trend_svg_handles_empty_and_single():
    assert "<svg" in hist.trend_svg([])
    assert "<circle" in hist.trend_svg([{"id": 1, "total": 3}])
