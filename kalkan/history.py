"""Scan history (v0.2): SQLite store, diff between scans, and a tiny local dashboard.

What is stored per finding: rule id, severity, file, line, title and the fingerprint (a SHA-256
hash). Never the snippet or the matched text, so a history file cannot leak a secret.
The dashboard only listens on loopback, serves GET only and escapes all output.
"""
from __future__ import annotations

import datetime as _dt
import html
import json
import os
import sqlite3
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from kalkan.models import ScanResult
from kalkan.score import compute_score

DEFAULT_DB = os.path.join(".kalkan", "history.db")
SCHEMA_VERSION = 1
LOOPBACK = ("127.0.0.1", "::1", "localhost")


class HistoryError(Exception):
    pass


_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, root TEXT NOT NULL, label TEXT NOT NULL DEFAULT '',
  files INTEGER NOT NULL, rules INTEGER NOT NULL, total INTEGER NOT NULL,
  critical INTEGER NOT NULL, high INTEGER NOT NULL, medium INTEGER NOT NULL, low INTEGER NOT NULL,
  info INTEGER NOT NULL, score INTEGER NOT NULL, grade TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings (
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL, rule_id TEXT NOT NULL, severity TEXT NOT NULL, file TEXT NOT NULL,
  line INTEGER NOT NULL, title TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
"""


def connect(db_path: str, create: bool = True) -> sqlite3.Connection:
    if not create and not os.path.isfile(db_path):
        raise HistoryError(f"gecmis veritabani yok: {db_path} (once `kalkan track` calistirin)")
    parent = os.path.dirname(os.path.abspath(db_path))
    if create:
        os.makedirs(parent, exist_ok=True)
    try:
        con = sqlite3.connect(db_path)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON")
        con.executescript(_SCHEMA)
        con.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('schema', ?)", (str(SCHEMA_VERSION),))
        con.commit()
    except sqlite3.DatabaseError as e:
        raise HistoryError(f"gecmis veritabani acilamadi: {e}") from e
    return con


def record_scan(con: sqlite3.Connection, result: ScanResult, *, label: str = "",
                now: _dt.datetime | None = None) -> int:
    ts = (now or _dt.datetime.now(_dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    sc = compute_score(result.findings)
    sev = sc.by_severity
    cur = con.execute(
        "INSERT INTO scans(ts, root, label, files, rules, total, critical, high, medium, low, info, score, grade) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts, result.root, label[:200], result.stats.files_scanned, result.stats.rules_loaded,
         len(result.findings), sev["critical"], sev["high"], sev["medium"], sev["low"], sev["info"],
         sc.score, sc.grade))
    sid = int(cur.lastrowid)
    con.executemany(
        "INSERT INTO findings(scan_id, fingerprint, rule_id, severity, file, line, title) VALUES (?,?,?,?,?,?,?)",
        [(sid, f.fingerprint, f.rule_id, f.severity.label, f.file, f.line, f.title) for f in result.findings])
    con.commit()
    return sid


def list_scans(con: sqlite3.Connection, limit: int = 500) -> list[dict]:
    rows = con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
    return [dict(r) for r in reversed(rows)]


def _scan_findings(con: sqlite3.Connection, scan_id: int) -> dict[tuple, dict]:
    if con.execute("SELECT 1 FROM scans WHERE id=?", (scan_id,)).fetchone() is None:
        raise HistoryError(f"tarama bulunamadi: #{scan_id}")
    out: dict[tuple, dict] = {}
    for r in con.execute("SELECT * FROM findings WHERE scan_id=?", (scan_id,)):
        out[(r["rule_id"], r["file"], r["fingerprint"])] = dict(r)
    return out


@dataclass
class ScanDiff:
    old_id: int
    new_id: int
    new: list[dict]
    fixed: list[dict]
    unchanged: int

    def to_dict(self) -> dict:
        return {"from": self.old_id, "to": self.new_id, "new": self.new, "fixed": self.fixed,
                "unchanged": self.unchanged}


def diff_scans(con: sqlite3.Connection, old_id: int | None = None, new_id: int | None = None) -> ScanDiff:
    """Compare two scans (default: the previous and the latest one)."""
    ids = [r["id"] for r in con.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 2")]
    if new_id is None:
        if not ids:
            raise HistoryError("gecmiste hic tarama yok")
        new_id = ids[0]
    if old_id is None:
        prev = [i for i in ids if i != new_id]
        if not prev:
            row = con.execute("SELECT id FROM scans WHERE id < ? ORDER BY id DESC LIMIT 1", (new_id,)).fetchone()
            if row is None:
                raise HistoryError("karsilastirmak icin en az iki tarama gerekli")
            prev = [row["id"]]
        old_id = prev[0]
    a, b = _scan_findings(con, old_id), _scan_findings(con, new_id)
    new = [b[k] for k in sorted(b.keys() - a.keys())]
    fixed = [a[k] for k in sorted(a.keys() - b.keys())]
    return ScanDiff(old_id, new_id, new, fixed, len(a.keys() & b.keys()))


# -- dashboard -------------------------------------------------------------------------------
_SEV_COLORS = {"critical": "#b00020", "high": "#e65100", "medium": "#f9a825", "low": "#1565c0", "info": "#607d8b"}


def trend_svg(scans: list[dict], width: int = 640, height: int = 180) -> str:
    """Inline SVG line chart of total findings per scan (no scripts, no external assets)."""
    if not scans:
        return f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}"></svg>'
    pad = 28
    vals = [int(s["total"]) for s in scans]
    top = max(max(vals), 1)
    n = len(vals)

    def xy(i: int, v: int) -> tuple[float, float]:
        x = pad + (width - 2 * pad) * (i / (n - 1) if n > 1 else 0.5)
        y = height - pad - (height - 2 * pad) * v / top
        return round(x, 1), round(y, 1)

    pts = [xy(i, v) for i, v in enumerate(vals)]
    poly = " ".join(f"{x},{y}" for x, y in pts)
    dots = "".join(f'<circle cx="{x}" cy="{y}" r="3" fill="#1565c0"><title>#{int(s["id"])}: {int(s["total"])}</title></circle>'
                   for (x, y), s in zip(pts, scans))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" role="img" '
            f'aria-label="Bulgu sayisi trendi"><rect width="100%" height="100%" fill="#fff" stroke="#ccc"/>'
            f'<polyline fill="none" stroke="#1565c0" stroke-width="2" points="{poly}"/>{dots}'
            f'<text x="{pad}" y="14" font-size="11" fill="#555">en yuksek: {top}</text></svg>')


def render_dashboard(scans: list[dict]) -> str:
    e = html.escape
    rows = []
    for s in reversed(scans):
        rows.append(
            "<tr>" + "".join(f"<td>{e(str(s[k]))}</td>" for k in ("id", "ts", "label", "total", "critical", "high",
                                                                   "medium", "low", "score", "grade")) + "</tr>")
    last = scans[-1] if scans else None
    summary = (f"<p>Son tarama: #{int(last['id'])} - skor {int(last['score'])}/100 ({e(str(last['grade']))}), "
               f"{int(last['total'])} bulgu.</p>") if last else "<p>Henuz kayitli tarama yok. <code>kalkan track</code> calistirin.</p>"
    return (
        "<!doctype html><html lang=\"tr\"><head><meta charset=\"utf-8\"><title>KALKAN gecmis</title>"
        "<style>body{font:14px system-ui,sans-serif;margin:2rem;color:#222}table{border-collapse:collapse}"
        "td,th{border:1px solid #ccc;padding:.3rem .6rem;text-align:left}th{background:#f3f3f3}</style></head><body>"
        f"<h1>KALKAN tarama gecmisi</h1>{summary}<h2>Trend</h2>{trend_svg(scans)}<h2>Taramalar</h2>"
        "<table><tr><th>#</th><th>Zaman</th><th>Etiket</th><th>Toplam</th><th>Kritik</th><th>Yuksek</th>"
        "<th>Orta</th><th>Dusuk</th><th>Skor</th><th>Not</th></tr>" + "".join(rows) + "</table></body></html>")


def _host_ok(header: str | None, port: int) -> bool:
    """DNS-rebinding guard: only accept Host headers naming loopback."""
    if not header:
        return False
    host = header.strip().lower()
    if host.startswith("["):
        name = host[1:].split("]")[0]
    else:
        name = host.rsplit(":", 1)[0] if ":" in host else host
    return name in LOOPBACK


def make_server(db_path: str, host: str = "127.0.0.1", port: int = 8765,
                allow_remote: bool = False) -> ThreadingHTTPServer:
    if host not in LOOPBACK and not allow_remote:
        raise HistoryError(f"yalnizca yerel adres kullanilabilir ({', '.join(LOOPBACK)}); "
                           f"disari acmak icin --allow-remote verin")
    connect(db_path, create=False).close()
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        server_version = "kalkan-panel"

        def log_message(self, *a):  # keep the console quiet
            pass

        def _send(self, code: int, body: str, ctype: str) -> None:
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            if not allow_remote and not _host_ok(self.headers.get("Host"), self.server.server_address[1]):
                return self._send(403, "forbidden", "text/plain")
            url = urlparse(self.path)
            try:
                with lock:
                    con = connect(db_path, create=False)
                    try:
                        if url.path == "/":
                            return self._send(200, render_dashboard(list_scans(con)), "text/html")
                        if url.path == "/api/scans":
                            return self._send(200, json.dumps(list_scans(con)), "application/json")
                        if url.path == "/api/diff":
                            q = parse_qs(url.query)
                            old = int(q["from"][0]) if "from" in q else None
                            new = int(q["to"][0]) if "to" in q else None
                            return self._send(200, json.dumps(diff_scans(con, old, new).to_dict()),
                                              "application/json")
                    finally:
                        con.close()
            except (ValueError, HistoryError) as ex:
                return self._send(400, json.dumps({"error": str(ex)}), "application/json")
            return self._send(404, "not found", "text/plain")

        def _deny(self):
            self._send(405, "method not allowed", "text/plain")

        do_POST = do_PUT = do_DELETE = do_PATCH = _deny  # noqa: N815

    return ThreadingHTTPServer((host, port), Handler)
