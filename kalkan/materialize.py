"""Fixture materialisation.

Test fixtures and the demo app contain fake but token-shaped values.  So that no tracked file
holds a complete provider-looking token, the repository stores them with the marker ``<~>``
spliced into the value (``AKI<~>A...``).  The marker is removed when fixtures are read:
``read_text`` / ``materialize_file`` for single files, ``materialize_tree`` for a directory.

Command line (writes a ready-to-scan copy of the demo app):
    python -m kalkan.materialize examples/vulnerable-app /tmp/demo
"""
from __future__ import annotations

import atexit
import shutil
import sys
import tempfile
from pathlib import Path

MARK = b"<~>"
_tmp: Path | None = None


def strip(data: bytes) -> bytes:
    return data.replace(MARK, b"")


def _scratch() -> Path:
    global _tmp
    if _tmp is None:
        _tmp = Path(tempfile.mkdtemp(prefix="kalkan-fx-"))
        atexit.register(shutil.rmtree, _tmp, True)
    return _tmp


def materialize_file(path: str | Path, rel: str) -> str:
    """Return ``path`` itself, or a marker-free temp copy (same relative name) if it has markers."""
    p = Path(path)
    data = p.read_bytes()
    if MARK not in data:
        return str(p)
    out = Path(tempfile.mkdtemp(dir=_scratch())) / rel
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(strip(data))
    return str(out)


def materialize_tree(src: str | Path, dst: str | Path) -> Path:
    src, dst = Path(src), Path(dst)
    for p in sorted(src.rglob("*")):
        t = dst / p.relative_to(src)
        if p.is_dir():
            t.mkdir(parents=True, exist_ok=True)
        else:
            t.parent.mkdir(parents=True, exist_ok=True)
            t.write_bytes(strip(p.read_bytes()))
    return dst


def main(argv: list[str] | None = None) -> int:
    a = sys.argv[1:] if argv is None else argv
    if len(a) != 2:
        print("usage: python -m kalkan.materialize <src-dir> <dst-dir>", file=sys.stderr)
        return 2
    materialize_tree(a[0], a[1])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
