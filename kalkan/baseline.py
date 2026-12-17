"""OZ-010: baseline dosyasi (yaz/oku/uygula). Sirlar saklanmaz: yalnizca parmak izi + konum."""
from __future__ import annotations

import datetime as _dt
import json
from typing import Iterable

from kalkan.models import Finding, ScanResult

BASELINE_VERSION = 1
DEFAULT_NAME = ".kalkan-baseline.json"


class BaselineHatasi(Exception):
    pass


def build_baseline(findings: Iterable[Finding], now: _dt.datetime | None = None) -> dict:
    ts = (now or _dt.datetime.now(_dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    items = [
        {"fingerprint": f.fingerprint, "rule_id": f.rule_id, "file": f.file, "line": f.line, "recorded_at": ts}
        for f in sorted(findings, key=lambda f: f.sort_key)
    ]
    return {"version": BASELINE_VERSION, "tool": "kalkan", "created": ts, "findings": items}


def write_baseline(path: str, findings: Iterable[Finding]) -> int:
    doc = build_baseline(findings)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    return len(doc["findings"])


def load_baseline(path: str) -> set[str]:
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except OSError as e:
        raise BaselineHatasi(f"{path}: okunamadi: {e}") from None
    except json.JSONDecodeError as e:
        raise BaselineHatasi(f"{path}: gecersiz JSON: {e}") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        raise BaselineHatasi(f"{path}: gecerli bir baseline degil ('findings' listesi yok)")
    fps: set[str] = set()
    for i, it in enumerate(doc["findings"]):
        fp = it.get("fingerprint") if isinstance(it, dict) else None
        if not isinstance(fp, str) or not fp:
            raise BaselineHatasi(f"{path}: findings[{i}].fingerprint eksik")
        fps.add(fp)
    return fps


def apply_baseline(result: ScanResult, fingerprints: set[str]) -> int:
    """Baseline'daki parmak izlerini sonuctan cikarir; bastirilan sayiyi stats'a yazar."""
    kept = [f for f in result.findings if f.fingerprint not in fingerprints]
    n = len(result.findings) - len(kept)
    result.findings = kept
    result.stats.baseline_suppressed += n
    return n
