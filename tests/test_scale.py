"""OZ-001: 10k dosyalik sahte agacta tarama calisir."""
import time

from kalkan.engine.loader import load_rules
from kalkan.engine.scanner import scan_path


def test_ten_thousand_files(tmp_path):
    for i in range(10_000):
        d = tmp_path / f"p{i % 100}"
        d.mkdir(exist_ok=True)
        (d / f"f{i}.py").write_text("DEBUG = True\n" if i % 1000 == 0 else "x = 1\n")
    t = time.perf_counter()
    res = scan_path(str(tmp_path), load_rules(), jobs=4)
    assert res.stats.files_scanned == 10_000
    assert len([f for f in res.findings if f.rule_id == "DEMO-DEBUG-001"]) == 10
    assert time.perf_counter() - t < 60
