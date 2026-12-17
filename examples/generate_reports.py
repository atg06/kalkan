"""examples/vulnerable-app taramasindan ornek raporlari (deterministik) uretir.

Kullanim: python examples/generate_reports.py   (proje kokunden)
Cikti: examples/reports/{report.html,report.sarif,report.md,sbom.json}
"""
import json
import os
import tempfile
from pathlib import Path

os.environ["SOURCE_DATE_EPOCH"] = "1767225600"  # 2026-01-01T00:00:00Z

from kalkan import __version__  # noqa: E402
from kalkan.deps.sbom import build_sbom, collect_packages  # noqa: E402
from kalkan.engine.loader import load_rules  # noqa: E402
from kalkan.engine.scanner import scan_path  # noqa: E402
from kalkan.materialize import materialize_tree  # noqa: E402
from kalkan.reporters import ReportOptions, get_reporter  # noqa: E402
from kalkan.deps import db as advdb  # noqa: E402

HERE = Path(__file__).resolve().parent
SRC = HERE / "vulnerable-app"  # stored with broken-up token values; materialised below
OUT = HERE / "reports"


def main() -> None:
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        _run(materialize_tree(SRC, Path(tmp) / "vulnerable-app"))


def _run(APP: Path) -> None:
    result = scan_path(str(APP), load_rules())
    result.root = "examples/vulnerable-app"  # mutlak yol sizmasin
    result.stats.duration = 0.0
    opts = ReportOptions(color=False, tool_version=__version__, root=result.root)
    for fmt, name in (("html", "report.html"), ("sarif", "report.sarif"), ("markdown", "report.md")):
        (OUT / name).write_text(get_reporter(fmt)(result, opts), encoding="utf-8")
    bom = build_sbom(collect_packages(str(APP)), project_name="vulnerable-app", db=advdb.get_db())
    (OUT / "sbom.json").write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(result.findings)} bulgu; raporlar: {OUT}")


if __name__ == "__main__":
    main()
