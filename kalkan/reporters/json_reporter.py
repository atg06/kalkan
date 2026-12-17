"""JSON raporlayici (OZ-011)."""
from __future__ import annotations

import json

from kalkan.models import ScanResult
from kalkan.reporters import ReportOptions, register_reporter


@register_reporter("json")
def render(result: ScanResult, options: ReportOptions) -> str:
    doc = {"tool": {"name": "kalkan", "version": options.tool_version}, **result.to_dict()}
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"
