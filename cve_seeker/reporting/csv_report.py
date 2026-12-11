"""CSV report builder with formula-injection protection.

Every field is passed through ``sanitize_csv_field`` so a value beginning with
``=``, ``+``, ``-`` or ``@`` cannot execute as a spreadsheet formula.
"""
from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Dict

from ..utils.helpers import sanitize_csv_field

_COLUMNS = [
    "cve", "priority", "priority_score", "severity", "cvss_score", "cvss_version",
    "epss_score", "epss_percentile", "kev", "confidence", "verification",
    "assets", "poc_count", "poc_urls", "products", "cwe", "sources",
]


def write_csv(report: Dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(_COLUMNS)
        for cve, v in report.get("cves", {}).items():
            poc_urls = [p.get("url", "") for p in v.get("pocs", [])]
            row = [
                cve,
                v.get("priority", ""),
                v.get("priority_score", ""),
                v.get("severity", ""),
                v.get("cvss_score", ""),
                v.get("cvss_version", ""),
                v.get("epss_score", ""),
                v.get("epss_percentile", ""),
                "yes" if v.get("kev") else "no",
                v.get("confidence", ""),
                v.get("verification", ""),
                "; ".join(v.get("assets", [])),
                len(poc_urls),
                "; ".join(poc_urls),
                "; ".join(v.get("products", [])),
                "; ".join(v.get("cwe", [])),
                "; ".join(v.get("sources", [])),
            ]
            writer.writerow([sanitize_csv_field(c) for c in row])
    return path
