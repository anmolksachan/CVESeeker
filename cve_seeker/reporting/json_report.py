"""Structured JSON report builder.

Produces a single, comprehensive, machine-readable report that is also the
canonical snapshot consumed by the HTML/CSV reporters and by historical
comparison.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from .. import __version__
from ..core.models import Asset, Vulnerability
from ..utils.helpers import utc_now_iso


def build_report(
    *,
    project: str,
    assets: List[Asset],
    vulns: Dict[str, Vulnerability],
    ports_by_ip: Dict[str, List[int]],
    asset_stats: Dict[str, int],
    skipped_inputs: List[str],
    provider_status: Dict[str, str],
) -> Dict[str, Any]:
    severity_counts = _counter(v.severity for v in vulns.values())
    priority_counts = _counter(v.priority for v in vulns.values())

    report: Dict[str, Any] = {
        "meta": {
            "tool": "CVESeeker",
            "version": __version__,
            "project": project,
            "generated_at": utc_now_iso(),
            "mode": "passive-intelligence-only",
            "disclaimer": (
                "All ports and CVE associations are provider-reported observations, "
                "not active-scan results or confirmed vulnerabilities. POC references "
                "are catalogued metadata only and were never downloaded or executed."
            ),
        },
        "summary": {
            "assets": asset_stats.get("assets", 0),
            "domains": asset_stats.get("domains", 0),
            "unique_ips": asset_stats.get("unique_ips", 0),
            "provider_reported_ports": sum(len(p) for p in ports_by_ip.values()),
            "total_cves": len(vulns),
            "critical": priority_counts.get("Critical", 0),
            "high": priority_counts.get("High", 0),
            "medium": priority_counts.get("Medium", 0),
            "low": priority_counts.get("Low", 0),
            "informational": priority_counts.get("Informational", 0),
            "needs_verification": priority_counts.get("Needs verification", 0),
            "kev_findings": sum(1 for v in vulns.values() if v.kev),
            "public_poc_references": sum(len(v.pocs) for v in vulns.values()),
            "severity_counts": severity_counts,
        },
        "assets": [a.to_dict() for a in assets],
        "ports": {ip: sorted(ports) for ip, ports in ports_by_ip.items()},
        "cves": {cve: v.to_dict() for cve, v in _sorted_vulns(vulns)},
        "skipped_inputs": skipped_inputs,
        "provider_status": provider_status,
    }
    return report


def _sorted_vulns(vulns: Dict[str, Vulnerability]):
    return sorted(vulns.items(), key=lambda kv: kv[1].priority_score, reverse=True)


def _counter(values) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


def write_json(report: Dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
