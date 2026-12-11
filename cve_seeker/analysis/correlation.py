"""Correlate assets, CVEs and POC references into finished Vulnerability records.

Takes the raw Shodan observations (IP -> vulns), the enriched CVE map, and the
discovered POC references, and stitches them together, attaching asset
associations, POCs, confidence and prioritisation.
"""
from __future__ import annotations

from typing import Dict, List

from ..core.models import PocReference, Vulnerability
from . import confidence, prioritization


def correlate(
    ip_to_cves: Dict[str, List[str]],
    enriched: Dict[str, Vulnerability],
    pocs: Dict[str, List[PocReference]],
    ip_to_domains: Dict[str, List[str]] | None = None,
) -> Dict[str, Vulnerability]:
    """Return a map of CVE -> fully correlated :class:`Vulnerability`."""
    ip_to_domains = ip_to_domains or {}

    # Build CVE -> set of associated asset labels (IPs and their domains).
    cve_assets: Dict[str, List[str]] = {}
    for ip, cves in ip_to_cves.items():
        labels = [ip] + ip_to_domains.get(ip, [])
        for cve in cves:
            cve = cve.upper()
            bucket = cve_assets.setdefault(cve, [])
            for label in labels:
                if label not in bucket:
                    bucket.append(label)

    result: Dict[str, Vulnerability] = {}
    for cve, assets in cve_assets.items():
        vuln = enriched.get(cve) or Vulnerability(cve=cve)
        vuln.assets = assets
        vuln.pocs = pocs.get(cve, [])
        if not vuln.sources:
            vuln.sources = ["shodan_internetdb"]
        elif "shodan_internetdb" not in vuln.sources:
            vuln.sources.insert(0, "shodan_internetdb")
        vuln.confidence = confidence.assess(vuln)
        prioritization.prioritize(vuln)
        result[cve] = vuln
    return result
