"""NVD (National Vulnerability Database) 2.0 API provider.

Fetches detailed CVE enrichment: description, CVSS (v3.1/v3.0/v2 fallback),
severity, vector, CWE, affected products/vendors (from CPE), references and
dates. An optional ``NVD_API_KEY`` raises the rate limit but is not required.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..config import NVD_API_URL
from ..logging import get_logger
from ..utils.helpers import severity_from_cvss
from ..utils.http import HTTPClient
from ..utils.ratelimit import RateLimiter

log = get_logger("nvd")

# NVD public rate limit is ~5 requests / 30s; with an API key ~50 / 30s.
# We pace conservatively just inside those windows.
DEFAULT_INTERVAL_NO_KEY = 6.5
DEFAULT_INTERVAL_WITH_KEY = 0.7


@dataclass
class NvdRecord:
    cve: str
    description: str = ""
    cvss_score: Optional[float] = None
    cvss_version: str = ""
    cvss_vector: str = ""
    severity: str = "UNKNOWN"
    cwe: List[str] = field(default_factory=list)
    vendors: List[str] = field(default_factory=list)
    products: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    published: str = ""
    modified: str = ""
    available: bool = True
    error: str = ""


class NVD:
    namespace = "nvd"

    def __init__(
        self,
        http: HTTPClient,
        api_key: Optional[str] = None,
        *,
        min_interval: Optional[float] = None,
        limiter: Optional[RateLimiter] = None,
    ) -> None:
        self.http = http
        self.api_key = api_key
        if limiter is not None:
            self.limiter = limiter
        else:
            interval = min_interval if min_interval is not None else (
                DEFAULT_INTERVAL_WITH_KEY if api_key else DEFAULT_INTERVAL_NO_KEY
            )
            self.limiter = RateLimiter(interval)

    def lookup(self, cve: str) -> NvdRecord:
        headers = {"apiKey": self.api_key} if self.api_key else None
        # The limiter paces only real network calls (cache hits are not delayed).
        result = self.http.get_json(
            NVD_API_URL,
            params={"cveId": cve},
            headers=headers,
            cache_namespace=self.namespace,
            cache_key=cve,
            rate_limiter=self.limiter,
        )
        if not result.ok:
            log.debug("nvd lookup failed for %s: %s", cve, result.error)
            return NvdRecord(cve=cve, available=False, error=result.error or "unavailable")

        vulns = (result.json or {}).get("vulnerabilities", [])
        if not vulns:
            return NvdRecord(cve=cve, available=True, error="not found")
        return self._parse(cve, vulns[0].get("cve", {}))

    def _parse(self, cve: str, node: Dict[str, Any]) -> NvdRecord:
        rec = NvdRecord(cve=cve)
        rec.published = node.get("published", "") or ""
        rec.modified = node.get("lastModified", "") or ""

        for desc in node.get("descriptions", []):
            if desc.get("lang") == "en":
                rec.description = desc.get("value", "")
                break

        score, version, vector, severity = self._best_cvss(node.get("metrics", {}))
        rec.cvss_score = score
        rec.cvss_version = version
        rec.cvss_vector = vector
        rec.severity = severity or severity_from_cvss(score)

        for weakness in node.get("weaknesses", []):
            for d in weakness.get("description", []):
                val = d.get("value", "")
                if val and val.upper().startswith("CWE") and val not in rec.cwe:
                    rec.cwe.append(val)

        for conf in node.get("configurations", []):
            for node_cfg in conf.get("nodes", []):
                for match in node_cfg.get("cpeMatch", []):
                    criteria = match.get("criteria", "")
                    vendor, product = self._parse_cpe(criteria)
                    if vendor and vendor not in rec.vendors:
                        rec.vendors.append(vendor)
                    if product and product not in rec.products:
                        rec.products.append(product)

        for ref in node.get("references", []):
            url = ref.get("url")
            if url and url not in rec.references:
                rec.references.append(url)
        return rec

    @staticmethod
    def _best_cvss(metrics: Dict[str, Any]):
        """Prefer CVSS v3.1, then v3.0, then v2."""
        for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
            entries = metrics.get(key)
            if entries:
                data = entries[0].get("cvssData", {})
                score = data.get("baseScore")
                vector = data.get("vectorString", "")
                severity = data.get("baseSeverity") or entries[0].get("baseSeverity") or ""
                try:
                    score = float(score) if score is not None else None
                except (TypeError, ValueError):
                    score = None
                return score, version, vector, (severity or "").upper()
        return None, "", "", ""

    @staticmethod
    def _parse_cpe(criteria: str):
        # cpe:2.3:a:vendor:product:version:...
        parts = criteria.split(":")
        if len(parts) >= 5 and criteria.startswith("cpe:2.3"):
            vendor = parts[3].replace("_", " ") if parts[3] not in ("*", "-") else ""
            product = parts[4].replace("_", " ") if parts[4] not in ("*", "-") else ""
            return vendor, product
        return "", ""
