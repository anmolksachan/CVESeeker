"""Shodan InternetDB provider.

InternetDB (https://internetdb.shodan.io/<ip>) is a free, unauthenticated,
read-only endpoint returning previously observed data for an IP. It is the
foundation of CVESeeker's passive asset intelligence.

The data is a historical OBSERVATION, not a live scan: reported ports are not
necessarily open now, and reported ``vulns`` are provider-asserted associations,
not confirmation that the asset is vulnerable.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from ..config import SHODAN_INTERNETDB_URL
from ..logging import get_logger
from ..utils.http import HTTPClient
from ..utils.ratelimit import RateLimiter

log = get_logger("shodan")


@dataclass
class InternetDBRecord:
    ip: str
    ports: List[int] = field(default_factory=list)
    cpes: List[str] = field(default_factory=list)
    hostnames: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    vulns: List[str] = field(default_factory=list)
    available: bool = True
    error: str = ""
    source: str = "shodan_internetdb"


class ShodanInternetDB:
    namespace = "shodan_internetdb"

    def __init__(self, http: HTTPClient, *, min_interval: float = 0.0,
                 limiter: Optional[RateLimiter] = None) -> None:
        self.http = http
        # Proactive pacing so a large scan does not burst the free, unauthenticated
        # endpoint into rate-limiting us. Paces real calls only; cache hits are free.
        self.limiter = limiter if limiter is not None else RateLimiter(min_interval)

    def lookup(self, ip: str) -> InternetDBRecord:
        url = f"{SHODAN_INTERNETDB_URL}/{ip}"
        result = self.http.get_json(
            url, cache_namespace=self.namespace, cache_key=ip, rate_limiter=self.limiter
        )

        if not result.ok:
            # 404 means "no information on file" - a valid, empty observation.
            if result.status == 404:
                return InternetDBRecord(ip=ip, available=True)
            log.debug("internetdb lookup failed for %s: %s", ip, result.error)
            return InternetDBRecord(ip=ip, available=False, error=result.error or "unavailable")

        data = result.json or {}
        return InternetDBRecord(
            ip=ip,
            ports=[int(p) for p in data.get("ports", []) if isinstance(p, (int, str)) and str(p).isdigit()],
            cpes=list(data.get("cpes", []) or []),
            hostnames=list(data.get("hostnames", []) or []),
            tags=list(data.get("tags", []) or []),
            vulns=[str(c).upper() for c in (data.get("vulns", []) or [])],
            available=True,
        )
