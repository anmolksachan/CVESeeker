"""FIRST EPSS (Exploit Prediction Scoring System) provider.

EPSS gives the probability (0-1) that a CVE will be exploited in the next 30
days, plus a percentile. The public API supports batching many CVEs per request,
which keeps request volume low.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from ..config import EPSS_API_URL
from ..logging import get_logger
from ..utils.http import HTTPClient

log = get_logger("epss")


@dataclass
class EpssRecord:
    cve: str
    score: Optional[float] = None
    percentile: Optional[float] = None
    date: str = ""


class EPSS:
    namespace = "epss"
    _BATCH = 100

    def __init__(self, http: HTTPClient) -> None:
        self.http = http

    def lookup_many(self, cves: List[str]) -> Dict[str, EpssRecord]:
        out: Dict[str, EpssRecord] = {}
        unique = sorted({c.upper() for c in cves if c})
        for i in range(0, len(unique), self._BATCH):
            batch = unique[i : i + self._BATCH]
            out.update(self._fetch_batch(batch))
        return out

    def _fetch_batch(self, batch: List[str]) -> Dict[str, EpssRecord]:
        joined = ",".join(batch)
        result = self.http.get_json(
            EPSS_API_URL,
            params={"cve": joined},
            cache_namespace=self.namespace,
            cache_key=joined,
        )
        if not result.ok or not result.json:
            log.debug("epss batch failed: %s", result.error)
            return {}
        out: Dict[str, EpssRecord] = {}
        for row in result.json.get("data", []):
            cve = str(row.get("cve", "")).upper()
            if not cve:
                continue
            out[cve] = EpssRecord(
                cve=cve,
                score=_to_float(row.get("epss")),
                percentile=_to_float(row.get("percentile")),
                date=row.get("date", ""),
            )
        return out


def _to_float(value) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
