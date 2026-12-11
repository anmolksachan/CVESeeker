"""CISA Known Exploited Vulnerabilities (KEV) catalogue provider.

Downloads the public KEV JSON feed once (cached) and offers O(1) lookups. KEV
inclusion is a strong, authoritative signal that a CVE has been exploited in the
wild.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional

from ..config import CISA_KEV_URL
from ..logging import get_logger
from ..utils.http import HTTPClient

log = get_logger("cisa_kev")


@dataclass
class KevEntry:
    cve: str
    date_added: str = ""
    required_action: str = ""
    due_date: str = ""
    vulnerability_name: str = ""
    known_ransomware: str = ""


class CisaKev:
    namespace = "cisa_kev"

    def __init__(self, http: HTTPClient) -> None:
        self.http = http
        self._index: Optional[Dict[str, KevEntry]] = None
        self.available = True

    def _ensure_loaded(self) -> None:
        if self._index is not None:
            return
        self._index = {}
        result = self.http.get_json(CISA_KEV_URL, cache_namespace=self.namespace, cache_key="catalog")
        if not result.ok or not result.json:
            self.available = False
            log.warning("CISA KEV catalogue unavailable: %s", result.error)
            return
        for item in result.json.get("vulnerabilities", []):
            cve = str(item.get("cveID", "")).upper()
            if not cve:
                continue
            self._index[cve] = KevEntry(
                cve=cve,
                date_added=item.get("dateAdded", ""),
                required_action=item.get("requiredAction", ""),
                due_date=item.get("dueDate", ""),
                vulnerability_name=item.get("vulnerabilityName", ""),
                known_ransomware=item.get("knownRansomwareCampaignUse", ""),
            )
        log.debug("loaded %d KEV entries", len(self._index))

    def lookup(self, cve: str) -> Optional[KevEntry]:
        self._ensure_loaded()
        if not self._index:
            return None
        return self._index.get(cve.upper())
