"""Enrichment orchestrator.

Takes a set of CVE IDs and builds enriched :class:`Vulnerability` records by
combining NVD (details + CVSS), CISA KEV (known exploitation) and FIRST EPSS
(exploitation probability). Each provider is optional and failures are isolated:
an unavailable provider leaves its fields empty and is noted in ``sources``.
"""
from __future__ import annotations

from typing import Dict, Iterable

from ..core.models import Vulnerability
from ..logging import get_logger
from ..utils import findings as ffind
from ..utils.helpers import severity_from_cvss
from ..utils.validators import is_ip
from .cisa_kev import CisaKev
from .epss import EPSS
from .nvd import NVD

log = get_logger("enrichment")


class Enricher:
    def __init__(
        self,
        *,
        nvd: NVD | None = None,
        kev: CisaKev | None = None,
        epss: EPSS | None = None,
        max_workers: int = 8,
    ) -> None:
        self.nvd = nvd
        self.kev = kev
        self.epss = epss
        self.max_workers = max(1, max_workers)

    def enrich(
        self,
        cves: Iterable[str],
        *,
        on_nvd_progress=None,
        on_finding=None,
        asset_labels: "Dict[str, list] | None" = None,
    ) -> Dict[str, Vulnerability]:
        cve_list = sorted({c.upper() for c in cves if c})
        vulns: Dict[str, Vulnerability] = {c: Vulnerability(cve=c) for c in cve_list}
        if not cve_list:
            return vulns

        asset_labels = asset_labels or {}

        def _assets(cve: str) -> str:
            labels = asset_labels.get(cve) or []
            if not labels:
                return ""
            # Lead with human-readable hostnames, then IPs; summarise the rest.
            domains = [x for x in labels if not is_ip(x)]
            ips = [x for x in labels if is_ip(x)]
            ordered = domains + ips
            shown = ", ".join(ordered[:2])
            if len(ordered) > 2:
                shown += f" (+{len(ordered) - 2} more)"
            return shown

        def _epss_of(cve: str):
            rec = epss_map.get(cve)
            return rec.score if rec and rec.score is not None else None

        _streamed: set = set()
        _state = {"header": False}

        def emit_row(sev: str, cve: str, cvss) -> None:
            # One tidy, deduplicated table row per notable CVE, above the bar.
            if on_finding is None or cve in _streamed:
                return
            _streamed.add(cve)
            if not _state["header"]:
                on_finding(ffind.header())
                _state["header"] = True
            on_finding(ffind.row(sev, cve, cvss, _epss_of(cve), cve in kev_set, _assets(cve)))

        # EPSS first (single batched call for all CVEs).
        epss_map = {}
        if self.epss is not None:
            try:
                epss_map = self.epss.lookup_many(cve_list)
            except Exception as exc:  # pragma: no cover - defensive
                log.warning("EPSS enrichment failed: %s", exc)

        # KEV lookups up front (cached catalogue, cheap) - also used to order NVD.
        kev_set = set()
        if self.kev is not None:
            for cve in cve_list:
                try:
                    if self.kev.lookup(cve):
                        kev_set.add(cve)
                except Exception:  # pragma: no cover - defensive
                    pass

        # NVD is strictly rate-limited, so the provider paces itself and we call
        # it serially. Fetch the most important CVEs first (KEV, then high EPSS)
        # so a slow keyless run still surfaces what matters early.
        nvd_map = {}
        if self.nvd is not None:
            def importance(cve: str):
                epss = epss_map.get(cve)
                return (cve in kev_set, epss.score if epss and epss.score is not None else 0.0)

            ordered = sorted(cve_list, key=importance, reverse=True)
            if len(ordered) > 25 and not self.nvd.api_key:
                est = len(ordered) * self.nvd.limiter.min_interval
                log.warning(
                    "Enriching %d CVEs via NVD without an API key (~%.0fs). "
                    "Set NVD_API_KEY in .env for a ~10x speed-up. Results are cached.",
                    len(ordered), est,
                )
            for cve in ordered:
                rec = self._safe_nvd(cve)
                nvd_map[cve] = rec
                # Stream a row for notable CVEs (Critical/High CVSS, or any KEV).
                score = rec.cvss_score if rec and rec.available and not rec.error else None
                if score is not None and score >= 9.0:
                    emit_row("CRIT", cve, score)
                elif score is not None and score >= 7.0:
                    emit_row("HIGH", cve, score)
                elif cve in kev_set:
                    emit_row("KEV", cve, score)
                if on_nvd_progress is not None:
                    on_nvd_progress()

        # Without NVD we still surface KEV hits (no CVSS available).
        if self.nvd is None and kev_set:
            for cve in sorted(kev_set, key=lambda c: _epss_of(c) or 0.0, reverse=True):
                emit_row("KEV", cve, None)

        for cve, vuln in vulns.items():
            nvd_rec = nvd_map.get(cve)
            if nvd_rec and nvd_rec.available and not nvd_rec.error:
                vuln.description = nvd_rec.description
                vuln.cvss_score = nvd_rec.cvss_score
                vuln.cvss_version = nvd_rec.cvss_version
                vuln.cvss_vector = nvd_rec.cvss_vector
                vuln.severity = nvd_rec.severity or severity_from_cvss(nvd_rec.cvss_score)
                vuln.cwe = nvd_rec.cwe
                vuln.vendors = nvd_rec.vendors
                vuln.products = nvd_rec.products
                vuln.references = nvd_rec.references
                vuln.published = nvd_rec.published
                vuln.modified = nvd_rec.modified
                vuln.sources.append("nvd")

            epss_rec = epss_map.get(cve)
            if epss_rec:
                vuln.epss_score = epss_rec.score
                vuln.epss_percentile = epss_rec.percentile
                vuln.epss_date = epss_rec.date
                vuln.sources.append("epss")

            if self.kev is not None:
                try:
                    kev_entry = self.kev.lookup(cve)
                except Exception as exc:  # pragma: no cover
                    log.warning("KEV lookup failed for %s: %s", cve, exc)
                    kev_entry = None
                if kev_entry:
                    vuln.kev = True
                    vuln.kev_date_added = kev_entry.date_added
                    vuln.kev_required_action = kev_entry.required_action
                    vuln.kev_due_date = kev_entry.due_date
                    vuln.sources.append("cisa_kev")

            if vuln.severity == "UNKNOWN" and vuln.cvss_score is not None:
                vuln.severity = severity_from_cvss(vuln.cvss_score)
        return vulns

    def _safe_nvd(self, cve: str):
        try:
            return self.nvd.lookup(cve)  # type: ignore[union-attr]
        except Exception as exc:  # pragma: no cover - defensive
            log.warning("NVD lookup failed for %s: %s", cve, exc)
            return None
