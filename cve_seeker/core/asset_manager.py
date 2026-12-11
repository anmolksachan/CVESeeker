"""Asset intake orchestration: normalise, resolve, and track relationships.

Produces a consistent asset inventory where both user-supplied IPs and
domain-resolved IPs are first-class, so manually provided IPs appear correctly in
reports (a gap in the original implementation).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Tuple

from ..logging import get_logger
from .models import Asset
from .resolver import resolve_domain

log = get_logger("asset_manager")


class AssetManager:
    def __init__(self, assets: List[Asset], *, max_workers: int = 8) -> None:
        self.assets = assets
        self.max_workers = max(1, max_workers)
        # Map of IP -> set of domains that resolved to it (relationship tracking).
        self.ip_to_domains: Dict[str, List[str]] = {}

    def resolve_all(self) -> "AssetManager":
        domains = [a for a in self.assets if a.asset_type == "domain"]
        if not domains:
            self._index_ips()
            return self

        workers = min(self.max_workers, len(domains))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for asset, (ips, cnames) in zip(domains, pool.map(self._resolve_one, domains)):
                asset.ips = ips
                asset.cnames = cnames
                asset.resolution_status = "resolved" if ips else "unresolved"
                if ips:
                    asset.sources.append("dns")
        self._index_ips()
        return self

    @staticmethod
    def _resolve_one(asset: Asset) -> Tuple[List[str], List[str]]:
        return resolve_domain(asset.normalized)

    def _index_ips(self) -> None:
        for asset in self.assets:
            if asset.asset_type == "domain":
                for ip in asset.ips:
                    self.ip_to_domains.setdefault(ip, [])
                    if asset.normalized not in self.ip_to_domains[ip]:
                        self.ip_to_domains[ip].append(asset.normalized)
            else:
                for ip in asset.ips:
                    self.ip_to_domains.setdefault(ip, [])

    def unique_ips(self) -> List[str]:
        """All unique IPs across supplied IPs and resolved domains."""
        ips: List[str] = []
        for asset in self.assets:
            for ip in asset.ips:
                if ip not in ips:
                    ips.append(ip)
        return ips

    def stats(self) -> Dict[str, int]:
        domains = [a for a in self.assets if a.asset_type == "domain"]
        resolved = [a for a in domains if a.resolution_status == "resolved"]
        supplied_ips = [a for a in self.assets if a.asset_type in ("ipv4", "ipv6")]
        unique = self.unique_ips()
        return {
            "assets": len(self.assets),
            "domains": len(domains),
            "resolved_domains": len(resolved),
            "unresolved_domains": len(domains) - len(resolved),
            "supplied_ips": len(supplied_ips),
            "unique_ips": len(unique),
        }
