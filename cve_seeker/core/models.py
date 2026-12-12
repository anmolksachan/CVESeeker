"""Shared data models.

These dataclasses are the common vocabulary across the intelligence, analysis
and reporting layers. They deliberately separate *observations* and *provider
associations* from *confirmed facts* (see the ``confidence`` and ``sources``
fields), honouring CVESeeker's passive-intelligence philosophy.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from ..utils.helpers import utc_now_iso


@dataclass
class Asset:
    """A user-supplied asset and everything derived from passive sources."""

    original: str
    normalized: str
    asset_type: str  # ipv4 | ipv6 | cidr | domain
    ips: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)
    cnames: List[str] = field(default_factory=list)
    resolution_status: str = "pending"  # pending | resolved | unresolved | n/a
    collection_status: str = "pending"  # pending | collected | partial | failed
    sources: List[str] = field(default_factory=list)
    first_seen: str = field(default_factory=utc_now_iso)
    last_seen: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PortObservation:
    """A port reported by an external intelligence provider.

    IMPORTANT: a provider-reported port is a historical observation, not proof
    that the port is currently open. ``source`` and ``observed_context`` keep
    that attribution explicit.
    """

    ip: str
    port: int
    source: str = "shodan_internetdb"
    observed_context: str = "provider-reported, not verified as currently open"


@dataclass
class PocReference:
    """A publicly discovered proof-of-concept reference (metadata only)."""

    cve: str
    url: str
    name: str = ""
    owner: str = ""
    description: str = ""
    stars: Optional[int] = None
    created_at: str = ""
    updated_at: str = ""
    archived: Optional[bool] = None
    default_branch: str = ""
    source: str = ""
    relevance: str = "public-poc-reference-found"
    discovered_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Vulnerability:
    """A correlated vulnerability record built from multiple providers."""

    cve: str
    description: str = ""
    cvss_score: Optional[float] = None
    cvss_version: str = ""
    cvss_vector: str = ""
    severity: str = "UNKNOWN"
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    epss_date: str = ""
    kev: bool = False
    kev_date_added: str = ""
    kev_required_action: str = ""
    kev_due_date: str = ""
    vendors: List[str] = field(default_factory=list)
    products: List[str] = field(default_factory=list)
    cwe: List[str] = field(default_factory=list)
    published: str = ""
    modified: str = ""
    references: List[str] = field(default_factory=list)
    assets: List[str] = field(default_factory=list)
    # Heuristic, explicitly-unconfirmed link to a service/port: the host product(s)
    # whose CPE matched this CVE's affected products, and the reported ports that
    # product commonly runs on. Never presented as confirmed. See analysis.inference.
    inferred_products: List[str] = field(default_factory=list)
    inferred_ports: List[int] = field(default_factory=list)
    pocs: List[PocReference] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    confidence: str = "provider-reported association"
    priority: str = "Informational"
    priority_score: float = 0.0
    priority_reasons: List[str] = field(default_factory=list)
    verification: str = "Required"
    enriched_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["pocs"] = [p.to_dict() for p in self.pocs]
        return data
