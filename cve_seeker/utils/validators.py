"""Input validation and asset classification.

Uses the standard library ``ipaddress`` module for correct IPv4/IPv6/CIDR
handling instead of fragile string matching. CVE and domain validation use
compiled regular expressions.
"""
from __future__ import annotations

import ipaddress
import re
from typing import List, Optional

# CVE identifiers: CVE-YYYY-NNNN.. (4+ digit sequence number).
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

# Hostname/domain: labels of a-z0-9 and hyphen, 1-63 chars, dot separated.
# Requires at least one dot and a non-numeric TLD so bare IPs are not domains.
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}$"
)


def is_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value.strip()), ipaddress.IPv4Address)
    except ValueError:
        return False


def is_ipv6(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value.strip()), ipaddress.IPv6Address)
    except ValueError:
        return False


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def is_cidr(value: str) -> bool:
    value = value.strip()
    if "/" not in value:
        return False
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def is_domain(value: str) -> bool:
    value = value.strip().rstrip(".")
    if not value or is_ip(value):
        return False
    return bool(_DOMAIN_RE.match(value))


def is_cve(value: str) -> bool:
    return bool(_CVE_RE.match(value.strip()))


def normalize_cve(value: str) -> Optional[str]:
    v = value.strip().upper()
    return v if _CVE_RE.match(v) else None


def normalize_domain(value: str) -> str:
    """Lower-case, strip scheme/path/port and a trailing dot."""
    v = value.strip().lower()
    if "://" in v:
        v = v.split("://", 1)[1]
    v = v.split("/", 1)[0]
    # strip a port only if what's left is not an IPv6 literal
    if v.count(":") == 1:
        v = v.split(":", 1)[0]
    return v.rstrip(".")


def normalize_ip(value: str) -> str:
    """Return the canonical/compressed form of an IP address."""
    return str(ipaddress.ip_address(value.strip()))


def classify_asset(value: str) -> str:
    """Return one of: ``ipv4``, ``ipv6``, ``cidr``, ``domain``, ``unknown``."""
    v = value.strip()
    if not v:
        return "unknown"
    if is_cidr(v):
        return "cidr"
    if is_ipv4(v):
        return "ipv4"
    if is_ipv6(v):
        return "ipv6"
    if is_domain(normalize_domain(v)):
        return "domain"
    return "unknown"


def expand_cidr(value: str, max_hosts: int = 1024) -> List[str]:
    """Expand a CIDR range into host addresses, bounded by ``max_hosts``.

    Raises ``ValueError`` if the range is larger than the limit, to prevent
    resource exhaustion from an over-broad range.
    """
    network = ipaddress.ip_network(value.strip(), strict=False)
    # For a /31 or /32 (and IPv6 equivalents) iterate the network directly.
    if network.num_addresses <= 2:
        hosts = list(network)
    else:
        hosts = list(network.hosts())
    if len(hosts) > max_hosts:
        raise ValueError(
            f"CIDR {value} expands to {len(hosts)} hosts, over the limit of {max_hosts}"
        )
    return [str(h) for h in hosts]
