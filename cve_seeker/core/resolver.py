"""DNS resolution.

Resolution is strictly limited to DNS: A and AAAA records via the standard
library, and optional CNAME records if ``dnspython`` happens to be installed.
There is NO active subdomain discovery, brute forcing or service probing. This
only looks up records for names the user explicitly supplied.
"""
from __future__ import annotations

import socket
from typing import List, Tuple

from ..logging import get_logger
from ..utils import validators as v

log = get_logger("resolver")

try:  # optional, only used for CNAME; never required
    import dns.resolver as _dnsresolver  # type: ignore

    _HAVE_DNSPYTHON = True
except Exception:
    _HAVE_DNSPYTHON = False


def resolve_domain(domain: str) -> Tuple[List[str], List[str]]:
    """Resolve a domain to its A/AAAA addresses and (optional) CNAME targets.

    Returns ``(ips, cnames)``. Uses ``socket.getaddrinfo`` so it works without
    any third-party dependency; CNAME lookup is best-effort.
    """
    ips: List[str] = []
    cnames: List[str] = []

    try:
        infos = socket.getaddrinfo(domain, None)
    except (socket.gaierror, socket.error) as exc:
        log.debug("resolution failed for %s: %s", domain, exc)
        return [], []

    for info in infos:
        addr = info[4][0]
        # strip IPv6 zone id if present
        addr = addr.split("%", 1)[0]
        if v.is_ip(addr):
            canon = v.normalize_ip(addr)
            if canon not in ips:
                ips.append(canon)

    if _HAVE_DNSPYTHON:
        try:
            answers = _dnsresolver.resolve(domain, "CNAME", raise_on_no_answer=False)
            for rdata in answers:
                target = str(rdata.target).rstrip(".")
                if target and target != domain and target not in cnames:
                    cnames.append(target)
        except Exception:  # pragma: no cover - CNAME is best-effort
            pass

    return ips, cnames
