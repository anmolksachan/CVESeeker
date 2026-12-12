"""Heuristic, explicitly-unconfirmed inference linking a CVE to a service/port.

Shodan InternetDB reports a host's ports, CPEs and CVEs as three separate,
host-level lists with no link between them, so it cannot say "CVE-X was seen on
port Y". We can still infer a likely service by intersecting a CVE's NVD-affected
products/vendors with the host's observed CPEs, then mapping the matched product
to the host's reported ports via well-known service ports.

The result is a hint, not a finding: it is always labelled inferred/unconfirmed
in output, consistent with the tool's passive, nothing-is-confirmed stance. We
never claim a port is open or that the asset is exploitable.
"""
from __future__ import annotations

from typing import Iterable, List, Tuple

# Product/vendor keyword -> ports that service is commonly observed on. Matched as
# substrings against a normalised "vendor product" string, so "http" catches
# "apache http_server", "openssh" catches "openbsd openssh", and so on.
_PRODUCT_PORTS = {
    "http": [80, 443, 8080, 8443, 8000, 8888],
    "apache": [80, 443, 8080, 8443],
    "nginx": [80, 443, 8080, 8443],
    "tomcat": [8080, 8443, 80, 443],
    "jetty": [8080, 8443],
    "iis": [80, 443],
    "lighttpd": [80, 443],
    "openssh": [22],
    "ssh": [22],
    "ftp": [21],
    "telnet": [23],
    "mysql": [3306],
    "mariadb": [3306],
    "postgres": [5432],
    "redis": [6379],
    "mongodb": [27017],
    "memcached": [11211],
    "elasticsearch": [9200],
    "kibana": [5601],
    "smtp": [25, 465, 587],
    "exim": [25, 465, 587],
    "postfix": [25, 465, 587],
    "sendmail": [25, 465, 587],
    "dovecot": [143, 993, 110, 995],
    "imap": [143, 993],
    "pop3": [110, 995],
    "bind": [53],
    "named": [53],
    "dns": [53],
    "rdp": [3389],
    "vnc": [5900],
    "docker": [2375, 2376],
    "kubernetes": [6443],
    "snmp": [161],
    "ldap": [389, 636],
    "samba": [445, 139],
    "openssl": [443, 993, 995, 465, 8443],
}


def _norm(value: str) -> str:
    if not value or value in ("*", "-"):
        return ""
    return value.replace("_", " ").strip().lower()


def parse_cpe(cpe: str) -> Tuple[str, str]:
    """Return (vendor, product), normalised, for a CPE 2.2 URI or 2.3 string.

    2.2: cpe:/a:apache:http_server:2.4.49
    2.3: cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*
    """
    parts = cpe.split(":")
    if len(parts) > 2 and parts[1] == "2.3":
        vendor = parts[3] if len(parts) > 3 else ""
        product = parts[4] if len(parts) > 4 else ""
    else:
        vendor = parts[2] if len(parts) > 2 else ""
        product = parts[3] if len(parts) > 3 else ""
    return _norm(vendor), _norm(product)


def infer(
    vuln_products: Iterable[str],
    vuln_vendors: Iterable[str],
    host_cpes: Iterable[str],
    host_ports: Iterable[int],
) -> Tuple[List[str], List[int]]:
    """Infer (matched_products, candidate_ports) for one CVE against one host.

    A product matches when a host CPE's product (or vendor) equals one of the
    CVE's NVD-affected products (or vendors). Candidate ports are the host's
    reported ports that the matched product is commonly served on, so a port is
    only ever suggested if the host actually reports it.
    """
    vp = {_norm(p) for p in vuln_products if p}
    vv = {_norm(v) for v in vuln_vendors if v}
    vp.discard("")
    vv.discard("")
    ports_available = {int(p) for p in host_ports}

    matched_products: List[str] = []
    candidate_ports: set = set()
    for cpe in host_cpes:
        vendor, product = parse_cpe(cpe)
        if not (product and product in vp) and not (vendor and vendor in vv):
            continue
        label = product or vendor
        if label and label not in matched_products:
            matched_products.append(label)
        haystack = f"{vendor} {product}"
        for keyword, ports in _PRODUCT_PORTS.items():
            if keyword in haystack:
                candidate_ports.update(p for p in ports if p in ports_available)

    return matched_products, sorted(candidate_ports)
