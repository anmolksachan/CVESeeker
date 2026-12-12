"""Formatting for the real-time findings table streamed during enrichment.

Produces tidy, fixed-width rows (optionally coloured on a TTY) so notable CVEs
read as a clean table above the progress bar instead of ragged log lines.
"""
from __future__ import annotations

import sys
from typing import Optional

try:  # colorama is optional
    from colorama import Fore, Style
    _HAVE_COLOR = True
except Exception:  # pragma: no cover
    _HAVE_COLOR = False

    class _Dummy:
        def __getattr__(self, _name: str) -> str:
            return ""

    Fore = Style = _Dummy()  # type: ignore

# Column widths (visible characters). Keep in sync between header() and row().
_W_SEV, _W_CVE, _W_CVSS, _W_EPSS, _W_KEV = 4, 18, 5, 6, 3

_SEV_COLOUR = {
    "CRIT": getattr(Fore, "RED", "") + getattr(Style, "BRIGHT", ""),
    "HIGH": getattr(Fore, "YELLOW", ""),
    "KEV": getattr(Fore, "RED", ""),
    "MED": getattr(Fore, "CYAN", ""),
    "LOW": getattr(Fore, "GREEN", ""),
}


def _colour_enabled() -> bool:
    return _HAVE_COLOR and hasattr(sys.stderr, "isatty") and sys.stderr.isatty()


def _unicode_ok() -> bool:
    enc = getattr(sys.stderr, "encoding", None) or "ascii"
    try:
        "▸".encode(enc)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def section(title: str) -> str:
    """A phase heading with a leading blank line, to separate scan stages."""
    mark = "▸" if _unicode_ok() else ">"
    head = f"{mark} {title}"
    if _colour_enabled():
        head = f"{getattr(Style, 'BRIGHT', '')}{getattr(Fore, 'CYAN', '')}{head}{getattr(Style, 'RESET_ALL', '')}"
    return f"\n{head}"


_STATUS_COLOUR = {
    "resolved": getattr(Fore, "GREEN", ""),
    "unresolved": getattr(Fore, "RED", ""),
    "n/a": getattr(Style, "DIM", ""),
    "pending": getattr(Style, "DIM", ""),
}

_W_ASSET, _W_TYPE, _W_STATUS = 26, 7, 10


def asset_table(assets) -> list:
    """Render resolved assets (domain -> IPs) as aligned table lines."""
    lines = [
        f"  {'ASSET':<{_W_ASSET}} {'TYPE':<{_W_TYPE}} {'STATUS':<{_W_STATUS}} IP ADDRESSES"
    ]
    colour = _colour_enabled()
    reset = getattr(Style, "RESET_ALL", "")
    for a in assets:
        name = a.original if len(a.original) <= _W_ASSET else a.original[: _W_ASSET - 3] + "..."
        ips = list(a.ips)
        ip_str = ", ".join(ips[:3]) + (f" (+{len(ips) - 3} more)" if len(ips) > 3 else "")
        status = a.resolution_status
        status_cell = f"{status:<{_W_STATUS}}"
        if colour and status in _STATUS_COLOUR:
            status_cell = f"{_STATUS_COLOUR[status]}{status_cell}{reset}"
        lines.append(f"  {name:<{_W_ASSET}} {a.asset_type:<{_W_TYPE}} {status_cell} {ip_str}")
    return lines


# Common TCP services, used only to label provider-reported port numbers the way
# nmap's nmap-services file does. Unknown ports fall back to "unknown".
_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 179: "bgp", 389: "ldap",
    443: "https", 445: "microsoft-ds", 465: "smtps", 514: "syslog",
    587: "submission", 631: "ipp", 636: "ldaps", 993: "imaps", 995: "pop3s",
    1080: "socks", 1433: "ms-sql-s", 1521: "oracle", 1723: "pptp",
    2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl", 2181: "zookeeper",
    2375: "docker", 2376: "docker-ssl", 3306: "mysql", 3389: "ms-wbt-server",
    3690: "svn", 5432: "postgresql", 5601: "kibana", 5672: "amqp",
    5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "kube-apiserver",
    7001: "weblogic", 8000: "http-alt", 8080: "http-proxy", 8081: "http-alt",
    8443: "https-alt", 8888: "http-alt", 9000: "cslistener",
    9200: "elasticsearch", 9929: "nping-echo", 11211: "memcache",
    27017: "mongodb", 31337: "elite",
}


def service_for(port: int) -> str:
    return _SERVICES.get(port, "unknown")


def host_report(assets, ports_by_ip, ip_to_cves) -> list:
    """nmap-style per-host blocks for provider-reported ports and CVE counts.

    Passive by design: ports and CVE associations are provider observations, not
    active-scan results, so the state column reads "reported", never "open".
    """
    lines: list = []
    colour = _colour_enabled()
    reset = getattr(Style, "RESET_ALL", "")
    bold = getattr(Style, "BRIGHT", "")
    dim = getattr(Style, "DIM", "")
    amber = getattr(Fore, "YELLOW", "")
    def _dim(text: str) -> str:
        return f"    {dim}{text}{reset}" if colour else f"    {text}"

    for a in assets:
        for ip in a.ips:
            ports = sorted(ports_by_ip.get(ip, []))
            n_cve = len(ip_to_cves.get(ip, []))
            host = a.original if a.asset_type == "domain" else ip
            title = f"{host} ({ip})" if host != ip else ip
            lines.append(f"  {bold}{title}{reset}" if colour else f"  {title}")
            if not ports and not n_cve:
                # Always show the host so a resolved asset never silently vanishes.
                lines.append(_dim("no ports or CVEs reported (provider has no record)"))
                lines.append("")
                continue
            if ports:
                lines.append(f"    {'PORT':<9} {'STATE':<9} SERVICE")
                for p in ports:
                    lines.append(f"    {str(p) + '/tcp':<9} {'reported':<9} {service_for(p)}")
            else:
                lines.append(_dim("no ports reported"))
            if n_cve:
                count = f"{amber}{n_cve}{reset}" if colour else str(n_cve)
                lines.append(f"    {count} CVE(s) associated (provider-reported, unverified)")
            else:
                lines.append(_dim("no CVEs associated"))
            lines.append("")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def header() -> str:
    return (
        f"  {'SEV':<{_W_SEV}}  {'CVE':<{_W_CVE}} {'CVSS':>{_W_CVSS}}  "
        f"{'EPSS':>{_W_EPSS}}  {'KEV':^{_W_KEV}}  ASSET"
    )


def row(sev: str, cve: str, cvss: Optional[float], epss: Optional[float],
        kev: bool, assets: str = "") -> str:
    cvss_s = f"{cvss:.1f}" if isinstance(cvss, (int, float)) else "-"
    epss_s = f"{epss:.3f}" if isinstance(epss, (int, float)) else "-"
    kev_s = "yes" if kev else "-"
    sev_cell = f"{sev:<{_W_SEV}}"
    if _colour_enabled():
        colour = _SEV_COLOUR.get(sev, "")
        reset = getattr(Style, "RESET_ALL", "")
        sev_cell = f"{colour}{sev_cell}{reset}"
    return (
        f"  {sev_cell}  {cve:<{_W_CVE}} {cvss_s:>{_W_CVSS}}  "
        f"{epss_s:>{_W_EPSS}}  {kev_s:^{_W_KEV}}  {assets}"
    )
