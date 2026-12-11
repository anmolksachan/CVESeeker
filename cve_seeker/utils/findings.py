"""Formatting for the real-time findings table streamed during enrichment.

Produces tidy, fixed-width rows (optionally coloured on a TTY) so notable CVEs
read as a clean table above the progress bar instead of ragged log lines.
"""
from __future__ import annotations

import sys
from typing import Optional

try:  # colour is cosmetic; degrade gracefully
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
