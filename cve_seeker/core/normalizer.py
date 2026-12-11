"""Turn raw user input (lines/files) into normalised :class:`Asset` objects.

Supports domains, IPv4, IPv6 and CIDR ranges. Duplicate inputs are removed.
Unknown/garbage lines are reported, not silently executed as anything.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterable, List, Tuple

from ..logging import get_logger
from ..utils import validators as v
from .models import Asset

log = get_logger("normalizer")


def parse_lines(lines: Iterable[str], *, max_cidr_hosts: int = 1024) -> Tuple[List[Asset], List[str]]:
    """Return (assets, skipped) from raw input lines.

    ``skipped`` holds lines that could not be classified so the caller can report
    them transparently.
    """
    assets: List[Asset] = []
    skipped: List[str] = []
    seen: set[str] = set()

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        kind = v.classify_asset(line)

        if kind == "cidr":
            try:
                hosts = v.expand_cidr(line, max_hosts=max_cidr_hosts)
            except ValueError as exc:
                log.warning("skipping CIDR %s: %s", line, exc)
                skipped.append(line)
                continue
            for host in hosts:
                _add_ip(host, line, assets, seen)
            continue

        if kind in ("ipv4", "ipv6"):
            _add_ip(v.normalize_ip(line), line, assets, seen)
            continue

        if kind == "domain":
            norm = v.normalize_domain(line)
            if norm in seen:
                continue
            seen.add(norm)
            assets.append(Asset(original=line, normalized=norm, asset_type="domain"))
            continue

        log.warning("unrecognised input skipped: %r", line)
        skipped.append(line)

    return assets, skipped


def _add_ip(ip: str, original: str, assets: List[Asset], seen: set) -> None:
    if ip in seen:
        return
    seen.add(ip)
    kind = "ipv6" if v.is_ipv6(ip) else "ipv4"
    assets.append(
        Asset(
            original=original,
            normalized=ip,
            asset_type=kind,
            ips=[ip],
            resolution_status="n/a",
        )
    )


def parse_file(path: str | Path, *, max_cidr_hosts: int = 1024) -> Tuple[List[Asset], List[str]]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Input file not found: {p}")
    text = p.read_text(encoding="utf-8", errors="replace")
    return parse_lines(text.splitlines(), max_cidr_hosts=max_cidr_hosts)
