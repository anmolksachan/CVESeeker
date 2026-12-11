"""Safe output and misc helpers.

These functions protect reports and files against injection and traversal:
- ``escape_html`` - prevent HTML injection / XSS in HTML reports.
- ``sanitize_csv_field`` - prevent CSV/spreadsheet formula injection.
- ``safe_url`` - only permit http/https URLs in generated output.
- ``safe_project_name`` - prevent path traversal via project names.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

_UNSAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
# Leading characters spreadsheets interpret as the start of a formula.
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def escape_html(value: Any) -> str:
    """Escape a value for safe inclusion in HTML text or attributes."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def safe_url(value: Any) -> str:
    """Return the URL only if it is a well-formed http(s) URL, else ''.

    The result is still HTML-escaped by the caller before being placed in an
    attribute; this function guards the scheme to block ``javascript:`` etc.
    """
    if not value:
        return ""
    try:
        parsed = urlparse(str(value))
    except ValueError:
        return ""
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return str(value)
    return ""


def sanitize_csv_field(value: Any) -> str:
    """Neutralise CSV formula injection by prefixing risky values with a quote."""
    text = "" if value is None else str(value)
    if text and text[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def safe_project_name(name: str) -> str:
    """Return a filesystem-safe project name (no path traversal, no separators)."""
    cleaned = _UNSAFE_NAME_RE.sub("_", (name or "").strip())
    cleaned = cleaned.strip("._") or "project"
    return cleaned[:128]


def severity_from_cvss(score: Optional[float]) -> str:
    """Map a CVSS base score to a qualitative severity (CVSS v3.x bands)."""
    if score is None:
        return "UNKNOWN"
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if s == 0:
        return "NONE"
    if s < 4.0:
        return "LOW"
    if s < 7.0:
        return "MEDIUM"
    if s < 9.0:
        return "HIGH"
    return "CRITICAL"


def truncate(text: Any, length: int = 160) -> str:
    s = "" if text is None else str(text)
    return s if len(s) <= length else s[: max(0, length - 3)] + "..."
