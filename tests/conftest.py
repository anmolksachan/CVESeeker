"""Shared test fixtures and fakes.

Tests never hit the network or perform any reconnaissance. Providers depend only
on an object exposing ``get_json`` returning an :class:`HTTPResult`, so a simple
in-memory fake is sufficient.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from cve_seeker.utils.http import HTTPResult


class FakeHTTP:
    """Returns canned JSON based on substring matches against the request URL
    (plus any query params), recording calls for assertions."""

    def __init__(self, routes: Dict[str, Tuple[int, Any]]) -> None:
        # routes: mapping of substring -> (status, json)
        self.routes = routes
        self.calls: List[Tuple[str, Optional[dict]]] = []

    def get_json(self, url, *, params=None, headers=None, cache_namespace=None, cache_key=None, rate_limiter=None) -> HTTPResult:
        if rate_limiter is not None:
            rate_limiter.wait()
        self.calls.append((url, params))
        haystack = url
        if params:
            haystack += "?" + "&".join(f"{k}={v}" for k, v in params.items())
        for needle, (status, payload) in self.routes.items():
            if needle in haystack:
                if 200 <= status < 300:
                    return HTTPResult(ok=True, status=status, json=payload)
                return HTTPResult(ok=False, status=status, error=f"HTTP {status}")
        return HTTPResult(ok=False, status=404, error="HTTP 404")

    def close(self) -> None:  # pragma: no cover
        pass
