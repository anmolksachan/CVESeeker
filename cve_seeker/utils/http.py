"""Reusable HTTP client with timeouts, retries, backoff, rate-limit handling
and optional response caching.

A single ``requests.Session`` is reused for connection pooling. The client never
contacts target infrastructure: callers pass documented provider API URLs only.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Protocol

try:
    import requests
except Exception as exc:  # pragma: no cover - requests is a hard dependency
    raise RuntimeError("The 'requests' package is required by CVESeeker") from exc

from ..logging import get_logger

log = get_logger("http")


class CacheProtocol(Protocol):
    def get(self, namespace: str, key: str) -> Optional[Any]: ...
    def set(self, namespace: str, key: str, value: Any) -> None: ...


@dataclass
class HTTPResult:
    ok: bool
    status: int
    json: Optional[Any] = None
    text: Optional[str] = None
    from_cache: bool = False
    error: Optional[str] = None


class HTTPClient:
    """Thin wrapper over requests.Session implementing resilient GET requests."""

    def __init__(
        self,
        *,
        timeout: float = 20.0,
        max_retries: int = 3,
        backoff_factor: float = 0.8,
        rate_limit_sleep: float = 1.0,
        user_agent: str = "CVESeeker/3.0",
        cache: Optional[CacheProtocol] = None,
        cache_enabled: bool = True,
        sleep_func=time.sleep,
    ) -> None:
        self.timeout = timeout
        self.max_retries = max(0, max_retries)
        self.backoff_factor = backoff_factor
        self.rate_limit_sleep = rate_limit_sleep
        self.cache = cache
        self.cache_enabled = cache_enabled and cache is not None
        self._sleep = sleep_func
        self._throttled_hosts: set[str] = set()
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent, "Accept": "application/json"})

    # -- public API ---------------------------------------------------------
    def get_json(
        self,
        url: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        cache_namespace: Optional[str] = None,
        cache_key: Optional[str] = None,
        rate_limiter: Optional[Any] = None,
    ) -> HTTPResult:
        """GET a URL and parse JSON, with caching + retries.

        Returns an :class:`HTTPResult`; never raises for network/HTTP errors so a
        single failing provider cannot crash the application. An optional
        ``rate_limiter`` (anything with a ``wait()`` method) paces only real
        network calls - cache hits are returned immediately without waiting.
        """
        cache_key = cache_key or self._default_cache_key(url, params)
        if self.cache_enabled and cache_namespace and self.cache is not None:
            cached = self.cache.get(cache_namespace, cache_key)
            if cached is not None:
                log.debug("cache hit %s/%s", cache_namespace, cache_key)
                return HTTPResult(ok=True, status=200, json=cached, from_cache=True)

        if rate_limiter is not None:
            rate_limiter.wait()

        result = self._request_with_retries(url, params=params, headers=headers)

        if result.ok and result.json is not None and self.cache_enabled and cache_namespace and self.cache is not None:
            self.cache.set(cache_namespace, cache_key, result.json)
        return result

    def close(self) -> None:
        try:
            self.session.close()
        except Exception:  # pragma: no cover
            pass

    def __enter__(self) -> "HTTPClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- internals ----------------------------------------------------------
    @staticmethod
    def _default_cache_key(url: str, params: Optional[Dict[str, Any]]) -> str:
        if not params:
            return url
        items = "&".join(f"{k}={v}" for k, v in sorted(params.items()))
        return f"{url}?{items}"

    def _request_with_retries(
        self,
        url: str,
        *,
        params: Optional[Dict[str, Any]],
        headers: Optional[Dict[str, str]],
    ) -> HTTPResult:
        attempt = 0
        last_error: Optional[str] = None
        while attempt <= self.max_retries:
            attempt += 1
            try:
                resp = self.session.get(url, params=params, headers=headers, timeout=self.timeout)
            except requests.Timeout:
                last_error = "timeout"
                log.warning("timeout on %s (attempt %d/%d)", url, attempt, self.max_retries + 1)
                self._sleep_backoff(attempt)
                continue
            except requests.RequestException as exc:
                last_error = f"request error: {exc}"
                log.warning("request error on %s: %s", url, exc)
                self._sleep_backoff(attempt)
                continue

            status = resp.status_code

            if status == 429 or status in (502, 503, 504):
                retry_after = self._retry_after_seconds(resp)
                last_error = f"HTTP {status}"
                if attempt <= self.max_retries:
                    self._log_throttle(url, status, retry_after)
                    self._sleep(retry_after)
                    continue
                return HTTPResult(ok=False, status=status, error=last_error)

            if 200 <= status < 300:
                try:
                    return HTTPResult(ok=True, status=status, json=resp.json())
                except ValueError:
                    return HTTPResult(ok=True, status=status, text=resp.text)

            # 4xx (other than 429) are not retried; report cleanly.
            return HTTPResult(ok=False, status=status, text=self._safe_text(resp), error=f"HTTP {status}")

        return HTTPResult(ok=False, status=0, error=last_error or "unknown error")

    def _log_throttle(self, url: str, status: int, retry_after: float) -> None:
        """Warn once per host that it is throttling us, then stay quiet (debug)
        so a long paced run does not flood the console with identical lines."""
        try:
            from urllib.parse import urlparse

            host = urlparse(url).netloc or url
        except Exception:
            host = url
        if host not in self._throttled_hosts:
            self._throttled_hosts.add(host)
            log.warning("%s is rate-limiting (HTTP %s); pacing requests. Further waits logged at debug.", host, status)
        else:
            log.debug("HTTP %s on %s, backing off %.1fs", status, url, retry_after)

    def _retry_after_seconds(self, resp: "requests.Response") -> float:
        header = resp.headers.get("Retry-After")
        if header:
            try:
                return max(float(header), self.rate_limit_sleep)
            except ValueError:
                pass
        return self.rate_limit_sleep

    def _sleep_backoff(self, attempt: int) -> None:
        if attempt <= self.max_retries:
            self._sleep(self.backoff_factor * (2 ** (attempt - 1)))

    @staticmethod
    def _safe_text(resp: "requests.Response") -> str:
        try:
            return resp.text[:500]
        except Exception:  # pragma: no cover
            return ""
