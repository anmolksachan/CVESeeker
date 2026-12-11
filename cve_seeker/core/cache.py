"""Persistent response cache with TTL expiry, backed by the SQLite database.

Implements the ``CacheProtocol`` expected by :class:`cve_seeker.utils.http.HTTPClient`.
Caching avoids repeatedly requesting unchanged intelligence (KEV catalogue, NVD
records, EPSS scores) and keeps us well within provider rate limits.
"""
from __future__ import annotations

import time
from typing import Any, Optional

from ..logging import get_logger

log = get_logger("cache")


class SqliteCache:
    def __init__(self, database, ttl: int = 86_400, enabled: bool = True) -> None:
        self._db = database
        self.ttl = ttl
        self.enabled = enabled

    def get(self, namespace: str, key: str) -> Optional[Any]:
        if not self.enabled:
            return None
        row = self._db.cache_get(namespace, key)
        if row is None:
            return None
        value, fetched_at = row
        if self.ttl and (time.time() - fetched_at) > self.ttl:
            log.debug("cache expired %s/%s", namespace, key)
            return None
        return value

    def set(self, namespace: str, key: str, value: Any) -> None:
        if not self.enabled:
            return
        self._db.cache_set(namespace, key, value, time.time())


class NullCache:
    """A cache that stores nothing (used when caching is disabled)."""

    enabled = False

    def get(self, namespace: str, key: str) -> Optional[Any]:
        return None

    def set(self, namespace: str, key: str, value: Any) -> None:
        return None
