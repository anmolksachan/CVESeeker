"""A tiny thread-safe rate limiter.

Enforces a minimum interval between successive calls across threads. Used to pace
providers with strict rate limits (notably NVD, which allows only ~5 requests
per 30s without an API key) so CVESeeker stays a good API citizen and avoids a
storm of 429s.
"""
from __future__ import annotations

import threading
import time


class RateLimiter:
    def __init__(self, min_interval: float, *, sleep_func=time.sleep, clock=time.monotonic) -> None:
        self.min_interval = max(0.0, min_interval)
        self._lock = threading.Lock()
        self._next_allowed = 0.0
        self._sleep = sleep_func
        self._clock = clock

    def wait(self) -> None:
        """Block until the next call is permitted, then reserve the slot."""
        if self.min_interval <= 0:
            return
        with self._lock:
            now = self._clock()
            wait_for = self._next_allowed - now
            if wait_for > 0:
                self._sleep(wait_for)
                now = self._clock()
            self._next_allowed = max(now, self._next_allowed) + self.min_interval
