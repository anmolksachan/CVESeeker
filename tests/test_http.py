import requests

from cve_seeker.utils.http import HTTPClient


class FakeResp:
    def __init__(self, status=200, payload=None, headers=None, text=""):
        self.status_code = status
        self._payload = payload
        self.headers = headers or {}
        self.text = text

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeSession:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0
        self.headers = {}

    def get(self, url, params=None, headers=None, timeout=None):
        self.calls += 1
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def close(self):
        pass


def _client(session, **kw):
    c = HTTPClient(sleep_func=lambda *_: None, cache=None, **kw)
    c.session = session
    return c


def test_success_json():
    c = _client(FakeSession([FakeResp(200, {"ok": True})]))
    r = c.get_json("https://x")
    assert r.ok and r.json == {"ok": True}


def test_retry_on_timeout_then_success():
    c = _client(FakeSession([requests.Timeout(), FakeResp(200, {"ok": 1})]), max_retries=3)
    r = c.get_json("https://x")
    assert r.ok and c.session.calls == 2


def test_rate_limit_429_backoff_then_success():
    c = _client(FakeSession([FakeResp(429, headers={"Retry-After": "0"}), FakeResp(200, {"ok": 1})]), max_retries=3)
    r = c.get_json("https://x")
    assert r.ok and c.session.calls == 2


def test_gives_up_after_retries():
    c = _client(FakeSession([requests.Timeout(), requests.Timeout(), requests.Timeout(), requests.Timeout()]), max_retries=2)
    r = c.get_json("https://x")
    assert not r.ok
    assert c.session.calls == 3  # initial + 2 retries


def test_404_not_retried():
    c = _client(FakeSession([FakeResp(404, None, text="missing")]), max_retries=3)
    r = c.get_json("https://x")
    assert not r.ok and r.status == 404 and c.session.calls == 1


def test_connection_error_does_not_crash():
    c = _client(FakeSession([requests.ConnectionError("boom")]), max_retries=0)
    r = c.get_json("https://x")
    assert not r.ok and r.status == 0
