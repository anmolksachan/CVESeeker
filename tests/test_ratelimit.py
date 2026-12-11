from cve_seeker.utils.ratelimit import RateLimiter


def test_ratelimiter_spaces_calls():
    now = {"t": 0.0}
    slept = []

    def clock():
        return now["t"]

    def sleep(sec):
        slept.append(sec)
        now["t"] += sec

    rl = RateLimiter(5.0, sleep_func=sleep, clock=clock)
    rl.wait()  # first call: no wait
    rl.wait()  # must wait ~5s
    rl.wait()  # must wait ~5s again
    assert slept and all(abs(s - 5.0) < 1e-6 for s in slept)
    assert len(slept) == 2


def test_zero_interval_never_sleeps():
    slept = []
    rl = RateLimiter(0.0, sleep_func=lambda s: slept.append(s))
    rl.wait()
    rl.wait()
    assert slept == []
