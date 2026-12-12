from conftest import FakeHTTP

from cve_seeker.intelligence.cisa_kev import CisaKev
from cve_seeker.intelligence.epss import EPSS
from cve_seeker.intelligence.nvd import NVD
from cve_seeker.intelligence.shodan import ShodanInternetDB


def test_shodan_parse():
    http = FakeHTTP({
        "internetdb.shodan.io/1.1.1.1": (200, {
            "ports": [80, 443, "22"], "cpes": ["cpe:/a:nginx"], "hostnames": ["h.example"],
            "tags": ["cdn"], "vulns": ["cve-2021-1234", "CVE-2022-5678"],
        }),
    })
    rec = ShodanInternetDB(http).lookup("1.1.1.1")
    assert rec.ports == [80, 443, 22]
    assert rec.vulns == ["CVE-2021-1234", "CVE-2022-5678"]
    assert rec.available


def test_shodan_404_is_empty_observation():
    http = FakeHTTP({})  # everything 404
    rec = ShodanInternetDB(http).lookup("9.9.9.9")
    assert rec.available
    assert rec.ports == [] and rec.vulns == []


def test_nvd_parse_cvss_and_cpe():
    http = FakeHTTP({
        "cveId=CVE-2021-44228": (200, {"vulnerabilities": [{"cve": {
            "id": "CVE-2021-44228",
            "published": "2021-12-10T00:00Z",
            "lastModified": "2023-01-01T00:00Z",
            "descriptions": [{"lang": "en", "value": "Log4Shell"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "vectorString": "AV:N", "baseSeverity": "CRITICAL"}}]},
            "weaknesses": [{"description": [{"value": "CWE-502"}]}],
            "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:apache:log4j:2.0:*"}]}]}],
            "references": [{"url": "https://example.com/advisory"}],
        }}]}),
    })
    rec = NVD(http).lookup("CVE-2021-44228")
    assert rec.cvss_score == 10.0
    assert rec.severity == "CRITICAL"
    assert rec.cvss_version == "3.1"
    assert "CWE-502" in rec.cwe
    assert "log4j" in rec.products
    assert "apache" in rec.vendors


def test_kev_lookup():
    http = FakeHTTP({
        "known_exploited": (200, {"vulnerabilities": [
            {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "requiredAction": "Patch", "dueDate": "2021-12-24"},
        ]}),
    })
    kev = CisaKev(http)
    entry = kev.lookup("CVE-2021-44228")
    assert entry is not None and entry.date_added == "2021-12-10"
    assert kev.lookup("CVE-2000-0001") is None


def test_kev_unavailable():
    http = FakeHTTP({})  # 404
    kev = CisaKev(http)
    assert kev.lookup("CVE-2021-44228") is None
    assert kev.available is False


def test_epss_batch():
    http = FakeHTTP({
        "api.first.org": (200, {"data": [
            {"cve": "CVE-2021-44228", "epss": "0.97", "percentile": "0.99", "date": "2024-01-01"},
        ]}),
    })
    out = EPSS(http).lookup_many(["CVE-2021-44228", "CVE-2000-0001"])
    assert out["CVE-2021-44228"].score == 0.97
    assert "CVE-2000-0001" not in out


def test_shodan_default_min_interval_builds_limiter():
    http = FakeHTTP({})
    db = ShodanInternetDB(http, min_interval=0.3)
    assert db.limiter.min_interval == 0.3


def test_shodan_paces_successive_requests():
    from cve_seeker.utils.ratelimit import RateLimiter

    clock = [0.0]
    sleeps = []

    def fake_sleep(seconds):
        sleeps.append(seconds)
        clock[0] += seconds

    limiter = RateLimiter(0.5, sleep_func=fake_sleep, clock=lambda: clock[0])
    http = FakeHTTP({"1.1.1.1": (200, {"ports": [80]}), "2.2.2.2": (200, {"ports": [22]})})
    db = ShodanInternetDB(http, limiter=limiter)
    db.lookup("1.1.1.1")
    db.lookup("2.2.2.2")
    assert any(s > 0 for s in sleeps)  # the second real call was paced
