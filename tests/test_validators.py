from cve_seeker.utils import validators as v


def test_ipv4():
    assert v.is_ipv4("192.168.1.1")
    assert not v.is_ipv4("999.999.999.999")
    assert not v.is_ipv4("1.2.3.4.5")
    assert not v.is_ipv4("::1")


def test_ipv6():
    assert v.is_ipv6("::1")
    assert v.is_ipv6("2001:db8::1")
    assert not v.is_ipv6("192.168.1.1")


def test_cidr():
    assert v.is_cidr("10.0.0.0/30")
    assert v.is_cidr("2001:db8::/126")
    assert not v.is_cidr("10.0.0.0")
    assert not v.is_cidr("notacidr/24")


def test_domain():
    assert v.is_domain("example.com")
    assert v.is_domain("sub.example.co.uk")
    assert not v.is_domain("192.168.1.1")
    assert not v.is_domain("localhost")  # no TLD
    assert not v.is_domain("-bad.com")


def test_cve():
    assert v.is_cve("CVE-2024-1234")
    assert v.is_cve("cve-2021-44228")
    assert not v.is_cve("CVE-24-1")
    assert v.normalize_cve("cve-2021-44228") == "CVE-2021-44228"
    assert v.normalize_cve("junk") is None


def test_normalize_domain():
    assert v.normalize_domain("HTTPS://Example.com/path?x=1") == "example.com"
    assert v.normalize_domain("example.com:8443") == "example.com"
    assert v.normalize_domain("example.com.") == "example.com"


def test_classify():
    assert v.classify_asset("192.168.1.1") == "ipv4"
    assert v.classify_asset("::1") == "ipv6"
    assert v.classify_asset("10.0.0.0/30") == "cidr"
    assert v.classify_asset("example.com") == "domain"
    assert v.classify_asset("!!!") == "unknown"


def test_expand_cidr():
    hosts = v.expand_cidr("10.0.0.0/30")
    assert hosts == ["10.0.0.1", "10.0.0.2"]


def test_expand_cidr_limit():
    import pytest
    with pytest.raises(ValueError):
        v.expand_cidr("10.0.0.0/16", max_hosts=10)
