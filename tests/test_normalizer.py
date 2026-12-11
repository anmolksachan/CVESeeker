from cve_seeker.core.normalizer import parse_lines


def test_parse_mixed_input_and_dedup():
    assets, skipped = parse_lines(
        ["example.com", "192.168.1.1", "192.168.1.1", "# comment", "", "::1", "10.0.0.0/30", "garbage input"]
    )
    types = sorted(a.asset_type for a in assets)
    # example.com (domain), 192.168.1.1 (ipv4, deduped), ::1 (ipv6), /30 -> 2 ipv4
    assert types.count("ipv4") == 3  # 192.168.1.1 + 2 from CIDR
    assert types.count("ipv6") == 1
    assert types.count("domain") == 1
    assert "garbage input" in skipped


def test_cidr_over_limit_skipped():
    assets, skipped = parse_lines(["10.0.0.0/8"], max_cidr_hosts=16)
    assert "10.0.0.0/8" in skipped
    assert assets == []


def test_supplied_ip_has_ip_recorded():
    assets, _ = parse_lines(["8.8.8.8"])
    assert assets[0].ips == ["8.8.8.8"]
    assert assets[0].resolution_status == "n/a"
