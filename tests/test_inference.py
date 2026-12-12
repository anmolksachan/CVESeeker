from cve_seeker.analysis import inference as inf


def test_parse_cpe_22_and_23():
    assert inf.parse_cpe("cpe:/a:apache:http_server:2.4.49") == ("apache", "http server")
    assert inf.parse_cpe("cpe:2.3:a:openbsd:openssh:7.4:*:*:*:*:*:*:*") == ("openbsd", "openssh")


def test_infer_matches_product_and_maps_reported_ports():
    products, ports = inf.infer(
        vuln_products=["http server"],
        vuln_vendors=["apache"],
        host_cpes=["cpe:/a:apache:http_server:2.4.49"],
        host_ports=[80, 443, 22],
    )
    assert "http server" in products
    assert 80 in ports and 443 in ports
    assert 22 not in ports  # ssh port is not an http port


def test_infer_only_suggests_ports_the_host_actually_reports():
    _, ports = inf.infer(["http server"], ["apache"], ["cpe:/a:apache:http_server:2.4.49"], [443])
    assert ports == [443]  # 80 is an http port but the host did not report it


def test_infer_no_match_is_empty():
    products, ports = inf.infer(["nginx"], ["nginx"], ["cpe:/a:apache:http_server:2.4.49"], [80])
    assert products == [] and ports == []


def test_infer_vendor_match_openssh():
    products, ports = inf.infer(
        ["openssh"], ["openbsd"], ["cpe:2.3:a:openbsd:openssh:7.4:*:*:*:*:*:*:*"], [22, 80]
    )
    assert "openssh" in products
    assert ports == [22]
