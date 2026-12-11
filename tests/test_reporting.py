from cve_seeker.core.models import Asset, PocReference, Vulnerability
from cve_seeker.reporting import csv_report, html_report, json_report, tree_report
from cve_seeker.utils.helpers import sanitize_csv_field


def _report_with_xss():
    v = Vulnerability(cve="CVE-2021-44228", description="<script>alert(1)</script>",
                      cvss_score=10.0, severity="CRITICAL", priority="Critical")
    v.assets = ["<img src=x onerror=alert(1)>"]
    v.pocs = [PocReference(cve="CVE-2021-44228", url="javascript:alert(1)", name="evil")]
    assets = [Asset(original="example.com", normalized="example.com", asset_type="domain", ips=["1.1.1.1"])]
    return json_report.build_report(
        project="p", assets=assets, vulns={"CVE-2021-44228": v},
        ports_by_ip={"1.1.1.1": [443]}, asset_stats={"assets": 1, "unique_ips": 1, "domains": 1},
        skipped_inputs=[], provider_status={"nvd": "enabled"},
    )


def test_html_escapes_untrusted_content():
    html = html_report.render(_report_with_xss())
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    # javascript: URL must be dropped, not rendered as an href
    assert "javascript:alert(1)" not in html
    # the raw <img> payload must be escaped, never a live tag/attribute
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html


def _tree_report():
    v = Vulnerability(cve="CVE-2021-44228", description="<script>alert(1)</script>",
                      cvss_score=10.0, severity="CRITICAL", priority="Critical", kev=True)
    v.assets = ["1.1.1.1", "<img src=x onerror=alert(1)>"]  # real IP + an XSS label
    v.pocs = [PocReference(cve="CVE-2021-44228", url="javascript:alert(1)", name="evil"),
              PocReference(cve="CVE-2021-44228", url="https://github.com/x/poc", name="ok")]
    assets = [Asset(original="example.com", normalized="example.com", asset_type="domain",
                    ips=["1.1.1.1"], resolution_status="resolved")]
    return json_report.build_report(
        project="p", assets=assets, vulns={"CVE-2021-44228": v},
        ports_by_ip={"1.1.1.1": [443]}, asset_stats={"assets": 1, "unique_ips": 1, "domains": 1},
        skipped_inputs=[], provider_status={"nvd": "enabled"},
    )


def test_tree_report_structure_and_safety(tmp_path):
    report = _tree_report()
    html = tree_report.render_tree(report)
    # self-contained: no external script/style/link sources
    assert "src=\"http" not in html and "href=\"http" not in html.split("</head>")[0]
    assert "cdn" not in html.lower()
    # untrusted content escaped, never a live tag or javascript: href
    assert "<script>alert(1)</script>" not in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "javascript:alert(1)" not in html
    # the hierarchy is present: asset node + its CVE
    assert "example.com" in html
    assert "CVE-2021-44228" in html
    assert "<details" in html  # collapsible tree nodes
    # safe POC url survives, javascript one is dropped
    assert "https://github.com/x/poc" in html
    path = tree_report.write_tree(report, tmp_path / "report_tree.html")
    assert path.exists() and path.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_tree_report_reverse_lookup_without_assets():
    # lookup mode: no assets -> CVEs listed directly, must not crash
    report = _tree_report()
    report["assets"] = []
    html = tree_report.render_tree(report)
    assert "CVE-2021-44228" in html


def test_csv_formula_injection_neutralised():
    assert sanitize_csv_field("=cmd()").startswith("'")
    assert sanitize_csv_field("+1").startswith("'")
    assert sanitize_csv_field("normal") == "normal"


def test_csv_write(tmp_path):
    report = _report_with_xss()
    path = csv_report.write_csv(report, tmp_path / "r.csv")
    text = path.read_text()
    assert "cve,priority" in text
    assert "CVE-2021-44228" in text


def test_json_summary_counts():
    report = _report_with_xss()
    assert report["summary"]["total_cves"] == 1
    assert report["summary"]["critical"] == 1
    assert report["summary"]["provider_reported_ports"] == 1
