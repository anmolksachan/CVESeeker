from cve_seeker.analysis import comparison, confidence, prioritization
from cve_seeker.analysis.correlation import correlate
from cve_seeker.core.models import PocReference, Vulnerability


def _vuln(**kw):
    v = Vulnerability(cve=kw.pop("cve", "CVE-2021-44228"))
    for k, val in kw.items():
        setattr(v, k, val)
    return v


def test_prioritization_critical_with_kev():
    v = _vuln(cvss_score=10.0, severity="CRITICAL", epss_score=0.97, kev=True,
              pocs=[PocReference(cve="CVE-2021-44228", url="https://github.com/a/b")], assets=["1.1.1.1"])
    prioritization.prioritize(v)
    assert v.priority == "Critical"
    assert v.priority_score > 80
    assert any("KEV" in r for r in v.priority_reasons)
    assert v.verification == "Required"


def test_prioritization_needs_verification_when_bare():
    v = _vuln(cve="CVE-2000-0001")  # no cvss/epss/kev
    prioritization.prioritize(v)
    assert v.priority == "Needs verification"


def test_confidence_separate_from_severity():
    bare = _vuln(cve="CVE-2000-0002")
    assert confidence.assess(bare) == confidence.UNCONFIRMED
    strong = _vuln(cvss_score=9.8, kev=True, products=["log4j"], epss_score=0.9,
                   pocs=[PocReference(cve="x", url="https://github.com/a/b")])
    assert confidence.assess(strong) == confidence.STRONG_EVIDENCE


def test_correlate_links_assets_and_domains():
    enriched = {"CVE-2021-44228": _vuln(cvss_score=10.0, severity="CRITICAL")}
    pocs = {"CVE-2021-44228": [PocReference(cve="CVE-2021-44228", url="https://github.com/a/b")]}
    result = correlate(
        ip_to_cves={"1.1.1.1": ["CVE-2021-44228"]},
        enriched=enriched,
        pocs=pocs,
        ip_to_domains={"1.1.1.1": ["example.com"]},
    )
    v = result["CVE-2021-44228"]
    assert "1.1.1.1" in v.assets and "example.com" in v.assets
    # CVSS 10 + public POC + asset exposure, but no KEV/EPSS -> High (explainable,
    # never CVSS-alone). KEV/EPSS are what push a finding to Critical.
    assert v.pocs and v.priority == "High"


def test_comparison_distinguishes_missing_from_change():
    prev = {"assets": [{"normalized": "1.1.1.1"}], "cves": {"CVE-1": {"epss_score": 0.1, "kev": False, "priority": "Low", "pocs": []}}}
    latest = {"assets": [{"normalized": "1.1.1.1"}, {"normalized": "2.2.2.2"}],
              "cves": {"CVE-1": {"epss_score": 0.5, "kev": True, "priority": "High", "pocs": [{"url": "https://github.com/a/b"}]}}}
    diff = comparison.compare(prev, latest)
    assert "2.2.2.2" in diff.new_assets
    assert diff.kev_changes and diff.epss_changes and diff.priority_changes
    assert "CVE-1" in diff.new_pocs
