from conftest import FakeHTTP

from cve_seeker.intelligence.cisa_kev import CisaKev
from cve_seeker.intelligence.enrichment import Enricher
from cve_seeker.intelligence.epss import EPSS
from cve_seeker.intelligence.nvd import NVD

ROUTES = {
    "cveId=CVE-2021-44228": (200, {"vulnerabilities": [{"cve": {
        "id": "CVE-2021-44228",
        "descriptions": [{"lang": "en", "value": "Log4Shell"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}]},
    }}]}),
    "known_exploited": (200, {"vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]}),
    "api.first.org": (200, {"data": [{"cve": "CVE-2021-44228", "epss": "0.97", "percentile": "0.99"}]}),
}


def test_enricher_streams_findings():
    http = FakeHTTP(ROUTES)
    enr = Enricher(nvd=NVD(http, min_interval=0), kev=CisaKev(http), epss=EPSS(http))
    found = []
    enr.enrich(["CVE-2021-44228"], on_finding=found.append)
    joined = "\n".join(found)
    # table header is emitted once, then one deduplicated row for the CVE
    assert "CVE" in joined and "CVSS" in joined and "ASSET" in joined  # header
    assert "CRIT" in joined           # severity cell (CVSS 10.0)
    assert "yes" in joined            # KEV column
    assert "CVE-2021-44228" in joined
    # deduplicated: the CVE appears in exactly one data row (not KEV + CRIT twice)
    assert sum(1 for line in found if "CVE-2021-44228" in line) == 1
