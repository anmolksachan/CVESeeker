from conftest import FakeHTTP

from cve_seeker.config import Config
from cve_seeker.core.engine import Engine
from cve_seeker.exploits.manager import PocManager
from cve_seeker.exploits.poc_in_github import PocInGithub
from cve_seeker.intelligence.cisa_kev import CisaKev
from cve_seeker.intelligence.enrichment import Enricher
from cve_seeker.intelligence.epss import EPSS
from cve_seeker.intelligence.nvd import NVD
from cve_seeker.intelligence.shodan import ShodanInternetDB

ROUTES = {
    "internetdb.shodan.io/1.1.1.1": (200, {"ports": [443], "vulns": ["CVE-2021-44228"], "hostnames": []}),
    "cveId=CVE-2021-44228": (200, {"vulnerabilities": [{"cve": {
        "id": "CVE-2021-44228",
        "descriptions": [{"lang": "en", "value": "Log4Shell"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "vectorString": "AV:N", "baseSeverity": "CRITICAL"}}]},
        "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:apache:log4j:2.0:*"}]}]}],
    }}]}),
    "known_exploited": (200, {"vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]}),
    "api.first.org": (200, {"data": [{"cve": "CVE-2021-44228", "epss": "0.97", "percentile": "0.99", "date": "2024-01-01"}]}),
    "poc-in-github": (200, {"pocs": [{"html_url": "https://github.com/a/b", "name": "a/b", "description": "exploit CVE-2021-44228"}]}),
}


def _wire(engine, http):
    engine.shodan = ShodanInternetDB(http)
    engine.nvd = NVD(http)
    engine.kev = CisaKev(http)
    engine.epss = EPSS(http)
    engine.enricher = Enricher(nvd=engine.nvd, kev=engine.kev, epss=engine.epss, max_workers=2)
    engine.poc_manager = PocManager([PocInGithub(http)], max_workers=2)


def test_full_scan_pipeline(tmp_path):
    cfg = Config.load(env_file=None, output_dir=str(tmp_path / "out"), cache_enabled=False)
    engine = Engine(cfg)
    _wire(engine, FakeHTTP(ROUTES))

    result = engine.scan(project="demo", inputs=["1.1.1.1"], formats=["json", "html", "csv"])

    report = result.report
    assert report["summary"]["total_cves"] == 1
    assert report["summary"]["critical"] == 1
    assert report["summary"]["kev_findings"] == 1
    assert report["summary"]["public_poc_references"] == 1

    v = report["cves"]["CVE-2021-44228"]
    assert v["kev"] is True
    assert v["epss_score"] == 0.97
    assert v["priority"] == "Critical"
    assert "1.1.1.1" in v["assets"]
    assert v["pocs"][0]["url"] == "https://github.com/a/b"

    # files written and valid
    for fmt in ("json", "html", "csv"):
        assert fmt in result.paths
        assert (tmp_path / "out" / "demo" / f"report.{fmt}").exists()

    # historical comparison needs a second run
    engine.scan(project="demo", inputs=["1.1.1.1"], formats=["json"])
    diff = engine.compare("demo")
    assert diff is not None
    engine.close()


def test_rebuild_report_from_db_keeps_assets_without_network(tmp_path):
    cfg = Config.load(env_file=None, output_dir=str(tmp_path / "out"), cache_enabled=False)
    engine = Engine(cfg)
    _wire(engine, FakeHTTP(ROUTES))
    engine.scan(project="demo", inputs=["1.1.1.1"], formats=["json", "tree"])

    # Now rebuild from the DB with every provider pointed at an empty FakeHTTP:
    # if rebuild touched the network the data would vanish. It must not.
    _wire(engine, FakeHTTP({}))
    rebuilt = engine.rebuild_report("demo", formats=["json", "tree"])
    assert rebuilt is not None
    v = rebuilt.report["cves"]["CVE-2021-44228"]
    assert v["priority"] == "Critical"          # enrichment preserved
    assert v["kev"] is True
    assert "1.1.1.1" in v["assets"]             # asset association preserved
    assert v["pocs"][0]["url"] == "https://github.com/a/b"
    # tree html groups the CVE under its asset, not as a bare reverse-lookup list
    tree_html = (tmp_path / "out" / "demo" / "report_tree.html").read_text(encoding="utf-8")
    assert 'class="asset"' in tree_html
    # rebuild must not create a new run or archive
    assert rebuilt.run_id == engine.db.latest_finished_run_id(engine.db.get_or_create_project("demo"))
    engine.close()


def test_enrich_stored_preserves_assets_and_adds_run(tmp_path):
    cfg = Config.load(env_file=None, output_dir=str(tmp_path / "out"), cache_enabled=False)
    engine = Engine(cfg)
    _wire(engine, FakeHTTP(ROUTES))
    engine.scan(project="demo", inputs=["1.1.1.1"], formats=["json"])
    pid = engine.db.get_or_create_project("demo")
    runs_before = engine.db.run_count(pid)

    result = engine.enrich_stored("demo", formats=["json", "tree"])
    assert result is not None
    v = result.report["cves"]["CVE-2021-44228"]
    assert "1.1.1.1" in v["assets"]       # association preserved through re-enrichment
    assert v["kev"] is True
    assert engine.db.run_count(pid) == runs_before + 1   # recorded as a new snapshot
    engine.close()


def test_rebuild_report_missing_project_returns_none(tmp_path):
    cfg = Config.load(env_file=None, output_dir=str(tmp_path / "out"), cache_enabled=False)
    engine = Engine(cfg)
    assert engine.rebuild_report("nope", formats=["json"]) is None
    engine.close()


def test_scan_survives_unavailable_providers(tmp_path):
    # Only Shodan responds; NVD/KEV/EPSS/POC all 404 -> still produces a report.
    cfg = Config.load(env_file=None, output_dir=str(tmp_path / "out"), cache_enabled=False)
    engine = Engine(cfg)
    _wire(engine, FakeHTTP({"internetdb.shodan.io/1.1.1.1": (200, {"ports": [443], "vulns": ["CVE-2021-44228"]})}))
    result = engine.scan(project="partial", inputs=["1.1.1.1"], formats=["json"])
    v = result.report["cves"]["CVE-2021-44228"]
    assert v["cvss_score"] is None
    assert v["priority"] == "Needs verification"  # no enrichment -> flagged, not fabricated
    engine.close()
