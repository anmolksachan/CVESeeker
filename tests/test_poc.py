from conftest import FakeHTTP

from cve_seeker.exploits import scoring
from cve_seeker.exploits.manager import PocManager
from cve_seeker.exploits.poc_in_github import PocInGithub


def test_scoring():
    assert scoring.classify("CVE-2021-44228", "log4shell-poc", "exploit for CVE-2021-44228") == scoring.CLAIMS_POC
    assert scoring.classify("CVE-2021-44228", "notes", "mentions CVE-2021-44228") == scoring.PUBLIC_POC_FOUND
    assert scoring.classify("CVE-2021-44228", "random", "nothing") == scoring.NEEDS_VERIFY


def test_poc_in_github_parse_and_dedup():
    http = FakeHTTP({
        "poc-in-github": (200, {"pocs": [
            {"html_url": "https://github.com/a/b", "name": "a/b", "description": "exploit CVE-2021-44228",
             "owner": "a", "stargazers_count": 5, "created_at": "2021", "updated_at": "2022"},
            {"html_url": "https://github.com/a/b", "name": "a/b"},  # duplicate url
        ]}),
    })
    refs = PocInGithub(http).find("CVE-2021-44228")
    assert len(refs) == 1
    assert refs[0].stars == 5
    assert refs[0].owner == "a"


def test_manager_merges_providers():
    http = FakeHTTP({"poc-in-github": (200, {"pocs": [{"html_url": "https://github.com/x/y", "name": "x/y"}]})})
    mgr = PocManager([PocInGithub(http)])
    out = mgr.discover(["CVE-2021-44228"])
    assert out["CVE-2021-44228"][0].url == "https://github.com/x/y"
