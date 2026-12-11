import cve_seeker.cli as cli


class FakeResult:
    def __init__(self):
        self.report = {"summary": {"total_cves": 1, "critical": 1, "high": 0, "kev_findings": 1,
                                    "public_poc_references": 1, "needs_verification": 0},
                       "cves": {"CVE-2021-44228": {"priority": "Critical", "cvss_score": 10.0, "kev": True,
                                                    "pocs": [{"url": "https://github.com/a/b"}]}}}
        self.paths = {"json": "/tmp/report.json"}


class FakeEngine:
    last = {}

    def __init__(self, config):
        FakeEngine.last["config"] = config

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def scan(self, **kw):
        FakeEngine.last["scan"] = kw
        return FakeResult()

    def lookup(self, cves, **kw):
        FakeEngine.last["lookup"] = (cves, kw)
        return FakeResult()

    def list_projects(self):
        return [{"name": "demo", "runs": 2, "created_at": "2026"}]

    def close(self):
        pass


def test_parser_accepts_legacy_flags():
    parser = cli.build_parser()
    args = parser.parse_args(["--file", "scope.txt", "--project", "p"])
    assert args.command is None and args.file == "scope.txt"


def test_legacy_file_project_routes_to_scan(monkeypatch, capsys):
    monkeypatch.setattr(cli, "Engine", FakeEngine)
    rc = cli.main(["--file", "scope.txt", "--project", "client-a", "--quiet"])
    assert rc == 0
    assert FakeEngine.last["scan"]["project"] == "client-a"
    assert FakeEngine.last["scan"]["file"] == "scope.txt"


def test_legacy_cve_routes_to_lookup(monkeypatch, capsys):
    monkeypatch.setattr(cli, "Engine", FakeEngine)
    rc = cli.main(["--cve", "CVE-2021-44228", "--quiet"])
    assert rc == 0
    assert FakeEngine.last["lookup"][0] == ["CVE-2021-44228"]


def test_scan_subcommand(monkeypatch):
    monkeypatch.setattr(cli, "Engine", FakeEngine)
    rc = cli.main(["scan", "--target", "1.1.1.1", "--project", "p", "--quiet"])
    assert rc == 0
    assert FakeEngine.last["scan"]["inputs"] == ["1.1.1.1"]


def test_projects_subcommand(monkeypatch, capsys):
    monkeypatch.setattr(cli, "Engine", FakeEngine)
    rc = cli.main(["projects"])
    out = capsys.readouterr().out
    assert rc == 0 and "demo" in out
