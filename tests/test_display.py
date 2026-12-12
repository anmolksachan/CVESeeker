import io

from cve_seeker.core.models import Asset
from cve_seeker.utils import findings as ffind
from cve_seeker.utils.progress import ProgressBar, _fmt_eta, _stream_handles_unicode


def test_fmt_eta_humanized():
    assert _fmt_eta(0) == "0s"
    assert _fmt_eta(45) == "45s"
    assert _fmt_eta(64) == "1m04s"
    assert _fmt_eta(3600) == "1h00m"


def test_section_contains_title_and_leading_blank_line():
    s = ffind.section("Assets resolved")
    assert s.startswith("\n")              # blank line before, for spacing
    assert "Assets resolved" in s


def test_asset_table_rows():
    assets = [
        Asset(original="scanme.nmap.org", normalized="scanme.nmap.org", asset_type="domain",
              ips=["45.33.32.156", "2600:3c01::1"], resolution_status="resolved"),
        Asset(original="8.8.8.8", normalized="8.8.8.8", asset_type="ipv4",
              ips=["8.8.8.8"], resolution_status="n/a"),
    ]
    lines = ffind.asset_table(assets)
    assert "ASSET" in lines[0] and "IP ADDRESSES" in lines[0]
    body = "\n".join(lines[1:])
    assert "scanme.nmap.org" in body
    assert "45.33.32.156" in body
    assert "resolved" in body
    assert "8.8.8.8" in body


def test_asset_table_truncates_many_ips():
    a = Asset(original="h.example", normalized="h.example", asset_type="domain",
              ips=[f"10.0.0.{i}" for i in range(6)], resolution_status="resolved")
    line = ffind.asset_table([a])[1]
    assert "(+3 more)" in line  # shows first 3, summarises the rest


def test_host_report_nmap_style_and_passive():
    assets = [
        Asset(original="scanme.nmap.org", normalized="scanme.nmap.org", asset_type="domain",
              ips=["45.33.32.156", "2600:3c01::1"], resolution_status="resolved"),
        Asset(original="8.8.8.8", normalized="8.8.8.8", asset_type="ipv4",
              ips=["8.8.8.8"], resolution_status="n/a"),
    ]
    ports = {"45.33.32.156": [80, 22], "8.8.8.8": [53]}
    cves = {"45.33.32.156": ["CVE-1"] * 138}
    out = "\n".join(ffind.host_report(assets, ports, cves))
    # nmap-style shape
    assert "scanme.nmap.org (45.33.32.156)" in out
    assert "PORT" in out and "STATE" in out and "SERVICE" in out
    assert "22/tcp" in out and "ssh" in out and "80/tcp" in out and "http" in out
    assert "138 CVE(s) associated" in out
    # passive: never claim an active-scan "open" state
    assert "reported" in out
    assert "open" not in out
    # every resolved host is shown, even with no provider record (no silent drop)
    assert "2600:3c01::1" in out
    assert "no ports or CVEs reported" in out
    # a host with ports but no CVEs says so explicitly
    assert "no CVEs associated" in out


def test_service_for_unknown_port():
    assert ffind.service_for(22) == "ssh"
    assert ffind.service_for(49999) == "unknown"


def test_progress_ascii_fallback_for_non_utf_stream():
    class AsciiStream(io.StringIO):
        encoding = "ascii"
        def isatty(self):
            return False
    s = AsciiStream()
    assert _stream_handles_unicode(s) is False
    bar = ProgressBar(5, "x", enabled=True, stream=s)   # disabled (not a tty)
    assert bar._spinner == "|/-\\"                        # ascii spinner chosen


def test_progressbar_log_plain_when_disabled():
    buf = io.StringIO()  # not a TTY -> bar disabled, log() still prints the line
    bar = ProgressBar(5, "x", enabled=True, stream=buf)
    assert bar.enabled is False
    bar.log("[KEV] CVE-1")
    assert "[KEV] CVE-1" in buf.getvalue()
