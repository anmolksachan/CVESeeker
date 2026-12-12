"""Self-contained interactive HTML dashboard.

The report is a single HTML file that opens locally with no web server and loads
no external JavaScript or CSS. All dynamic content is HTML-escaped and all links
are restricted to http/https, preventing HTML injection and XSS from untrusted
provider metadata.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .. import __version__
from ..utils.helpers import escape_html as esc
from ..utils.helpers import safe_url, truncate

_SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Needs verification": 4, "Informational": 5}


def _css() -> str:
    return """
:root{--bg:#0b0f17;--panel:#131a26;--panel2:#1a2334;--border:#243049;--txt:#e6edf6;--muted:#8aa0bd;
--crit:#ff4d4f;--high:#ff8c42;--med:#f2c94c;--low:#58c7a0;--info:#5b9bd5;--accent:#4c8dff;--kev:#ff4d4f;}
[data-theme=light]{--bg:#f4f6fb;--panel:#ffffff;--panel2:#f0f3f9;--border:#d7deea;--txt:#17202e;--muted:#5a6b85;}
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;
background:var(--bg);color:var(--txt);font-size:14px;line-height:1.5}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
header{padding:20px 28px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:16px;flex-wrap:wrap}
header h1{font-size:18px;margin:0;letter-spacing:.5px}
.sub{color:var(--muted);font-size:12px}
.spacer{flex:1}
.btn{background:var(--panel2);border:1px solid var(--border);color:var(--txt);border-radius:8px;padding:7px 12px;cursor:pointer;font-size:13px}
.btn:hover{border-color:var(--accent)}
.wrap{padding:24px 28px;max-width:1500px;margin:0 auto}
.disclaimer{background:var(--panel2);border:1px solid var(--border);border-left:3px solid var(--accent);
padding:12px 16px;border-radius:8px;color:var(--muted);margin-bottom:22px;font-size:12.5px}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:12px;margin-bottom:26px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:16px}
.card .n{font-size:26px;font-weight:700}.card .l{color:var(--muted);font-size:12px;margin-top:2px}
.card.crit .n{color:var(--crit)}.card.high .n{color:var(--high)}.card.med .n{color:var(--med)}
.card.kev .n{color:var(--kev)}
h2{font-size:15px;margin:30px 0 12px;border-bottom:1px solid var(--border);padding-bottom:8px}
.controls{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px}
input[type=text],select{background:var(--panel);border:1px solid var(--border);color:var(--txt);
border-radius:8px;padding:9px 12px;font-size:13px}
input[type=text]{min-width:280px;flex:1}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:12px;overflow:hidden}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top;font-size:13px}
th{background:var(--panel2);color:var(--muted);font-weight:600;cursor:pointer;user-select:none;white-space:nowrap}
th:hover{color:var(--txt)}
tbody tr:hover{background:var(--panel2)}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700}
.b-Critical{background:rgba(255,77,79,.16);color:var(--crit)}
.b-High{background:rgba(255,140,66,.16);color:var(--high)}
.b-Medium{background:rgba(242,201,76,.16);color:var(--med)}
.b-Low{background:rgba(88,199,160,.16);color:var(--low)}
.b-Informational{background:rgba(91,155,213,.14);color:var(--info)}
.b-Needs.verification,.b-Needs-verification{background:rgba(138,160,189,.18);color:var(--muted)}
.kevtag{background:var(--kev);color:#fff;padding:1px 7px;border-radius:5px;font-size:10px;font-weight:700}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.muted{color:var(--muted)}
.reasons{margin:4px 0 0;padding-left:16px;color:var(--muted);font-size:11.5px}
details summary{cursor:pointer}
.pill{display:inline-block;background:var(--panel2);border:1px solid var(--border);border-radius:6px;padding:1px 7px;margin:1px;font-size:11px}
footer{padding:22px 28px;color:var(--muted);font-size:12px;border-top:1px solid var(--border);margin-top:30px}
.empty{color:var(--muted);padding:14px;font-style:italic}
"""


def _cards(summary: Dict[str, Any]) -> str:
    def card(n: Any, label: str, cls: str = "") -> str:
        return f'<div class="card {cls}"><div class="n">{esc(n)}</div><div class="l">{esc(label)}</div></div>'

    return "".join([
        card(summary.get("assets", 0), "Total assets"),
        card(summary.get("domains", 0), "Domains"),
        card(summary.get("unique_ips", 0), "Unique IPs"),
        card(summary.get("provider_reported_ports", 0), "Provider-reported ports"),
        card(summary.get("total_cves", 0), "Total CVEs"),
        card(summary.get("critical", 0), "Critical", "crit"),
        card(summary.get("high", 0), "High", "high"),
        card(summary.get("medium", 0), "Medium", "med"),
        card(summary.get("low", 0), "Low"),
        card(summary.get("kev_findings", 0), "CISA KEV", "kev"),
        card(summary.get("public_poc_references", 0), "Public POC refs"),
        card(summary.get("needs_verification", 0), "Needs verification"),
    ])


def _cve_rows(cves: Dict[str, Any]) -> str:
    rows: List[tuple] = []
    for cve, v in cves.items():
        rows.append((v.get("priority_score", 0), cve, v))
    rows.sort(key=lambda r: r[0], reverse=True)

    html_rows = []
    for _, cve, v in rows:
        priority = v.get("priority", "Informational")
        kev = '<span class="kevtag">KEV</span>' if v.get("kev") else ""
        pocs = v.get("pocs", [])
        poc_links = "".join(
            f'<div><a href="{esc(safe_url(p.get("url")))}" target="_blank" rel="noopener noreferrer">'
            f'{esc(truncate(p.get("name") or p.get("url"), 60))}</a> '
            f'<span class="muted">({esc(p.get("relevance",""))})</span></div>'
            for p in pocs if safe_url(p.get("url"))
        ) or '<span class="muted">none</span>'
        reasons = "".join(f"<li>{esc(r)}</li>" for r in v.get("priority_reasons", []))
        assets = ", ".join(esc(a) for a in v.get("assets", [])[:8])
        if len(v.get("assets", [])) > 8:
            assets += f' <span class="muted">+{len(v["assets"])-8} more</span>'
        inferred_products = v.get("inferred_products") or []
        if inferred_products:
            inferred_ports = v.get("inferred_ports") or []
            port_txt = (" :" + ", ".join(str(p) for p in inferred_ports)) if inferred_ports else ""
            assets += (
                f'<div class="muted">inferred: {esc(", ".join(inferred_products))}'
                f'{esc(port_txt)} (unconfirmed)</div>'
            )
        epss = v.get("epss_score")
        epss_txt = f"{epss:.3f}" if isinstance(epss, (int, float)) else "-"
        cvss = v.get("cvss_score")
        cvss_txt = f'{cvss} <span class="muted">({esc(v.get("severity",""))})</span>' if cvss is not None else "-"

        pcls = "b-" + priority.replace(" ", "-")
        html_rows.append(
            f'<tr data-priority="{esc(priority)}" data-kev="{"1" if v.get("kev") else "0"}" '
            f'data-poc="{"1" if pocs else "0"}" data-score="{esc(v.get("priority_score",0))}">'
            f'<td class="mono">{esc(cve)} {kev}</td>'
            f'<td><span class="badge {pcls}">{esc(priority)}</span>'
            f'<div class="muted">score {esc(v.get("priority_score",0))}</div>'
            f'<details><summary class="muted">why</summary><ul class="reasons">{reasons}</ul></details></td>'
            f'<td>{cvss_txt}</td>'
            f'<td>{esc(epss_txt)}</td>'
            f'<td>{esc(v.get("confidence",""))}<div class="muted">verify: {esc(v.get("verification",""))}</div></td>'
            f'<td>{assets or "<span class=muted>-</span>"}</td>'
            f'<td>{esc(truncate(v.get("description",""),180))}</td>'
            f'<td>{poc_links}</td>'
            f'</tr>'
        )
    return "".join(html_rows)


def _asset_rows(assets: List[Dict[str, Any]], ports: Dict[str, List[int]]) -> str:
    out = []
    for a in assets:
        ips = a.get("ips", [])
        port_list = sorted({p for ip in ips for p in ports.get(ip, [])})
        ports_txt = ", ".join(str(p) for p in port_list) or '<span class="muted">none reported</span>'
        out.append(
            f'<tr><td class="mono">{esc(a.get("original",""))}</td>'
            f'<td>{esc(a.get("asset_type",""))}</td>'
            f'<td class="mono">{esc(", ".join(ips)) or "-"}</td>'
            f'<td>{esc(a.get("resolution_status",""))}</td>'
            f'<td class="mono">{ports_txt}</td></tr>'
        )
    return "".join(out)


def _poc_section(cves: Dict[str, Any]) -> str:
    rows = []
    for cve, v in cves.items():
        for p in v.get("pocs", []):
            url = safe_url(p.get("url"))
            if not url:
                continue
            rows.append(
                f'<tr><td class="mono">{esc(cve)}</td>'
                f'<td><a href="{esc(url)}" target="_blank" rel="noopener noreferrer">{esc(truncate(p.get("name") or url,70))}</a></td>'
                f'<td>{esc(p.get("owner",""))}</td>'
                f'<td>{esc(p.get("stars") if p.get("stars") is not None else "-")}</td>'
                f'<td>{esc(p.get("relevance",""))}</td>'
                f'<td>{esc(p.get("source",""))}</td></tr>'
            )
    if not rows:
        return '<div class="empty">No public POC references discovered.</div>'
    return (
        '<table><thead><tr><th>CVE</th><th>Repository</th><th>Owner</th><th>Stars</th>'
        '<th>Relevance</th><th>Source</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table>"
    )


def _comparison_section(diff: Optional[Dict[str, Any]]) -> str:
    if not diff:
        return ""
    def lst(items):
        return ", ".join(esc(i) for i in items) if items else '<span class="muted">none</span>'
    notes = "".join(f"<li>{esc(n)}</li>" for n in diff.get("notes", []))
    return (
        "<h2>Historical Intelligence (vs previous run)</h2>"
        f'<p><b>New assets:</b> {lst(diff.get("new_assets",[]))}</p>'
        f'<p><b>Assets not in latest scope:</b> {lst(diff.get("removed_assets",[]))}</p>'
        f'<p><b>New CVEs:</b> {lst(diff.get("new_cves",[]))}</p>'
        f'<p><b>CVEs absent from latest run:</b> {lst(diff.get("removed_cves",[]))}</p>'
        f'<p><b>KEV status changes:</b> {esc(len(diff.get("kev_changes",[])))} · '
        f'<b>EPSS changes:</b> {esc(len(diff.get("epss_changes",[])))} · '
        f'<b>Priority changes:</b> {esc(len(diff.get("priority_changes",[])))}</p>'
        f'<ul class="reasons">{notes}</ul>'
    )


def _provider_status(status: Dict[str, str]) -> str:
    if not status:
        return ""
    pills = "".join(f'<span class="pill">{esc(k)}: {esc(val)}</span>' for k, val in status.items())
    return f'<h2>Provider Status</h2><div>{pills}</div>'


_JS = """
function toggleTheme(){var b=document.body;var t=b.getAttribute('data-theme')==='light'?'dark':'light';
if(t==='light')b.setAttribute('data-theme','light');else b.removeAttribute('data-theme');}
function filterCves(){var q=document.getElementById('q').value.toLowerCase();
var pf=document.getElementById('pf').value;var kf=document.getElementById('kf').value;
document.querySelectorAll('#cvetbl tbody tr').forEach(function(r){
var okText=r.textContent.toLowerCase().indexOf(q)>-1;
var okP=!pf||r.getAttribute('data-priority')===pf;
var okK=!kf||(kf==='kev'&&r.getAttribute('data-kev')==='1')||(kf==='poc'&&r.getAttribute('data-poc')==='1');
r.style.display=(okText&&okP&&okK)?'':'none';});}
function sortTable(tbl,col,numeric){var t=document.getElementById(tbl);var tb=t.tBodies[0];
var rows=Array.prototype.slice.call(tb.rows);var dir=t.getAttribute('data-sortdir')==='asc'?-1:1;
t.setAttribute('data-sortdir',dir===1?'asc':'desc');
rows.sort(function(a,b){var x=a.cells[col].innerText.trim(),y=b.cells[col].innerText.trim();
if(numeric){x=parseFloat(x.replace(/[^0-9.\\-]/g,''))||0;y=parseFloat(y.replace(/[^0-9.\\-]/g,''))||0;return (x-y)*dir;}
return x.localeCompare(y)*dir;});rows.forEach(function(r){tb.appendChild(r);});}
"""


def render(report: Dict[str, Any], *, comparison: Optional[Dict[str, Any]] = None) -> str:
    meta = report.get("meta", {})
    summary = report.get("summary", {})
    cves = report.get("cves", {})
    assets = report.get("assets", [])
    ports = report.get("ports", {})

    cve_table = (
        '<table id="cvetbl"><thead><tr>'
        '<th onclick="sortTable(\'cvetbl\',0,false)">CVE</th>'
        '<th onclick="sortTable(\'cvetbl\',1,true)">Priority</th>'
        '<th onclick="sortTable(\'cvetbl\',2,true)">CVSS</th>'
        '<th onclick="sortTable(\'cvetbl\',3,true)">EPSS</th>'
        '<th>Evidence</th><th>Assets</th><th>Description</th><th>POC references</th>'
        '</tr></thead><tbody>' + (_cve_rows(cves) or "") + "</tbody></table>"
    )
    if not cves:
        cve_table = '<div class="empty">No CVEs associated with the supplied assets by passive providers.</div>'

    asset_table = (
        '<table><thead><tr><th>Asset</th><th>Type</th><th>IP(s)</th><th>Resolution</th>'
        '<th>Provider-reported ports</th></tr></thead><tbody>' + (_asset_rows(assets, ports) or "") + "</tbody></table>"
    )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CVESeeker Report - {esc(meta.get('project',''))}</title>
<style>{_css()}</style></head>
<body>
<header>
  <div><h1>CVESeeker Intelligence Report</h1>
  <div class="sub">Project: {esc(meta.get('project',''))} · Generated: {esc(meta.get('generated_at',''))} · v{esc(meta.get('version', __version__))}</div></div>
  <div class="spacer"></div>
  <button class="btn" onclick="toggleTheme()">Toggle theme</button>
</header>
<div class="wrap">
  <div class="disclaimer">{esc(meta.get('disclaimer',''))}</div>
  <h2>Dashboard</h2>
  <div class="cards">{_cards(summary)}</div>

  <h2>CVE Intelligence</h2>
  <div class="controls">
    <input type="text" id="q" placeholder="Search CVE, asset, product, description..." onkeyup="filterCves()">
    <select id="pf" onchange="filterCves()">
      <option value="">All priorities</option>
      <option>Critical</option><option>High</option><option>Medium</option>
      <option>Low</option><option>Needs verification</option><option>Informational</option>
    </select>
    <select id="kf" onchange="filterCves()">
      <option value="">All findings</option>
      <option value="kev">CISA KEV only</option>
      <option value="poc">Has public POC</option>
    </select>
  </div>
  {cve_table}

  <h2>Asset Inventory</h2>
  {asset_table}

  <h2>POC Intelligence</h2>
  {_poc_section(cves)}

  {_comparison_section(comparison)}
  {_provider_status(report.get('provider_status', {}))}
</div>
<footer>
  CVESeeker v{esc(__version__)} - passive vulnerability intelligence. No active scanning was performed.
  POC references are catalogued metadata only and were never downloaded or executed.
  Coded with love by Anmol K Sachan (@FR13ND0x7F).
</footer>
<script>{_JS}</script>
</body></html>"""


def write_html(report: Dict[str, Any], path: str | Path, *, comparison: Optional[Dict[str, Any]] = None) -> Path:
    path = Path(path)
    path.write_text(render(report, comparison=comparison), encoding="utf-8")
    return path
