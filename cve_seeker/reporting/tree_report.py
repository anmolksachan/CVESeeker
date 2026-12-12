"""Collapsible tree report (osintframework.com-style), self-contained.

Renders the intelligence as an explorable hierarchy:

    Project
      └─ Asset (domain / IP)
           └─ IP address (+ provider-reported ports)
                └─ CVE (severity/priority coloured)
                     └─ POC reference(s)

Built with native <details>/<summary> collapsible nodes plus a little vanilla JS
(search, expand/collapse all). No external JS/CSS, no d3 CDN. All dynamic content
is HTML-escaped and links are restricted to http/https.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from .. import __version__
from ..utils.helpers import escape_html as esc
from ..utils.helpers import safe_url, truncate

_PRIORITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Needs verification": 4, "Informational": 5}


def _css() -> str:
    return """
:root{--bg:#0b0f17;--panel:#131a26;--panel2:#1a2334;--border:#243049;--txt:#e6edf6;--muted:#8aa0bd;
--crit:#ff4d4f;--high:#ff8c42;--med:#f2c94c;--low:#58c7a0;--info:#5b9bd5;--accent:#4c8dff;--kev:#ff4d4f;--line:#2b3750;}
[data-theme=light]{--bg:#f4f6fb;--panel:#fff;--panel2:#eef2f8;--border:#d7deea;--txt:#17202e;--muted:#5a6b85;--line:#c7d0e0;}
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;
background:var(--bg);color:var(--txt);font-size:14px}
header{padding:18px 26px;border-bottom:1px solid var(--border);display:flex;gap:14px;align-items:center;flex-wrap:wrap}
header h1{font-size:17px;margin:0}.sub{color:var(--muted);font-size:12px}.spacer{flex:1}
.btn{background:var(--panel2);border:1px solid var(--border);color:var(--txt);border-radius:8px;padding:7px 12px;cursor:pointer;font-size:13px}
.btn:hover{border-color:var(--accent)}
.wrap{padding:22px 26px;max-width:1300px;margin:0 auto}
.controls{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px}
input[type=text]{background:var(--panel);border:1px solid var(--border);color:var(--txt);border-radius:8px;padding:9px 12px;min-width:300px;flex:1;font-size:13px}
.disclaimer{background:var(--panel2);border:1px solid var(--border);border-left:3px solid var(--accent);padding:10px 14px;border-radius:8px;color:var(--muted);margin-bottom:18px;font-size:12.5px}
details{margin:2px 0 2px 0}
summary{cursor:pointer;padding:6px 8px;border-radius:7px;list-style:none;display:flex;align-items:center;gap:8px}
summary::-webkit-details-marker{display:none}
summary:hover{background:var(--panel2)}
summary::before{content:"\\25B8";color:var(--muted);font-size:11px;transition:transform .1s}
details[open]>summary::before{transform:rotate(90deg)}
.leaf{padding:5px 8px 5px 26px;color:var(--muted)}
.tree details{margin-left:16px;border-left:1px solid var(--line);padding-left:6px}
.tree>details{border-left:none;margin-left:0}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700}
.b-Critical{background:rgba(255,77,79,.16);color:var(--crit)}
.b-High{background:rgba(255,140,66,.16);color:var(--high)}
.b-Medium{background:rgba(242,201,76,.16);color:var(--med)}
.b-Low{background:rgba(88,199,160,.16);color:var(--low)}
.b-Informational{background:rgba(91,155,213,.14);color:var(--info)}
.b-Needs-verification{background:rgba(138,160,189,.18);color:var(--muted)}
.kevtag{background:var(--kev);color:#fff;padding:1px 7px;border-radius:5px;font-size:10px;font-weight:700}
.count{color:var(--muted);font-size:11px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.meta{color:var(--muted);font-size:11.5px;padding-left:26px}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block}
.d-Critical{background:var(--crit)}.d-High{background:var(--high)}.d-Medium{background:var(--med)}
.d-Low{background:var(--low)}.d-Informational{background:var(--info)}.d-Needs-verification{background:var(--muted)}
a{color:var(--accent)}
footer{padding:20px 26px;color:var(--muted);font-size:12px;border-top:1px solid var(--border);margin-top:26px}
.empty{color:var(--muted);font-style:italic;padding:10px}
"""


def _vuln_node(cve: str, v: Dict[str, Any]) -> str:
    priority = v.get("priority", "Informational")
    pcls = priority.replace(" ", "-")
    kev = '<span class="kevtag">KEV</span>' if v.get("kev") else ""
    cvss = v.get("cvss_score")
    cvss_txt = f"CVSS {esc(cvss)} ({esc(v.get('severity',''))})" if cvss is not None else "CVSS n/a"
    epss = v.get("epss_score")
    epss_txt = f"EPSS {epss:.3f}" if isinstance(epss, (int, float)) else "EPSS n/a"
    pocs = [p for p in v.get("pocs", []) if safe_url(p.get("url"))]

    poc_html = ""
    if pocs:
        items = "".join(
            f'<div class="leaf"><a href="{esc(safe_url(p.get("url")))}" target="_blank" rel="noopener noreferrer">'
            f'{esc(truncate(p.get("name") or p.get("url"), 70))}</a> '
            f'<span class="count">{esc(p.get("relevance",""))}'
            f'{" · " + str(p.get("stars")) + "★" if p.get("stars") is not None else ""}</span></div>'
            for p in pocs
        )
        poc_html = f'<details><summary>POC references <span class="count">({len(pocs)})</span></summary>{items}</details>'
    else:
        poc_html = '<div class="leaf">No public POC reference found</div>'

    reasons = "".join(f"<li>{esc(r)}</li>" for r in v.get("priority_reasons", []))
    desc = esc(truncate(v.get("description", ""), 240)) or '<span class="count">no description</span>'

    inferred_html = ""
    products = v.get("inferred_products") or []
    ports = v.get("inferred_ports") or []
    if products:
        prod_txt = esc(", ".join(products))
        port_txt = (" on port " + esc(", ".join(str(p) for p in ports))) if ports else ""
        inferred_html = (
            f'<div class="meta">Inferred service: {prod_txt}{port_txt} '
            f'<span class="count">(inferred from CPE match, unconfirmed)</span></div>'
        )
    return (
        f'<details class="cve" data-text="{esc(cve.lower())} {esc(priority.lower())} {esc((v.get("description") or "").lower())}">'
        f'<summary><span class="dot d-{pcls}"></span><span class="mono">{esc(cve)}</span> '
        f'<span class="badge b-{pcls}">{esc(priority)}</span> {kev} '
        f'<span class="count">{esc(cvss_txt)} · {esc(epss_txt)}</span></summary>'
        f'<div class="meta">{desc}</div>'
        f'<div class="meta">Confidence: {esc(v.get("confidence",""))} · Verification: {esc(v.get("verification",""))}</div>'
        f'{inferred_html}'
        f'<details><summary class="count">why this priority</summary><ul class="meta">{reasons}</ul></details>'
        f'{poc_html}</details>'
    )


def _asset_cves(asset: Dict[str, Any], cves: Dict[str, Any]) -> List[tuple]:
    labels = set(asset.get("ips", []))
    labels.add(asset.get("normalized", ""))
    labels.add(asset.get("original", ""))
    out = []
    for cve, v in cves.items():
        if labels.intersection(v.get("assets", [])):
            out.append((cve, v))
    out.sort(key=lambda kv: (_PRIORITY_RANK.get(kv[1].get("priority", "Informational"), 9), -float(kv[1].get("priority_score", 0))))
    return out


def _asset_node(asset: Dict[str, Any], cves: Dict[str, Any], ports: Dict[str, List[int]]) -> str:
    acves = _asset_cves(asset, cves)
    ips = asset.get("ips", [])
    port_list = sorted({p for ip in ips for p in ports.get(ip, [])})
    worst = acves[0][1].get("priority") if acves else "Informational"
    wcls = worst.replace(" ", "-")

    ip_html = ""
    if ips:
        ip_items = "".join(
            f'<div class="leaf mono">{esc(ip)} '
            f'<span class="count">ports: {esc(", ".join(str(p) for p in sorted(ports.get(ip, [])))) or "none reported"}</span></div>'
            for ip in ips
        )
        ip_html = f'<details><summary>IP addresses <span class="count">({len(ips)})</span></summary>{ip_items}</details>'

    cve_html = "".join(_vuln_node(cve, v) for cve, v in acves) or '<div class="leaf">No CVEs associated by passive providers</div>'
    cve_block = f'<details><summary><span class="dot d-{wcls}"></span>CVEs <span class="count">({len(acves)})</span></summary>{cve_html}</details>'

    label = asset.get("original", "") or asset.get("normalized", "")
    return (
        f'<details class="asset" data-text="{esc(label.lower())} {esc(" ".join(ips).lower())}">'
        f'<summary><span class="dot d-{wcls}"></span><b class="mono">{esc(label)}</b> '
        f'<span class="count">{esc(asset.get("asset_type",""))} · {esc(asset.get("resolution_status",""))} · '
        f'{len(acves)} CVE(s) · {len(port_list)} port(s)</span></summary>'
        f'{ip_html}{cve_block}</details>'
    )


_JS = """
function toggleTheme(){var b=document.body;if(b.getAttribute('data-theme')==='light')b.removeAttribute('data-theme');else b.setAttribute('data-theme','light');}
function setAll(open){document.querySelectorAll('.tree details').forEach(function(d){d.open=open;});}
function search(){var q=document.getElementById('q').value.toLowerCase().trim();
var assets=document.querySelectorAll('.tree>details');
assets.forEach(function(a){
  if(!q){a.style.display='';a.querySelectorAll('details').forEach(function(d){d.style.display='';d.open=false;});return;}
  var hit=false;
  a.querySelectorAll('.cve').forEach(function(c){
     var m=(c.getAttribute('data-text')||'').indexOf(q)>-1;c.style.display=m?'':'none';if(m){hit=true;}});
  var am=(a.getAttribute('data-text')||'').indexOf(q)>-1;
  a.style.display=(hit||am)?'':'none';if(hit||am){a.open=true;a.querySelectorAll('details').forEach(function(d){d.open=true;});}
});}
"""


def render_tree(report: Dict[str, Any]) -> str:
    meta = report.get("meta", {})
    summary = report.get("summary", {})
    cves = report.get("cves", {})
    assets = report.get("assets", [])
    ports = report.get("ports", {})

    if assets:
        nodes = "".join(_asset_node(a, cves, ports) for a in assets)
    else:
        # reverse-lookup reports have no assets: show CVEs directly
        ordered = sorted(cves.items(), key=lambda kv: (_PRIORITY_RANK.get(kv[1].get("priority", "Informational"), 9),))
        nodes = "".join(_vuln_node(c, v) for c, v in ordered) or '<div class="empty">Nothing to show.</div>'

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CVESeeker Tree - {esc(meta.get('project',''))}</title>
<style>{_css()}</style></head>
<body>
<header>
  <div><h1>CVESeeker - Asset Tree</h1>
  <div class="sub">Project: {esc(meta.get('project',''))} · {esc(meta.get('generated_at',''))} ·
  {esc(summary.get('total_cves',0))} CVEs · {esc(summary.get('kev_findings',0))} KEV ·
  {esc(summary.get('critical',0))} critical</div></div>
  <div class="spacer"></div>
  <button class="btn" onclick="setAll(true)">Expand all</button>
  <button class="btn" onclick="setAll(false)">Collapse all</button>
  <button class="btn" onclick="toggleTheme()">Theme</button>
</header>
<div class="wrap">
  <div class="disclaimer">{esc(meta.get('disclaimer',''))}</div>
  <div class="controls"><input type="text" id="q" placeholder="Filter by CVE, asset, product or keyword..." onkeyup="search()"></div>
  <div class="tree">{nodes}</div>
</div>
<footer>CVESeeker v{esc(__version__)} - passive intelligence, asset tree view. No active scanning.
Coded with love by Anmol K Sachan (@FR13ND0x7F).</footer>
<script>{_JS}</script>
</body></html>"""


def write_tree(report: Dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    path.write_text(render_tree(report), encoding="utf-8")
    return path
