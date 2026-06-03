"""
report_generator.py — generates a self-contained, printable HTML vulnerability report.
Matches the terminal-noir aesthetic of the main UI.
"""

from datetime import datetime


_SEV_COLOR = {
    "Critical": "#ff3030",
    "High":     "#ff8c00",
    "Medium":   "#f0c040",
    "Low":      "#44ff88",
}


def _esc(s) -> str:
    return (str(s)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;"))


def generate_report_html(scan: dict, vulns: list[dict]) -> str:
    target     = scan.get("target", "N/A")
    ip         = scan.get("ip", "N/A")
    scan_date  = scan.get("scan_date", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    risk_score = scan.get("risk_score", 0)
    risk_level = scan.get("risk_level", "Low")
    open_ports = scan.get("open_ports", [])
    weak_cfgs  = scan.get("weak_configs", [])
    recs       = scan.get("recommendations", [])
    duration   = scan.get("scan_duration", "—")
    scan_id    = scan.get("id", "—")
    vuln_count = scan.get("vuln_count", len(vulns))

    lc         = _SEV_COLOR.get(risk_level, "#44ff88")

    # ── open ports table ──────────────────────────────────────────────────────
    port_rows = ""
    if isinstance(open_ports, list):
        for p in open_ports:
            if isinstance(p, dict):
                pnum    = _esc(p.get("port", "?"))
                svc     = _esc(p.get("service", "?"))
                banner  = _esc(str(p.get("banner", "") or "—")[:100])
            else:
                pnum    = _esc(p)
                svc     = _esc(scan.get("services", {}).get(str(p), "?"))
                banner  = _esc(str(scan.get("banners", {}).get(str(p), "") or "—")[:100])
            port_rows += f"<tr><td>{pnum}/TCP</td><td>{svc}</td><td class='ban'>{banner}</td></tr>\n"

    # ── vulnerability rows ────────────────────────────────────────────────────
    vuln_rows = ""
    for v in vulns:
        sev   = v.get("severity", "Low")
        color = _SEV_COLOR.get(sev, "#44ff88")
        cve   = _esc(v.get("cve", "") or "—")
        vuln_rows += (
            f"<tr>"
            f"<td>{_esc(v.get('port','?'))}</td>"
            f"<td>{_esc(v.get('service','?'))}</td>"
            f"<td style='color:{color};font-weight:700'>{sev}</td>"
            f"<td>{_esc(v.get('description',''))}</td>"
            f"<td class='cve'>{cve}</td>"
            f"</tr>\n"
        )

    # ── recommendations list ──────────────────────────────────────────────────
    rec_li = "".join(f"<li>{_esc(r)}</li>\n" for r in recs)
    cfg_li = "".join(f"<li class='warn'>{_esc(c)}</li>\n" for c in weak_cfgs)

    no_ports = "<p class='none'>No open ports detected.</p>"
    no_cfg   = "<p class='ok'>&#x2714; No weak configurations detected.</p>"
    no_vuln  = "<p class='ok'>&#x2714; No vulnerability findings.</p>"
    no_rec   = "<p class='ok'>&#x2714; No recommendations — target appears well-configured.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>VulnScanner Report #{scan_id} — {_esc(target)}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Orbitron:wght@400;700;900&display=swap');
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Share Tech Mono',monospace;background:#040d04;color:#a0d8a0;padding:40px 28px;line-height:1.65;font-size:13px}}
h1{{font-family:'Orbitron',monospace;color:#00ff41;font-size:1.55rem;letter-spacing:.04em;margin-bottom:4px}}
.sub{{color:#2a6a2a;font-size:.78rem;margin-bottom:28px}}
.meta{{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:10px;margin-bottom:28px}}
.mb{{background:#081208;border:1px solid #183018;border-radius:5px;padding:13px 16px}}
.mb .l{{font-size:.65rem;color:#2a6a2a;text-transform:uppercase;letter-spacing:.1em;margin-bottom:3px}}
.mb .v{{color:#00ff41;font-size:1rem;font-weight:700}}
.mb.score .v{{font-size:1.6rem;color:{lc}}}
section{{margin-bottom:32px}}
h2{{font-family:'Orbitron',monospace;font-size:.9rem;color:#00b830;border-bottom:1px solid #183018;padding-bottom:7px;margin-bottom:14px;letter-spacing:.07em}}
table{{width:100%;border-collapse:collapse;font-size:.8rem}}
th{{background:#081208;color:#2a8a2a;text-align:left;padding:9px 11px;border-bottom:1px solid #183018;font-size:.68rem;text-transform:uppercase;letter-spacing:.09em}}
td{{padding:8px 11px;border-bottom:1px solid #0c1e0c;vertical-align:top;color:#80b880}}
tr:hover td{{background:rgba(0,255,65,.03)}}
.ban{{color:#446644;font-size:.72rem;word-break:break-all;max-width:300px}}
.cve{{color:#889988;font-size:.72rem}}
ul{{list-style:none;padding:0}}
li{{padding:9px 13px;border-left:3px solid #1a5a1a;margin-bottom:7px;background:#070f07;color:#80b880;font-size:.8rem;line-height:1.6}}
li.warn{{border-left-color:#cc7000;color:#e0a050}}
.badge{{display:inline-block;padding:3px 14px;border-radius:3px;font-weight:700;letter-spacing:.05em;font-size:.82rem;
  background:{lc}18;border:1px solid {lc};color:{lc}}}
.ok{{color:#44ff88;font-size:.8rem;padding:8px 0}}
.none{{color:#3a6a3a;font-size:.8rem;padding:8px 0}}
.disc{{margin-top:36px;padding:13px 16px;background:#180a00;border:1px solid #5a3000;border-radius:5px;
  font-size:.72rem;color:#a07030;line-height:1.75}}
.foot{{text-align:center;margin-top:36px;color:#183018;font-size:.68rem;border-top:1px solid #0c1e0c;padding-top:14px}}
@media print{{body{{background:#fff;color:#111;padding:20px}}h1,h2{{color:#000}}.mb{{background:#f5f5f5;border-color:#ccc}}.mb .v{{color:#000}}th{{background:#eee;color:#333}}td{{color:#333}}li{{background:#fafafa;border-left-color:#555}}}}
</style>
</head>
<body>
<h1>&#128270; VULNERABILITY ASSESSMENT REPORT</h1>
<p class="sub">VulnScanner &bull; Generated: {_esc(scan_date)}</p>

<div class="meta">
  <div class="mb"><div class="l">Target</div><div class="v">{_esc(target)}</div></div>
  <div class="mb"><div class="l">Resolved IP</div><div class="v">{_esc(ip)}</div></div>
  <div class="mb"><div class="l">Scan Date</div><div class="v">{_esc(scan_date)}</div></div>
  <div class="mb"><div class="l">Duration</div><div class="v">{_esc(duration)}s</div></div>
  <div class="mb"><div class="l">Open Ports</div><div class="v">{len(open_ports)}</div></div>
  <div class="mb"><div class="l">Vulnerabilities</div><div class="v">{vuln_count}</div></div>
  <div class="mb score">
    <div class="l">Risk Score</div>
    <div class="v">{risk_score}<span style="font-size:.9rem">/100</span> &nbsp;<span class="badge">{risk_level}</span></div>
  </div>
</div>

<section>
  <h2>&#9654; OPEN PORTS &amp; DETECTED SERVICES</h2>
  {"<table><thead><tr><th>Port</th><th>Service</th><th>Banner / Version</th></tr></thead><tbody>" + port_rows + "</tbody></table>" if open_ports else no_ports}
</section>

<section>
  <h2>&#9888; WEAK CONFIGURATIONS</h2>
  {"<ul>" + cfg_li + "</ul>" if weak_cfgs else no_cfg}
</section>

<section>
  <h2>&#128128; VULNERABILITY FINDINGS ({vuln_count})</h2>
  {"<table><thead><tr><th>Port</th><th>Service</th><th>Severity</th><th>Description</th><th>CVE</th></tr></thead><tbody>" + vuln_rows + "</tbody></table>" if vulns else no_vuln}
</section>

<section>
  <h2>&#128737; SECURITY RECOMMENDATIONS</h2>
  {"<ul>" + rec_li + "</ul>" if recs else no_rec}
</section>

<div class="disc">
  &#9888;&nbsp;<strong>LEGAL NOTICE:</strong>&nbsp;
  This report is produced for educational and authorised security assessment purposes only.
  Scanning systems without explicit written permission from the owner is illegal under the Computer Fraud and Abuse Act (CFAA)
  and equivalent legislation worldwide. The operator assumes full responsibility for ensuring proper authorisation.
</div>
<div class="foot">VulnScanner Report &bull; ID #{_esc(scan_id)} &bull; {_esc(scan_date)}</div>
</body>
</html>"""
