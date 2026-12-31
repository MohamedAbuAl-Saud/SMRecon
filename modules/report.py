import html
import json
from datetime import datetime
from pathlib import Path

from . import pdfreport, scoring

CSS = """
:root {
  --bg: #000000;
  --panel: #0a0a0a;
  --panel-2: #0d0d0d;
  --line: #1e2836;
  --text: #e6edf6;
  --muted: #7d8ea6;
  --accent: #3ddc97;
  --critical: #ff4d4f;
  --high: #ff8a3d;
  --medium: #ffd43b;
  --low: #4dabf7;
  --info: #8d9bb0;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
  font-size: 14px;
  line-height: 1.55;
  padding: 34px 22px 60px;
}
.wrap { max-width: 1080px; margin: 0 auto; }
.mono { font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace; }
header { display: flex; align-items: flex-start; justify-content: space-between; gap: 20px; padding-bottom: 22px; border-bottom: 1px solid var(--line); }
.brand { display: flex; align-items: center; gap: 14px; }
h1 { font-size: 20px; letter-spacing: -0.2px; }
.sub { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
.target { text-align: right; }
.target .label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 1.4px; }
.target .value { font-size: 17px; font-weight: 600; color: var(--accent); }
section { margin-top: 26px; }
h2 { font-size: 12px; text-transform: uppercase; letter-spacing: 1.5px; color: var(--muted); margin-bottom: 12px; font-weight: 600; }
.overview { display: grid; grid-template-columns: 260px 1fr; gap: 16px; align-items: start; }
.risk { background: var(--panel); border: 1px solid var(--line); border-radius: 14px; padding: 20px; display: flex; flex-direction: column; gap: 12px; }
.risk .score { font-size: 52px; font-weight: 800; line-height: 1; letter-spacing: -2px; }
.risk .grade { color: var(--muted); font-size: 12px; letter-spacing: 1px; text-transform: uppercase; }
.bar { height: 6px; border-radius: 99px; background: #1a2331; overflow: hidden; }
.bar span { display: block; height: 100%; border-radius: 99px; background: linear-gradient(90deg, #3ddc97, #ffd43b, #ff4d4f); }
.counts { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; }
.count { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 14px 12px; }
.count .n { font-size: 24px; font-weight: 700; }
.count .k { font-size: 10.5px; text-transform: uppercase; letter-spacing: 1.2px; color: var(--muted); margin-top: 2px; }
.facts { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; align-content: start; }
.fact { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 12px 14px; }
.fact .k { color: var(--muted); font-size: 10.5px; text-transform: uppercase; letter-spacing: 1.1px; }
.fact .v { font-size: 13.5px; margin-top: 3px; word-break: break-word; }
table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: 12px; overflow: hidden; }
th { text-align: left; font-size: 10.5px; text-transform: uppercase; letter-spacing: 1.2px; color: var(--muted); padding: 11px 14px; background: var(--panel-2); border-bottom: 1px solid var(--line); font-weight: 600; }
td { padding: 11px 14px; border-bottom: 1px solid var(--line); font-size: 13px; vertical-align: top; }
tr:last-child td { border-bottom: none; }
td.mono, th.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
.pill { display: inline-block; padding: 2px 9px; border-radius: 99px; font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.9px; }
.critical { color: var(--critical); background: rgba(255,77,79,0.12); border: 1px solid rgba(255,77,79,0.35); }
.high { color: var(--high); background: rgba(255,138,61,0.12); border: 1px solid rgba(255,138,61,0.35); }
.medium { color: var(--medium); background: rgba(255,212,59,0.12); border: 1px solid rgba(255,212,59,0.35); }
.low { color: var(--low); background: rgba(77,171,247,0.12); border: 1px solid rgba(77,171,247,0.35); }
.info { color: var(--info); background: rgba(141,155,176,0.12); border: 1px solid rgba(141,155,176,0.3); }
.finding { background: var(--panel); border: 1px solid var(--line); border-left: 3px solid var(--line); border-radius: 10px; padding: 13px 16px; margin-bottom: 9px; }
.finding.high { border-left-color: var(--high); }
.finding.medium { border-left-color: var(--medium); }
.finding.low { border-left-color: var(--low); }
.finding.critical { border-left-color: var(--critical); }
.finding .head { display: flex; align-items: center; gap: 10px; justify-content: space-between; }
.finding .title { font-weight: 600; font-size: 13.5px; }
.finding .detail { color: var(--muted); font-size: 12.5px; margin-top: 5px; }
.finding .evidence { margin-top: 8px; background: #050505; border: 1px solid var(--line); border-radius: 8px; padding: 8px 10px; font-size: 12px; color: #9fb2c8; word-break: break-all; }
.cvss { display: inline-block; padding: 1px 7px; border-radius: 6px; background: #121212; border: 1px solid var(--line); color: var(--muted); font-size: 10.5px; letter-spacing: 0.5px; }
.fix { margin-top: 8px; font-size: 12.5px; color: #9fb2c8; }
.fix b { color: var(--accent); font-weight: 600; }
.conf { display: inline-block; padding: 1px 7px; border-radius: 6px; font-size: 10px; letter-spacing: 0.6px; text-transform: uppercase; border: 1px solid var(--line); color: var(--muted); }
.bucket { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 14px 16px; margin-bottom: 10px; }
.bucket h3 { font-size: 12px; letter-spacing: 1.2px; text-transform: uppercase; color: var(--muted); margin-bottom: 8px; font-weight: 600; }
.bucket ul { list-style: none; }
.bucket li { padding: 4px 0 4px 16px; position: relative; font-size: 12.5px; }
.bucket li:before { content: "·"; position: absolute; left: 2px; color: var(--accent); }
.empty { color: var(--muted); font-size: 12.5px; padding: 14px; border: 1px dashed var(--line); border-radius: 10px; }
footer { margin-top: 36px; padding-top: 18px; border-top: 1px solid var(--line); color: var(--muted); font-size: 11.5px; display: flex; justify-content: space-between; gap: 16px; flex-wrap: wrap; }
.tag { color: var(--accent); }
"""


def _esc(value):
    return html.escape(str(value if value is not None else ""))


def _counts(counts):
    cells = []
    for level in ("critical", "high", "medium", "low", "info"):
        cells.append(
            f'<div class="count"><div class="n {level}">{counts.get(level, 0)}</div>'
            f'<div class="k">{level}</div></div>'
        )
    return "".join(cells)


def _facts(pairs):
    rows = []
    for key, value in pairs:
        rows.append(f'<div class="fact"><div class="k">{_esc(key)}</div><div class="v">{_esc(value)}</div></div>')
    return "".join(rows)


def _table(headers, rows, mono_columns=(), empty="nothing found"):
    if not rows:
        return f'<div class="empty">{_esc(empty)}</div>'
    head = "".join(
        f'<th class="{"mono" if index in mono_columns else ""}">{_esc(name)}</th>'
        for index, name in enumerate(headers)
    )
    body = []
    for row in rows:
        cells = "".join(
            f'<td class="{"mono" if index in mono_columns else ""}">{cell}</td>'
            for index, cell in enumerate(row)
        )
        body.append(f"<tr>{cells}</tr>")
    return f'<table><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table>'


def cvss_label(finding):
    if finding.get("cvss") is None:
        return "not scored"
    return f'{finding["cvss"]} {finding.get("cvss_rating", "")} · {finding.get("cvss_vector", "")}'


def _confidence(result):
    buckets = {"confirmed": [], "potential": [], "informational": [], "not verified": []}
    for finding in scoring.sorted_findings(result["findings"]):
        confidence = finding.get("confidence", "confirmed")
        if finding.get("cvss") is None:
            buckets["informational"].append(f'{finding["title"]} ({finding["module"]})')
        elif confidence == "potential":
            buckets["potential"].append(f'{finding["title"]} — {finding.get("cvss_vector", "")}')
        else:
            buckets["confirmed"].append(f'{finding["title"]} ({finding["cvss"]} {finding.get("cvss_rating", "")})')
    buckets["not verified"] = list(result.get("limits", []))
    blocks = []
    for name in ("confirmed", "potential", "informational", "not verified"):
        items = buckets[name]
        body = "".join(f"<li>{_esc(item)}</li>" for item in items) or "<li>none</li>"
        blocks.append(f'<div class="bucket"><h3>{name} ({len(items)})</h3><ul>{body}</ul></div>')
    return "".join(blocks)


def _findings(findings):
    if not findings:
        return '<div class="empty">No issues matched the enabled checks.</div>'
    blocks = []
    for finding in findings:
        blocks.append(
            f'<div class="finding {finding["severity"]}">'
            f'<div class="head"><span class="title">{_esc(finding["title"])}</span>'
            f'<span class="conf">{_esc(finding.get("confidence", "confirmed"))}</span>'
            f'<span class="cvss mono">{_esc(cvss_label(finding))}</span>'
            f'<span class="pill {finding["severity"]}">{finding["severity"]}</span></div>'
            f'<div class="detail">{_esc(finding["detail"])}</div>'
            f'<div class="evidence mono">{_esc(finding["evidence"])}</div>'
            + (f'<div class="detail"><b>impact</b> {_esc(finding.get("impact"))}</div>' if finding.get("impact") else "")
            + f'<div class="fix"><b>fix</b> {_esc(finding.get("remediation", ""))}</div>'
            f"</div>"
        )
    return "".join(blocks)


def render_html(result):
    risk = result["risk"]
    tls = result.get("tls") or {}
    tls_rows = [
        ["Method", tls.get("method", "not run")],
        ["Configuration grade", f'{tls.get("configuration", {}).get("grade", "-")} ({tls.get("configuration", {}).get("points", 0)}/{tls.get("configuration", {}).get("max", 0)})'],
        ["Certificate grade", f'{tls.get("certificate", {}).get("grade", "-")} ({tls.get("certificate", {}).get("points", 0)}/3)'],
        ["Protocols accepted", ", ".join(label for label, on in (tls.get("protocols") or {}).items() if on) or "none"],
        ["Weak cipher suites", ", ".join(tls.get("weak_ciphers", [])) or "none accepted"],
        ["Certificate subject", (tls.get("certificate") or {}).get("subject", {}).get("commonName", "") or "-"],
        ["Issuer", (tls.get("certificate") or {}).get("issuer", {}).get("organizationName", "") or "-"],
        ["Expires", (tls.get("certificate") or {}).get("not_after", "") or "-"],
        ["Days left", str(tls.get("days_left", "-"))],
        ["Hostname covered", "yes" if tls.get("hostname_matched") else "no"],
        ["TLS grade", f'{tls.get("grade", "-")} ({tls.get("points", 0)}/8)'],
    ]
    service_rows = [
        [
            f'<span class="mono">{row["port"]}</span>',
            _esc(row["service"]),
            _esc(" ".join(part for part in (row.get("product"), row.get("version")) if part) or "-"),
            f'<span class="mono">{_esc(row["banner"][:80] or "-")}</span>',
        ]
        for row in result["ports"]
    ]
    web = result.get("web") or {}
    web_rows = [
        ["Technologies", ", ".join(web.get("technologies", [])) or "-"],
        ["Edge / WAF", ", ".join(web.get("cdn", [])) or "none detected"],
        ["Versions seen", ", ".join(web.get("versions", [])[:6]) or "-"],
        ["Cookies", ", ".join(f'{c["name"]}({"/".join(flag for flag, on in (("S", c["secure"]), ("H", c["httponly"]), ("X", bool(c["samesite"]))) if on) or "none"})' for c in web.get("cookies", [])) or "none set"],
        ["Methods", web.get("methods", {}).get("allow") or "not advertised"],
        ["robots.txt", f'{len(web.get("robots", {}).get("disallow", []))} path(s)' if web.get("robots", {}).get("present") else "absent"],
        ["sitemap.xml", f'{web.get("sitemap", {}).get("urls", 0)} url(s)' if web.get("sitemap", {}).get("present") else "absent"],
        ["Paths found", str(len(web.get("paths", [])))],
    ]
    bucket_rows = [
        [f'<span class="mono">{row["bucket"]}</span>', str(row["status"]), _esc(row["state"])]
        for row in result.get("buckets", [])
        if row.get("state") != "free"
    ]
    host_rows = []
    for host in result["hosts"]:
        host_rows.append(
            [
                f'<span class="mono">{_esc(host["host"])}</span>',
                _esc(host["status"] or "no response"),
                _esc(", ".join(host["technologies"]) or "-"),
                _esc((host.get("tls") or {}).get("issuer") or "-"),
                _esc(host["title"][:70] or "-"),
            ]
        )
    port_rows = [
        [f'<span class="mono">{row["port"]}</span>', _esc(row["service"]), _esc(row["banner"] or "-")]
        for row in result["ports"]
    ]
    sub_rows = [
        [
            f'<span class="mono">{_esc(row["name"])}</span>',
            f'<span class="mono">{_esc(", ".join(row["addresses"]) or "no A/AAAA")}</span>',
        ]
        for row in result["subdomains"]["resolved"]
    ]
    takeover_rows = [
        [
            f'<span class="mono">{_esc(row["host"])}</span>',
            f'<span class="mono">{_esc(row["chain"][-1]["to"] if row["chain"] else "-")}</span>',
            _esc(row["service"] or "-"),
            f'<span class="pill {"high" if row["dangling"] else "info"}">{"dangling" if row["dangling"] else "clean"}</span>',
        ]
        for row in result["takeover"]["checked"]
    ]
    auth = result.get("authorization") or {}
    auth_scope = auth.get("scope") or {}
    auth_rate = auth.get("rate") or {}
    auth_requests = auth.get("requests") or {}
    auth_facts = [
        ("Scope file", auth_scope.get("file", "-")),
        ("In-scope entries", str(auth_scope.get("in_scope_rules", 0))),
        ("Out-of-scope entries", str(auth_scope.get("out_of_scope_rules", 0))),
        ("Requests per second", str(auth_rate.get("requests_per_second", "-"))),
        ("Requests per host", str(auth_rate.get("host_concurrency", "-"))),
        ("Delay on the same host", f'{auth_rate.get("host_delay_seconds", "-")}s'),
        ("Requests issued", str(auth_requests.get("requests_issued", "-"))),
        ("Slow mode", "on" if auth_rate.get("slow_mode") else "off"),
        ("Run started", auth.get("started_at", "-")),
        ("Run finished", auth.get("finished_at", "-")),
    ]
    scope_rows = [[f'<span class="mono">{_esc(item)}</span>', "in scope"] for item in auth_scope.get("in_scope", [])]
    scope_rows += [
        [f'<span class="mono">{_esc(item)}</span>', '<span class="pill high">out of scope</span>']
        for item in auth_scope.get("out_of_scope", [])
    ]
    skip_rows = [
        [f'<span class="mono">{_esc(row.get("host", ""))}</span>', _esc(row.get("source", ""))]
        for row in auth.get("out_of_scope_skipped", [])
    ]
    wildcard = result["subdomains"].get("wildcard") or {}
    if wildcard.get("wildcard"):
        subdomain_note = (
            f"Wildcard DNS is on: every name under {result['target']} resolves to "
            f"{', '.join(wildcard['addresses'])}, so wordlist hits carry no information. "
            "No real subdomain stood out."
        )
    else:
        subdomain_note = "No subdomain surfaced from the passive sources or the wordlist."
    dns_rows = []
    for record_type, values in result["dns"].items():
        for value in values:
            dns_rows.append([f'<span class="mono">{_esc(record_type)}</span>', f'<span class="mono">{_esc(value)}</span>'])
    tls = (result["hosts"][0].get("tls") if result["hosts"] else None) or {}
    facts = [
        ("IPv4", ", ".join(result["dns"].get("A", [])) or "none"),
        ("IPv6", ", ".join(result["dns"].get("AAAA", [])) or "none"),
        ("HTTP status", result["hosts"][0]["status"] if result["hosts"] else "n/a"),
        ("Server", (result["hosts"][0]["headers"].get("server") if result["hosts"] else "") or "hidden"),
        ("TLS issuer", tls.get("issuer") or "n/a"),
        ("TLS expires", tls.get("expires") or "n/a"),
        ("TLS protocol", tls.get("protocol") or "n/a"),
        ("Names found", len(result["subdomains"]["names"])),
        ("Port profile", result.get("port_profile", "-")),
        ("Ports tested", len(result["ports_tested"])),
        ("Duration", f'{result["duration"]}s'),
    ]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SMRecon report - {_esc(result["target"])}</title>
<style>{CSS}</style></head>
<body><div class="wrap">
<header>
  <div class="brand">
    <div><h1>SMRecon</h1><div class="sub">authorized reconnaissance report &middot; MIT &middot; Mohamed Abualsaud SM</div></div>
  </div>
  <div class="target"><div class="label">Target</div><div class="value mono">{_esc(result["target"])}</div>
  <div class="sub mono">{_esc(result["started_at"])}</div></div>
</header>

<section><h2>Authorization and rate</h2>
  <div class="facts">{_facts(auth_facts)}</div>
  <div style="margin-top:10px">{_table(["Scope entry", "Rule"], scope_rows, (0,), "the scope file lists no entry")}</div>
</section>

<section>
  <div class="overview">
    <div class="risk">
      <div class="grade">Risk score</div>
      <div class="score">{risk["score"]}</div>
      <div class="bar"><span style="width:{max(2, risk["score"])}%"></span></div>
      <div class="grade">grade {risk["grade"]} &middot; {len(result["findings"])} finding(s)</div>
    </div>
    <div>
      <div class="counts">{_counts(risk["counts"])}</div>
      <div class="facts" style="margin-top:10px">{_facts(facts)}</div>
    </div>
  </div>
</section>

<section><h2>Findings</h2>{_findings(scoring.sorted_findings(result["findings"]))}</section>

<section><h2>Assessment Confidence &amp; Limitations</h2>
{_confidence(result)}
</section>

<section><h2>Out of scope - not touched</h2>
{_table(["Host", "Found by"], skip_rows, (0,), "Nothing outside the scope file surfaced during this run.")}
</section>

<section><h2>Hosts</h2>
{_table(["Host", "Status", "Technologies", "TLS issuer", "Title"], host_rows, (0,))}
</section>

<section><h2>TLS audit</h2>
{_table(["Check", "Value"], tls_rows, (), "no TLS data")}
</section>

<section><h2>Open ports and services</h2>
{_table(["Port", "Service", "Banner"], port_rows, (0,), "No open port among the tested set.")}
</section>

<section><h2>Web surface</h2>
{_table(["Item", "Value"], web_rows, (), "web surface not collected")}
</section>

<section><h2>Cloud bucket checks</h2>
{_table(["Bucket", "Status", "State"], bucket_rows, (0,), "No bucket name of interest responded.")}
</section>

<section><h2>Subdomain surface</h2>
{_table(["Name", "Addresses"], sub_rows, (0, 1), subdomain_note)}
</section>

<section><h2>Takeover check</h2>
{_table(["Host", "CNAME target", "Service", "State"], takeover_rows, (0, 1), "No host had a CNAME to test.")}
</section>

<section><h2>DNS records</h2>
{_table(["Type", "Value"], dns_rows, (0, 1), "No records returned.")}
</section>

<footer>
  <div>Generated by SMRecon {_esc(result["version"])} for <span class="tag">{_esc(result["target"])}</span>. Run only against hosts you are authorized to test.</div>
  <div class="mono">{_esc(result["finished_at"])}</div>
</footer>
</div></body></html>
"""


def write(result, output_dir, console=None):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe_target = result["target"].replace(".", "_")
    json_path = output_dir / f"smrecon-{safe_target}-{stamp}.json"
    html_path = output_dir / f"smrecon-{safe_target}-{stamp}.html"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    html_path.write_text(render_html(result), encoding="utf-8")
    if console:
        console.ok(f"json report: {json_path}")
        console.ok(f"html report: {html_path}")
    pdf_path = pdfreport.write(result, output_dir, console, stamp)
    return {"json": str(json_path), "html": str(html_path), "pdf": pdf_path}
