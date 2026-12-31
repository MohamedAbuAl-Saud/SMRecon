import argparse
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from modules import dnsclient, dnsenum, findings, ports, probe, report, scoring, takeover, tlsaudit, vulns, webscan
from modules.config import Config
from modules.console import Console
from modules.scope import ScopeError, check_scope

VERSION = "2.0.0"


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="smrecon",
        description="SMRecon - authorized reconnaissance for a host you own.",
    )
    parser.add_argument("-t", "--target", help="host to test, for example example.com")
    parser.add_argument("--full-ports", action="store_true", help="sweep all 65535 TCP ports instead of the top set")
    parser.add_argument("--port-range", help="custom range such as 1-1024 or 80,443,8000-8100")
    parser.add_argument("--no-ports", action="store_true", help="skip the TCP port scan")
    parser.add_argument("--no-subdomains", action="store_true", help="skip subdomain enumeration")
    parser.add_argument("--no-web", action="store_true", help="skip the web surface checks")
    parser.add_argument("--no-cloud", action="store_true", help="skip the bucket checks")
    parser.add_argument("--output-dir", help="where to write the reports")
    parser.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    return parser.parse_args(argv)


def expand_ports(spec):
    result = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            low, _, high = part.partition("-")
            if low.isdigit() and high.isdigit():
                result.extend(range(int(low), min(65535, int(high)) + 1))
        elif part.isdigit():
            result.append(int(part))
    return sorted({port for port in result if 0 < port < 65536})


def main(argv=None):
    args = parse_args(argv)
    config = Config()
    console = Console(args.color)

    target = args.target or config.get("TARGET", "")
    if not target:
        console.fail("no target given, pass -t or set TARGET in .env")
        return 2

    allowed = config.get_list("ALLOWED_TARGETS", target)
    try:
        host = check_scope(target, allowed)
    except ScopeError as error:
        console.fail(str(error))
        return 2

    servers = config.get_list("DNS_SERVERS", "1.1.1.1,8.8.8.8")
    timeout = config.get_float("TIMEOUT", 6.0)
    threads = config.get_int("THREADS", 12)
    user_agent = config.get("USER_AGENT", f"SMRecon/{VERSION}")
    max_body = config.get_int("MAX_BODY_BYTES", 200000)
    max_redirects = config.get_int("MAX_REDIRECTS", 5)
    output_dir = Path(args.output_dir) if args.output_dir else Path(config.get("OUTPUT_DIR", "output"))
    port_timeout = config.get_float("PORT_TIMEOUT", 1.5)
    max_probe_hosts = config.get_int("MAX_PROBE_HOSTS", 25)
    tcp_threads = config.get_int("TCP_THREADS", 200)
    tcp_rate = config.get_float("TCP_RATE", 0)
    full_timeout = config.get_float("FULL_SWEEP_TIMEOUT", 0.7)
    web_rate = config.get_float("WEB_RATE", 20)
    udp_ports = [int(item) for item in config.get_list("UDP_PORTS", "53,123,1900") if item.isdigit()]
    perm_words = config.get_list("SUBDOMAIN_WORDS", "dev,staging,api,app,test,beta,admin,portal,cdn,static")

    if args.port_range:
        port_list = expand_ports(args.port_range)
        profile = f"range {args.port_range}"
    elif args.full_ports:
        port_list = list(range(1, 65536))
        profile = "full 65535"
    else:
        port_list = sorted(set(ports.TOP_PORTS + [int(item) for item in config.get_list("PORTS", "") if item.isdigit()]))
        profile = f"top {len(port_list)}"

    collector = findings.Collector()
    started = datetime.now()
    console.splash(
        VERSION,
        "authorized reconnaissance",
        ["Mohamed Abualsaud SM", "MIT license", "python 3.8+"],
    )
    console.info(f"target: {host}")
    console.info(f"scope: {', '.join(allowed)}")
    console.info(f"threads {threads} - timeout {timeout}s - dns {', '.join(servers)}")

    steps = 7
    result = {
        "tool": "SMRecon",
        "version": VERSION,
        "target": host,
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": "",
        "duration": 0,
        "scope": allowed,
        "threads": threads,
        "port_profile": profile,
        "dns": {},
        "zone_transfer": {},
        "subdomains": {"names": [], "by_source": {}, "errors": [], "resolved": [], "brute": {}},
        "hosts": [],
        "tls": {},
        "ports": [],
        "ports_tested": [],
        "udp_ports": [],
        "web": {},
        "buckets": [],
        "takeover": {"checked": [], "findings": []},
        "findings": [],
        "risk": {},
    }

    console.step(1, steps, "DNS records and zone transfer")
    result["dns"] = dnsenum.records(host, servers, timeout)
    for record_type, values in result["dns"].items():
        console.ok(f"{record_type}: {', '.join(values) if values else 'none'}")
    zone = dnsclient.axfr(host, servers, timeout)
    result["zone_transfer"] = {
        "nameservers": zone["nameservers"],
        "attempts": zone["attempts"],
        "records": len(zone["records"]),
    }
    if zone["records"]:
        console.warn(f"zone transfer accepted by {zone['answered_by']} ({len(zone['records'])} records)")
        collector.add(
            "DNS zone transfer allowed",
            "dns",
            host,
            "Any host on the internet can copy the whole zone, which lists every name you own",
            f"AXFR {host} @ {zone['answered_by']} -> {len(zone['records'])} records",
            "Restrict AXFR to the secondary nameservers by IP.",
            cvss=5.3,
        )
    else:
        outcome = zone["attempts"][0]["outcome"] if zone["attempts"] else "no nameserver found"
        console.ok(f"zone transfer refused ({outcome})")

    names = []
    if not args.no_subdomains:
        console.step(2, steps, "Subdomain enumeration")
        wildcard = dnsenum.wildcard(host, servers, timeout)
        result["subdomains"]["wildcard"] = wildcard
        wildcard_addresses = set(wildcard["addresses"])
        if wildcard["wildcard"]:
            console.warn(f"wildcard DNS: every name under {host} answers ({', '.join(wildcard['addresses'])})")
            collector.add(
                "Wildcard DNS on the target name",
                "dns",
                host,
                "The platform answers for any name under this host, so brute force proves nothing; certificate transparency names stay the only real signal",
                f'{wildcard["name"]} -> {", ".join(wildcard["addresses"])}',
                "Keep the wildcard only if the platform needs it, and watch certificate issuance for names you did not create.",
                cvss=0.0,
            )
        sources = config.get_list("PASSIVE_SOURCES", "crt.sh,certspotter,hackertarget")
        harvest = dnsenum.harvest(host, sources, timeout, user_agent, console)
        result["subdomains"].update({"by_source": harvest["by_source"], "errors": harvest["errors"]})
        collected = set(harvest["names"])
        if wildcard["wildcard"]:
            console.note("wordlist skipped: every name answers, so a hit would prove nothing")
            result["subdomains"]["brute"] = {"names": [], "tested": 0, "skipped": "wildcard dns"}
        else:
            brute = dnsenum.brute(
                host,
                config.get_path("WORDLIST", "wordlists/subdomains.txt"),
                perm_words,
                servers,
                threads,
                timeout,
                wildcard_addresses,
                console,
            )
            result["subdomains"]["brute"] = brute
            collected.update(brute["names"])
            if brute["names"] and perm_words:
                generated = dnsenum.permutations(brute["names"], perm_words[:6])
                result["subdomains"]["permutations"] = len(generated)
        resolved = dnsenum.resolve_all(sorted(collected), servers, threads, timeout) if collected else []
        real = []
        for row in resolved:
            if row["name"] == host:
                continue
            if wildcard_addresses and set(row["addresses"]) and set(row["addresses"]) <= wildcard_addresses:
                continue
            real.append(row)
        result["subdomains"]["resolved"] = real
        result["subdomains"]["names"] = [row["name"] for row in real]
        names = result["subdomains"]["names"]
        if not real:
            console.warn("no real subdomain outside the wildcard")
    else:
        console.step(2, steps, "Subdomain enumeration (skipped)")

    console.step(3, steps, "Ports and services")
    if args.no_ports:
        console.info("skipped")
    else:
        scan_timeout = full_timeout if len(port_list) > 2000 else port_timeout
        scan_threads = tcp_threads if len(port_list) > 2000 else max(threads, 40)
        result["ports_tested"] = port_list
        result["ports"] = ports.scan(host, port_list, scan_timeout, scan_threads, tcp_rate, user_agent, console, profile)
        for row in result["ports"]:
            label = " ".join(part for part in (row["service"], row["product"], row["version"]) if part)
            console.ok(f'{row["port"]}/{label} {row["banner"][:52]}')
        if not result["ports"]:
            console.warn("no open port among the tested set")
        if udp_ports:
            result["udp_ports"] = ports.scan_udp(host, udp_ports, max(2.0, port_timeout))
            for row in result["udp_ports"]:
                console.ok(f'{row["port"]}/udp {row["service"]} {row["banner"][:40]}')
            if not result["udp_ports"]:
                console.note("no UDP answer on the tested ports")

    console.step(4, steps, "HTTP, TLS and certificate")
    probe_targets = [host] + [name for name in names if name != host][: max(0, max_probe_hosts - 1)]
    discovered = []
    for row in result["ports"]:
        if row["port"] in ports.TLS_PORTS:
            discovered.append((True, row["port"]))
        elif row["port"] in ports.HTTP_PORTS or "HTTP" in row["banner"].upper():
            discovered.append((False, row["port"]))
        else:
            discovered.append((False, row["port"]))
    seen = set()
    http_candidates = [item for item in discovered if not (item in seen or seen.add(item))]
    if not http_candidates:
        http_candidates = [(True, 443), (False, 80)]
    options = {
        "timeout": timeout,
        "user_agent": user_agent,
        "max_body": max_body,
        "max_redirects": max_redirects,
        "threads": threads,
        "rate": web_rate,
        "candidates": http_candidates,
    }
    for name in probe_targets:
        row = probe.inspect(name, options)
        result["hosts"].append(row)
        collector.extend(row["findings"])
        if row["status"]:
            console.ok(f"{name} -> {row['status']} {row['reason']} | {row['title'][:56] or 'no title'}")
        else:
            console.warn(f"{name} -> no HTTP answer ({row['error']})")
    first = result["hosts"][0] if result["hosts"] else {}
    base_url = first.get("url") or f"https://{host}/"
    options["base"] = {
        "scheme": first.get("scheme") or ("https" if base_url.startswith("https") else "http"),
        "port": first.get("port") or (443 if base_url.startswith("https") else 80),
    }
    console.note(f"base: {base_url} ({options['base']['scheme']}/{options['base']['port']})")
    tls_port = options["base"]["port"] if options["base"]["scheme"] == "https" else next(
        (row["port"] for row in result["ports"] if row["port"] in ports.TLS_PORTS), 443
    )
    tls_available = options["base"]["scheme"] == "https" or any(row["port"] in ports.TLS_PORTS for row in result["ports"])
    tls = (
        tlsaudit.audit(host, timeout, port=tls_port, hsts="strict-transport-security" in first.get("headers", {}))
        if tls_available
        else {"enabled": False}
    )
    result["tls"] = tls
    if tls.get("enabled") is False:
        console.warn("no TLS on this host, certificate checks skipped")
    else:
        console.ok(f"tls grade {tls['grade']} ({tls['points']}/8)")
    if tls.get("enabled") is not False:
        console.note("protocols: " + ", ".join(label for label, on in tls["protocols"].items() if on))
    if tls.get("days_left") is not None:
        console.note(f"certificate expires in {tls['days_left']} days")
    if tls.get("protocols", {}).get("TLSv1.0") or tls.get("protocols", {}).get("TLSv1.1"):
        collector.add(
            "Legacy TLS versions accepted",
            "tls",
            host,
            "TLS 1.0 and 1.1 are deprecated and allow downgrade attacks",
            "accepted: " + ", ".join(label for label in ("TLSv1.0", "TLSv1.1") if tls["protocols"].get(label)),
            "Set the minimum TLS version to 1.2.",
            cvss=5.9,
        )
    if tls.get("weak_ciphers"):
        collector.add(
            "Weak cipher suites accepted",
            "tls",
            host,
            "Legacy ciphers such as 3DES or RC4 can be broken with enough traffic",
            "accepted: " + ", ".join(tls["weak_ciphers"]),
            "Remove RC4, 3DES, NULL and EXPORT suites from the server configuration.",
            cvss=5.9,
        )
    certificate = tls.get("certificate") or {}
    if tls.get("enabled") is not False and not certificate.get("valid"):
        collector.add(
            "TLS certificate did not validate",
            "tls",
            host,
            "The certificate chain or the hostname did not pass validation, so every visitor sees a warning",
            (certificate.get("error") or "validation failed")[:200],
            "Install a certificate that covers this exact hostname and serves the full chain.",
            cvss=7.5,
        )
    elif tls.get("days_left") is not None and tls["days_left"] < 30:
        collector.add(
            "TLS certificate expires soon",
            "tls",
            host,
            "The certificate expires in less than a month and nothing renews it visibly",
            f"notAfter {certificate.get('not_after')} ({tls['days_left']} days)",
            "Renew the certificate and confirm automatic renewal.",
            cvss=4.0,
        )
    if tls.get("hostname_matched") is False:
        collector.add(
            "Certificate does not cover the hostname",
            "tls",
            host,
            "The certificate is valid but issued for different names",
            "sans: " + ", ".join(certificate.get("sans", [])[:6]),
            "Issue a certificate that lists this hostname.",
            cvss=6.5,
        )

    console.step(5, steps, "Web surface")
    if args.no_web:
        console.info("skipped")
    else:
        result["web"] = webscan.analyze(host, options, collector, console)
        web = result["web"]
        if web.get("technologies"):
            console.ok("stack: " + ", ".join(web["technologies"]))
        if web.get("cdn"):
            console.ok("edge: " + ", ".join(web["cdn"]))
        console.note(f'cookies {len(web.get("cookies", []))} - paths found {len(web.get("paths", []))}')
        if web.get("methods", {}).get("allow"):
            console.note("allow: " + web["methods"]["allow"])
        if web.get("robots", {}).get("present"):
            console.note(f'robots.txt lists {len(web["robots"]["disallow"])} path(s)')

    console.step(6, steps, "Takeover, cloud and version checks")
    takeover_hosts = [host] + [name for name in names if name != host][:max_probe_hosts]
    result["takeover"] = takeover.check(takeover_hosts, servers, timeout, user_agent, console)
    collector.extend(result["takeover"]["findings"])
    if not result["takeover"]["findings"]:
        console.ok("no dangling CNAME found")
    if not args.no_cloud and not host.replace(".", "").isdigit():
        result["buckets"] = vulns.check_buckets(host, timeout, user_agent, collector, console)
        console.ok(f'{len(result["buckets"])} bucket name(s) checked')
    elif not args.no_cloud:
        console.note("bucket checks skipped: the target is an address, not a name")
    vulns.check_services(host, result["ports"], collector)
    hints = vulns.check_versions(host, result["ports"], collector)
    if hints:
        console.warn("version hints: " + ", ".join(sorted(set(hints))))
    else:
        console.ok("no version matched the CVE hint table")

    console.step(7, steps, "Scoring and reports")
    result["findings"] = scoring.merge(collector.as_list())
    result["risk"] = scoring.summarize(result["findings"])
    counts = result["risk"]["counts"]
    console.ok(
        f'cvss total {result["risk"]["cvss_total"]} - score {result["risk"]["score"]}/100 grade {result["risk"]["grade"]} '
        f'(critical {counts["critical"]}, high {counts["high"]}, medium {counts["medium"]}, low {counts["low"]}, info {counts["info"]})'
    )
    finished = datetime.now()
    result["finished_at"] = finished.isoformat(timespec="seconds")
    result["duration"] = round((finished - started).total_seconds(), 1)
    paths = report.write(result, output_dir, console)

    console.write()
    console.write(console.paint("-" * console.width, "cyan"))
    console.write(f'  target {console.paint(host, "bold")} - {len(result["findings"])} finding(s) - {result["duration"]}s')
    console.write(f'  risk {console.paint(str(result["risk"]["score"]) + "/100", "yellow")} grade {console.paint(result["risk"]["grade"], "green")}')
    console.write(f'  html {paths["html"]}')
    console.write(f'  pdf  {paths["pdf"]}')
    console.write(console.paint("-" * console.width, "cyan"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
