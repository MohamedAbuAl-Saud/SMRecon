import argparse
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from modules import dnsclient, dnsenum, findings, limiter, net, ports, probe, report, scoring, scope, takeover, tlsaudit, vulns, webscan
from modules.config import Config
from modules.console import Console

VERSION = "2.3.0"

DESCRIPTION = """SMRecon - authorized reconnaissance for a host you own.

Nothing runs without an authorization file. The scope file lists the hosts you
may test and the hosts you may not; anything outside it is skipped and recorded
instead of touched. DNS answers are pinned to approved addresses, private and
loopback ranges are refused, redirects cannot leave the host, and every request
passes the same rate governor."""

EPILOG = """examples:
  python smrecon.py                       open the interactive menu
  python smrecon.py -t example.com        top ports, subdomains, web, cloud
  python smrecon.py -t example.com --full-ports
  python smrecon.py -t example.com --port-range 1-1024
  python smrecon.py -t example.com --no-web --no-cloud
  python smrecon.py --slow                same scan, a quarter of the rate
  python smrecon.py --help                this page
  python smrecon.py --version

authorized use:
  Only scan hosts you own or have written permission to test. The run starts
  from the scope file: an in-scope list, an out-of-scope list that always wins,
  and nothing is touched outside it. Private addresses are refused unless
  ALLOW_PRIVATE_TARGETS is set for a local lab."""


def build_parser():
    parser = argparse.ArgumentParser(
        prog="smrecon",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        add_help=False,
    )
    general = parser.add_argument_group("general")
    general.add_argument("-h", "--help", action="help", help="show this help and exit")
    general.add_argument("--version", action="version", version=f"SMRecon {VERSION}", help="print the version and exit")

    target = parser.add_argument_group("target and scope")
    target.add_argument("-t", "--target", metavar="HOST", help="host to assess, for example example.com (default: TARGET in .env)")
    target.add_argument("--scope-file", metavar="PATH", help="authorization file with in-scope and out-of-scope hosts (default: SCOPE_FILE in .env, scope.txt)")
    target.add_argument("--allow-private", action="store_true", help="allow private and loopback addresses, for a local lab only (default: off)")

    scan = parser.add_argument_group("scan options")
    scan.add_argument("--full-ports", action="store_true", help="sweep all 65535 TCP ports (default: top ports)")
    scan.add_argument("--port-range", metavar="SPEC", help="custom ports, for example 1-1024 or 80,443,8000-8100")
    scan.add_argument("--no-ports", action="store_true", help="skip the TCP port scan")
    scan.add_argument("--no-subdomains", action="store_true", help="skip certificate transparency, wordlist and permutations")
    scan.add_argument("--no-web", action="store_true", help="skip headers, cookies, methods, paths, CORS and redirect checks")
    scan.add_argument("--no-cloud", action="store_true", help="skip the S3 bucket checks")
    scan.add_argument("--slow", action="store_true", help="quarter the request rate and widen the delay on the same host, for a fragile target")
    scan.add_argument("--threads", type=int, metavar="N", help="parallel workers for DNS and probes (default: THREADS in .env, 12)")
    scan.add_argument("--timeout", type=float, metavar="SECONDS", help="per request timeout (default: TIMEOUT in .env, 6)")

    output = parser.add_argument_group("output")
    output.add_argument("--output-dir", metavar="PATH", help="where the JSON, HTML and PDF reports are written (default: OUTPUT_DIR in .env, output)")
    output.add_argument("--color", choices=["auto", "always", "never"], default="auto", help="colour mode (default: auto, off when piped)")

    config = parser.add_argument_group("configuration")
    config.add_argument("--dns", metavar="SERVERS", help="comma separated resolvers (default: DNS_SERVERS in .env, 1.1.1.1,8.8.8.8)")
    return parser


def settings_from(args, config):
    target = args.target or config.get("TARGET", "")
    allow_private = args.allow_private or str(config.get("ALLOW_PRIVATE_TARGETS", "false")).lower() in ("1", "true", "yes")
    settings = {
        "target": target,
        "scope_file": args.scope_file or config.get("SCOPE_FILE", "scope.txt"),
        "slow": args.slow,
        "allow_private": allow_private,
        "no_ports": args.no_ports,
        "no_subdomains": args.no_subdomains,
        "no_web": args.no_web,
        "no_cloud": args.no_cloud,
        "full_ports": args.full_ports,
        "port_range": args.port_range or "",
        "threads": args.threads if args.threads is not None else config.get_int("THREADS", 12),
        "timeout": args.timeout if args.timeout is not None else config.get_float("TIMEOUT", 6.0),
        "dns": args.dns or config.get("DNS_SERVERS", "1.1.1.1,8.8.8.8"),
        "output_dir": args.output_dir or config.get("OUTPUT_DIR", "output"),
        "color": args.color,
    }
    return settings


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


def run_scan(settings, console):
    config = Config()
    host = settings["target"]
    timeout = settings["timeout"]
    threads = settings["threads"]
    user_agent = config.get("USER_AGENT", f"SMRecon/{VERSION}")
    max_body = config.get_int("MAX_BODY_BYTES", 200000)
    max_redirects = config.get_int("MAX_REDIRECTS", 5)
    output_dir = Path(settings["output_dir"])
    port_timeout = config.get_float("PORT_TIMEOUT", 1.5)
    max_probe_hosts = config.get_int("MAX_PROBE_HOSTS", 25)
    full_timeout = config.get_float("FULL_SWEEP_TIMEOUT", 0.7)
    rate = config.get_float("RATE_LIMIT", 15)
    concurrency = config.get_int("HOST_CONCURRENCY", 1)
    delay = config.get_float("HOST_DELAY", 0.15)
    slow_factor = config.get_float("SLOW_FACTOR", 4)
    udp_ports = [int(item) for item in config.get_list("UDP_PORTS", "53,123,1900") if item.isdigit()]
    perm_words = config.get_list("SUBDOMAIN_WORDS", "dev,staging,api,app,test,beta,admin,portal,cdn,static")

    try:
        authorized = scope.load(settings["scope_file"])
        host = authorized.check(host)
    except scope.ScopeError as error:
        console.fail(str(error))
        return None
    if settings["slow"]:
        rate = rate / slow_factor if rate else rate
        delay = delay * slow_factor
    governor = limiter.configure(rate, concurrency, delay)
    net.PINNER = net.Pinner(allow_private=settings["allow_private"])
    proxy_names = net.proxy_variables()
    servers = [item.strip() for item in settings["dns"].split(",") if item.strip()]

    if settings["port_range"]:
        port_list = expand_ports(settings["port_range"])
        profile = f'range {settings["port_range"]}'
    elif settings["full_ports"]:
        port_list = list(range(1, 65536))
        profile = "full 65535"
    else:
        port_list = sorted(set(ports.TOP_PORTS + [int(item) for item in config.get_list("PORTS", "") if item.isdigit()]))
        profile = f"top {len(port_list)}"

    collector = findings.Collector()
    started = datetime.now()
    console.splash(VERSION, "authorized reconnaissance", ["Mohamed Abualsaud SM", "MIT license", "python 3.8+"])
    console.info(f"target: {host}")
    described = authorized.describe()
    console.info(f"scope file: {described['file']} - {described['in_scope_rules']} in-scope, {described['out_of_scope_rules']} out-of-scope")
    console.info(f"rate: {rate} req/s, {concurrency} request per host, {delay}s between two requests to the same host")
    console.info(f"threads {threads} - timeout {timeout}s - dns {', '.join(servers)}")
    if proxy_names:
        console.warn(f"proxy variables present ({', '.join(proxy_names)}) and ignored: every connection goes to the pinned address")

    steps = 7
    result = {
        "authorization": {
            "scope": described,
            "rate": {
                "requests_per_second": rate,
                "host_concurrency": concurrency,
                "host_delay_seconds": delay,
                "slow_mode": bool(settings["slow"]),
            },
            "started_at": started.isoformat(timespec="seconds"),
            "finished_at": "",
            "requests": {},
            "out_of_scope_skipped": [],
        },
        "tool": "SMRecon",
        "version": VERSION,
        "target": host,
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": "",
        "duration": 0,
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
        "limits": [],
        "risk": {},
    }

    skipped = result["authorization"]["out_of_scope_skipped"]

    def authorized_host(name, source):
        if authorized.allows(name):
            return True
        skipped.append({"host": name, "source": source})
        return False

    console.step(1, steps, "Scope pin and DNS records")
    try:
        pinned = net.PINNER.resolve(host)
        console.ok(f"pinned {host} -> {', '.join(pinned)}")
    except net.ScopeViolation as error:
        console.fail(str(error))
        return 2
    result["scope"] = {"pinned": net.PINNER.pinned.get(host, []), "events": net.PINNER.events, "allow_private": settings["allow_private"]}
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
        )
    else:
        outcome = zone["attempts"][0]["outcome"] if zone["attempts"] else "no nameserver found"
        console.ok(f"zone transfer refused ({outcome})")

    names = []
    if not settings["no_subdomains"]:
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
        real = [row for row in real if authorized_host(row["name"], "subdomain enumeration")]
        result["subdomains"]["resolved"] = real
        result["subdomains"]["names"] = [row["name"] for row in real]
        names = result["subdomains"]["names"]
        if not real:
            console.warn("no real subdomain outside the wildcard")
    else:
        console.step(2, steps, "Subdomain enumeration (skipped)")

    console.step(3, steps, "Ports and services")
    if settings["no_ports"]:
        console.info("skipped")
    else:
        scan_timeout = full_timeout if len(port_list) > 2000 else port_timeout
        scan_threads = max(threads, 40)
        if len(port_list) > 2000:
            console.note(f"{len(port_list)} ports at {rate} req/s is about {round(len(port_list) / rate / 60)} min, the cap holds for every port")
        result["ports_tested"] = port_list
        result["ports"] = ports.scan(host, port_list, scan_timeout, scan_threads, user_agent, console, profile)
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
        )
    if tls.get("weak_ciphers"):
        collector.add(
            "Weak cipher suites accepted",
            "tls",
            host,
            "Legacy ciphers such as 3DES or RC4 can be broken with enough traffic",
            "accepted: " + ", ".join(tls["weak_ciphers"]),
            "Remove RC4, 3DES, NULL and EXPORT suites from the server configuration.",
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
        )
    elif tls.get("days_left") is not None and tls["days_left"] < 30:
        collector.add(
            "TLS certificate expires soon",
            "tls",
            host,
            "The certificate expires in less than a month and nothing renews it visibly",
            f"notAfter {certificate.get('not_after')} ({tls['days_left']} days)",
            "Renew the certificate and confirm automatic renewal.",
        )
    if tls.get("hostname_matched") is False:
        collector.add(
            "Certificate does not cover the hostname",
            "tls",
            host,
            "The certificate is valid but issued for different names",
            "sans: " + ", ".join(certificate.get("sans", [])[:6]),
            "Issue a certificate that lists this hostname.",
        )

    console.step(5, steps, "Web surface")
    if settings["no_web"]:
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
    if not settings["no_cloud"] and not host.replace(".", "").isdigit():
        result["buckets"] = vulns.check_buckets(host, timeout, user_agent, collector, console)
        console.ok(f'{len(result["buckets"])} bucket name(s) checked')
    elif not settings["no_cloud"]:
        console.note("bucket checks skipped: the target is an address, not a name")
    vulns.check_services(host, result["ports"], collector)
    hints = vulns.check_versions(host, result["ports"], collector)
    if hints:
        console.warn("version hints: " + ", ".join(sorted(set(hints))))
    else:
        console.ok("no version matched the CVE hint table")

    console.step(7, steps, "Scoring and reports")
    limits = list(collector.limits)
    if not result["ports_tested"]:
        limits.append("TCP port scan was skipped, so exposed services were not checked.")
    if result.get("tls", {}).get("enabled") is False:
        limits.append("The host did not serve TLS, so no protocol, cipher or certificate checks ran.")
    if result.get("web", {}).get("challenged"):
        limits.append("The edge answered with a bot challenge, so header, cookie and path checks did not reach the application.")
    if result["subdomains"].get("brute", {}).get("skipped"):
        limits.append("Subdomain brute force was skipped because the name has wildcard DNS; only certificate transparency names are trustworthy here.")
    if not settings["no_cloud"] and host.replace(".", "").isdigit():
        limits.append("Bucket checks need a name target, so they were skipped for this address.")
    if not result.get("udp_ports"):
        limits.append("No UDP port answered, which can also mean the network filters UDP rather than that the port is closed.")
    if skipped:
        limits.append(f"{len(skipped)} host(s) fell outside the scope file and were skipped without a request.")
    if proxy_names:
        limits.append(
            "Proxy environment variables were present and ignored: SMRecon opens raw sockets to the pinned address, so no HTTP library can route around it."
        )
    limits.append("Findings describe reachable behaviour at scan time; nothing was exploited and no authenticated area was tested.")
    result["limits"] = limits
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
    result["authorization"]["finished_at"] = result["finished_at"]
    result["authorization"]["requests"] = governor.summary()
    paths = report.write(result, output_dir, console)
    result["reports"] = paths

    console.write()
    console.write(console.paint("-" * console.width, "cyan"))
    console.write(f'  target {console.paint(host, "bold")} - {len(result["findings"])} finding(s) - {result["duration"]}s')
    console.write(f'  risk {console.paint(str(result["risk"]["score"]) + "/100", "yellow")} grade {console.paint(result["risk"]["grade"], "green")}')
    console.write(f'  html {paths["html"]}')
    console.write(f'  pdf  {paths["pdf"]}')
    console.write(console.paint("-" * console.width, "cyan"))

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    config = Config()
    if not argv:
        from modules.session import Session

        settings = settings_from(parser.parse_args([]), config)
        return Session(settings, parser, VERSION).run()
    args = parser.parse_args(argv)
    settings = settings_from(args, config)
    if not settings["target"]:
        parser.print_help()
        return 2
    console = Console(args.color)
    result = run_scan(settings, console)
    if result is None:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
