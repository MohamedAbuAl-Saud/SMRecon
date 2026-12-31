import re

from . import cve, findings, probe

BUCKET_SUFFIXES = ("", "-backup", "-backups", "-dev", "-staging", "-stage", "-assets", "-static", "-media", "-files", "-prod", "-test", "-old", "-archive")

EXPOSED_SERVICES = {
    21: (3.1, "FTP is reachable from the internet", "Plain FTP exposes credentials and data in transit.", "Close the port or replace the service with SFTP behind a VPN."),
    23: (7.5, "Telnet is reachable from the internet", "Telnet carries credentials in clear text.", "Disable Telnet entirely."),
    2375: (9.8, "Docker API is reachable without TLS", "An unauthenticated Docker socket hands over root on the host.", "Bind the Docker socket to localhost or a private network and require TLS client certificates."),
    3306: (5.3, "MySQL is reachable from the internet", "A database port open to the world invites brute force and version exploits.", "Restrict the port to the application's network."),
    3389: (5.3, "RDP is reachable from the internet", "RDP exposed to the internet is a favourite entry point.", "Put RDP behind a VPN or a bastion with MFA."),
    445: (5.3, "SMB is reachable from the internet", "SMB on the public internet is scanned continuously.", "Block SMB at the edge."),
    5432: (5.3, "PostgreSQL is reachable from the internet", "A database port open to the world invites brute force.", "Restrict the port to the application's network."),
    5900: (7.5, "VNC is reachable from the internet", "VNC often ships with weak or no authentication.", "Close the port and tunnel VNC through SSH."),
    6379: (7.5, "Redis is reachable from the internet", "Redis without authentication allows full data access and often code execution.", "Bind Redis to localhost and require a password and TLS."),
    9200: (7.5, "Elasticsearch is reachable from the internet", "Elasticsearch without a proxy exposes every index.", "Put the cluster behind an authenticating proxy and a private network."),
    11211: (7.5, "Memcached is reachable from the internet", "Memcached has no authentication and is abused for amplification.", "Bind it to localhost and disable UDP."),
    27017: (7.5, "MongoDB is reachable from the internet", "MongoDB without authentication exposes every collection.", "Enable authentication and restrict the bind address."),
}

VERSION_RULES = [
    {
        "product": "nginx",
        "below": (1, 20, 1),
        "cve": "CVE-2021-23017",
        "cvss": 7.7,
        "detail": "A one-byte overwrite in the nginx resolver can crash the worker or lead to code execution when a crafted DNS answer is received",
        "remediation": "Upgrade nginx to 1.20.1 or later.",
    },
    {
        "product": "apache",
        "below": (2, 4, 51),
        "cve": "CVE-2021-42013",
        "cvss": 9.8,
        "detail": "Path traversal in httpd 2.4.49 and 2.4.50 can expose files outside the document root and, with CGI enabled, allow code execution",
        "remediation": "Upgrade httpd to 2.4.51 or later.",
    },
    {
        "product": "openssh",
        "below": (9, 3, 0),
        "above": (8, 5, 0),
        "cve": "CVE-2023-38408",
        "cvss": 9.8,
        "detail": "The ssh-agent PKCS#11 provider can load a library from an attacker-controlled path when agent forwarding is used",
        "remediation": "Upgrade OpenSSH to 9.3p2 or later and avoid agent forwarding to untrusted hosts.",
    },
    {
        "product": "jquery",
        "below": (3, 5, 0),
        "cve": "CVE-2020-11022",
        "cvss": 6.1,
        "detail": "jQuery before 3.5.0 passes HTML to .html() without sanitising it, which enables cross-site scripting through untrusted input",
        "remediation": "Upgrade jQuery to 3.5.0 or later.",
    },
]


def _version_tuple(text):
    numbers = re.findall(r"\d+", str(text))[:3]
    while len(numbers) < 3:
        numbers.append("0")
    return tuple(int(number) for number in numbers)


def bucket_candidates(host):
    base = host.split(".")[0]
    flat = host.replace(".", "-")
    roots = {base, flat}
    names = set()
    for root in roots:
        for suffix in BUCKET_SUFFIXES:
            names.add(f"{root}{suffix}")
    return sorted(name for name in names if name and len(name) > 2)


def check_buckets(host, timeout, user_agent, collector, console=None):
    results = []
    for name in bucket_candidates(host)[:18]:
        target = f"{name}.s3.amazonaws.com"
        try:
            response = probe.fetch(target, 443, True, "/", timeout, user_agent, 40000)
        except OSError:
            continue
        body = response["body"]
        row = {"bucket": name, "status": response["status"], "state": "unknown"}
        if response["status"] == 200 and "ListBucketResult" in body:
            row["state"] = "public listing"
            collector.add(
                f"Public S3 bucket: {name}",
                "cloud",
                host,
                "The bucket allows anonymous listing, so every object name inside it is readable",
                f"GET https://{target}/ -> 200 ListBucketResult",
                "Remove the public list permission from the bucket policy and review what was exposed.",
            )
        elif response["status"] == 403 and ("AccessDenied" in body or "access denied" in body.lower()):
            row["state"] = "exists, private"
        elif response["status"] in (301, 307):
            row["state"] = "redirects to a region"
        elif "NoSuchBucket" in body:
            row["state"] = "free"
        results.append(row)
        if console and row["state"] in ("public listing", "exists, private"):
            console.note(f"bucket {name}: {row['state']}")
    return results


def check_services(host, open_ports, collector):
    reported = []
    for row in open_ports:
        rule = EXPOSED_SERVICES.get(row["port"])
        if not rule:
            continue
        score, title, detail, remediation = rule
        collector.add(
            title,
            "services",
            host,
            detail,
            f"port {row['port']}/{row['service']} answered ({row['banner'][:80] or 'no banner'})",
            remediation,
            cvss=score,
        )
        reported.append(row["port"])
    return reported


def check_versions(host, services, collector, timeout=6.0):
    hints = []
    for row in services:
        product = (row.get("product") or "").strip()
        version = (row.get("version") or "").strip()
        if not product or not version or not re.search(r"\d", version):
            continue
        result = cve.lookup(product, version, timeout=timeout)
        if result["source"] == "not verified":
            collector.limits.append(f'{product} {version} was not matched to a CPE: {result["reason"]}')
            continue
        if result["source"] == "unavailable":
            collector.limits.append(f'NVD lookup for {product} {version} failed ({result.get("error", "unknown")})')
        for match in result["matches"]:
            vector = (match.get("cvss") or {}).get("vector") or None
            collector.add(
                f"Potential CVE match: {match['id']} ({product} {version})",
                "versions",
                host,
                f'{match.get("summary", "")} This is a version match against NVD data, not an exploited vulnerability: confirm the build and the vulnerable code path before reporting it.',
                f'banner: {row["banner"][:120] or "none"} | cpe: {result["cpe"]} | source: {result["source"]} | port {row["port"]}',
                "Upgrade to a build outside the affected range, or document why the vulnerable path is unreachable.",
                vector=vector,
                confidence="potential",
                impact="Depends on whether the affected component is reachable and configured as the advisory assumes.",
                references=[f"https://nvd.nist.gov/vuln/detail/{match['id']}"],
            )
            hints.append(match["id"])
    return hints
