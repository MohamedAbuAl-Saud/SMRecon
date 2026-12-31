import re
import secrets
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from . import findings, probe
from .limiter import Limiter

HEADER_CHECKS = {
    "strict-transport-security": (
        4.3,
        "HSTS is missing, so a first request can still be downgraded to plain HTTP",
        "Send Strict-Transport-Security with a max-age of at least one year and includeSubDomains.",
    ),
    "content-security-policy": (
        4.3,
        "No CSP, so any injected script runs with the full privileges of the page",
        "Publish a Content-Security-Policy that starts from default-src 'self' and allow only the origins you actually use.",
    ),
    "x-content-type-options": (
        3.1,
        "The browser is allowed to guess content types, which turns some uploads into script",
        "Send X-Content-Type-Options: nosniff on every response.",
    ),
    "x-frame-options": (
        4.3,
        "Framing is unrestricted, so the page can be overlaid in a clickjacking attack",
        "Send X-Frame-Options: DENY, or use frame-ancestors in the CSP.",
    ),
    "referrer-policy": (
        3.1,
        "Full URLs, including tokens in query strings, can leak to third parties",
        "Send Referrer-Policy: strict-origin-when-cross-origin.",
    ),
    "permissions-policy": (
        0.0,
        "Browser features such as camera and geolocation are not restricted by policy",
        "Send a Permissions-Policy that disables the features the site does not use.",
    ),
    "cross-origin-opener-policy": (
        3.1,
        "A cross-origin opener keeps a handle on this window, which weakens isolation",
        "Send Cross-Origin-Opener-Policy: same-origin.",
    ),
    "cross-origin-resource-policy": (
        3.1,
        "Other origins may embed these responses as resources",
        "Send Cross-Origin-Resource-Policy: same-origin or same-site.",
    ),
    "cross-origin-embedder-policy": (
        3.1,
        "The page is not cross-origin isolated, so powerful APIs stay unavailable and side channels stay open",
        "Send Cross-Origin-Embedder-Policy: require-corp once every embedded resource allows it.",
    ),
    "x-permitted-cross-domain-policies": (
        0.0,
        "Adobe cross-domain policy loading is not restricted by this header",
        "Send X-Permitted-Cross-Domain-Policies: none.",
    ),
}

CDN_SIGNATURES = {
    "Cloudflare": ["cf-ray", "cf-cache-status"],
    "Akamai": ["x-akamai-transformed", "akamai-grn"],
    "Fastly": ["x-fastly-request-id", "fastly-debug-digest"],
    "Amazon CloudFront": ["x-amz-cf-id", "x-amz-cf-pop"],
    "Vercel": ["x-vercel-id", "x-vercel-cache"],
    "Netlify": ["x-nf-request-id"],
    "Imperva": ["x-iinfo", "visid_incap"],
    "Sucuri": ["x-sucuri-id", "x-sucuri-cache"],
    "Azure Front Door": ["x-azure-ref", "x-fd-int-roxy-purgeid"],
    "Google Cloud": ["x-cloud-trace-context", "server: gws"],
    "AWS ELB": ["x-amzn-requestid", "x-amz-target"],
}

TECH_SIGNATURES = {
    "Next.js": ["/_next/static", "__next_data__"],
    "React": ["data-reactroot", "react.production.min.js"],
    "Vue.js": ["vue.min.js", "data-v-"],
    "Angular": ["ng-version", "angular.min.js"],
    "jQuery": ["jquery-", "jquery.min.js"],
    "Bootstrap": ["bootstrap.min.css", "bootstrap.bundle"],
    "Tailwind CSS": ["tailwindcss", "tailwind.min.css"],
    "WordPress": ["wp-content", "wp-includes"],
    "Drupal": ["sites/default/files", "drupal.js"],
    "Joomla": ["/media/jui/", "joomla"],
    "Laravel": ["laravel_session", "xsrf-token"],
    "Django": ["csrfmiddlewaretoken", "django"],
    "ASP.NET": ["__viewstate", "x-aspnet-version"],
    "PHP": ["x-powered-by: php", ".php"],
    "Ghost": ["ghost/api", "content/images"],
    "HubSpot": ["hs-scripts", "hubspot"],
    "Google Analytics": ["gtag(", "googletagmanager.com"],
}

CHALLENGE_MARKERS = (
    "security checkpoint",
    "just a moment",
    "cf-chl",
    "attention required",
    "captcha",
    "checking your browser",
    "verifying you are human",
)

SOFT_404_MARKERS = ("page not found", "404", "not be found", "does not exist", "cannot be found")

PROBE_PATHS = [
    (".git/HEAD", 9.8, "Exposed git metadata", "git", "ref:"),
    (".git/config", 9.8, "Exposed git config", "git", "[core]"),
    (".env", 9.8, "Exposed environment file", "secret", "="),
    (".env.local", 9.8, "Exposed environment file", "secret", "="),
    (".DS_Store", 5.3, "Exposed macOS metadata", "metadata", "Bud1"),
    (".svn/entries", 7.5, "Exposed subversion metadata", "git", "dir"),
    ("backup.zip", 8.1, "Downloadable backup archive", "backup", "PK"),
    ("www.zip", 8.1, "Downloadable backup archive", "backup", "PK"),
    ("db.sql", 8.1, "Database dump reachable", "backup", "INSERT INTO"),
    ("dump.sql", 8.1, "Database dump reachable", "backup", "INSERT INTO"),
    ("package.json", 3.1, "Package manifest exposed", "config", "\"name\""),
    ("composer.json", 3.1, "Package manifest exposed", "config", "\"name\""),
    ("Dockerfile", 3.1, "Build recipe exposed", "config", "FROM"),
    ("docker-compose.yml", 5.3, "Service topology exposed", "config", "services"),
    ("web.config", 5.3, "Server configuration exposed", "config", "configuration"),
    (".htaccess", 3.1, "Apache configuration exposed", "config", "RewriteEngine"),
    ("phpinfo.php", 7.5, "PHP information page reachable", "config", "phpinfo"),
    ("server-status", 5.3, "Server status page reachable", "config", "Apache Server Status"),
    ("actuator/env", 7.5, "Spring Boot environment endpoint reachable", "config", "propertySources"),
    ("swagger.json", 5.3, "API description reachable", "api", "swagger"),
    ("openapi.json", 5.3, "API description reachable", "api", "openapi"),
    ("crossdomain.xml", 3.1, "Cross-domain policy reachable", "config", "cross-domain-policy"),
]

ADMIN_PATHS = [
    ("wp-login.php", 5.3, "WordPress login page reachable"),
    ("wp-admin/", 5.3, "WordPress admin area reachable"),
    ("administrator/", 5.3, "Joomla administrator reachable"),
    ("admin/", 5.3, "Admin area reachable"),
    ("admin/login", 5.3, "Admin login reachable"),
    ("login", 3.1, "Login page reachable"),
    ("phpmyadmin/", 5.3, "phpMyAdmin reachable"),
    ("cpanel", 3.1, "cPanel link reachable"),
    ("graphql", 3.1, "GraphQL endpoint answers"),
]

REDIRECT_PARAMS = ("url", "next", "redirect", "return", "dest", "continue", "target")


def _base_label(host, options):
    base = options.get("base") or {"scheme": "https", "port": 443}
    default = 443 if base["scheme"] == "https" else 80
    authority = host if base["port"] == default else f'{host}:{base["port"]}'
    return f'{base["scheme"]}://{authority}'


def _parse_cookies(raw_headers):
    cookies = []
    for key, value in raw_headers:
        if key.lower() != "set-cookie":
            continue
        parts = [item.strip() for item in value.split(";")]
        name = parts[0].split("=")[0] if parts else ""
        flags = {item.split("=")[0].strip().lower() for item in parts[1:]}
        cookies.append(
            {
                "name": name,
                "secure": "secure" in flags,
                "httponly": "httponly" in flags,
                "samesite": next((item.split("=", 1)[1] for item in parts[1:] if item.lower().startswith("samesite")), ""),
                "raw": value[:160],
            }
        )
    return cookies


def _fingerprint(headers, body):
    haystack = " ".join(f"{key}: {value}" for key, value in headers.items()).lower() + " " + body[:40000].lower()
    technologies = []
    for name, needles in TECH_SIGNATURES.items():
        if any(needle in haystack for needle in needles):
            technologies.append(name)
    cdn = []
    for name, needles in CDN_SIGNATURES.items():
        if any(needle in haystack for needle in needles):
            cdn.append(name)
    versions = []
    for match in re.finditer(r"(jquery|bootstrap|react|vue|angular|wordpress|drupal|next\.js)[-./ ]?v?(\d+\.\d+(?:\.\d+)?)", haystack):
        versions.append(f"{match.group(1)} {match.group(2)}")
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    if server:
        versions.append(f"server {server}")
    if powered:
        versions.append(f"x-powered-by {powered}")
    return {"technologies": sorted(set(technologies)), "cdn": sorted(set(cdn)), "versions": sorted(set(versions))}


def _fetch(host, path, options, limit=None):
    base = options.get("base") or {"scheme": "https", "port": 443}
    return probe.fetch(
        host,
        base["port"],
        base["scheme"] == "https",
        path,
        options["timeout"],
        options["user_agent"],
        limit or options["max_body"],
    )


def _soft_404(host, options):
    marker = f"smrecon-{secrets.token_hex(6)}.txt"
    try:
        response = _fetch(host, "/" + marker, options)
    except OSError:
        return None
    return {
        "status": response["status"],
        "length": len(response["body"]),
        "body": response["body"][:4000].lower(),
    }


def _path_exists(host, path, options, baseline):
    try:
        response = _fetch(host, "/" + path, options)
    except OSError:
        return None
    status = response["status"]
    if status in (404, 410):
        return None
    body = response["body"]
    if baseline and status == baseline["status"] and abs(len(body) - baseline["length"]) < max(80, baseline["length"] * 0.2):
        return None
    return {"status": status, "body": body}


def _connection(host, options, timeout=None):
    import http.client
    import ssl

    base = options.get("base") or {"scheme": "https", "port": 443}
    if base["scheme"] == "https":
        return http.client.HTTPSConnection(host, base["port"], timeout=timeout or options["timeout"], context=ssl.create_default_context())
    return http.client.HTTPConnection(host, base["port"], timeout=timeout or options["timeout"])


def _method_probe(host, options):
    import http.client
    import ssl

    result = {"allow": "", "trace": False}
    try:
        response = _fetch(host, "/", options, 4096)
        result["allow"] = response["headers"].get("allow", "")
    except OSError:
        pass
    try:
        connection = _connection(host, options)
        connection.request("TRACE", "/", headers={"User-Agent": options["user_agent"]})
        answer = connection.getresponse()
        body = answer.read(2048).decode("utf-8", "replace")
        connection.close()
        if answer.status == 200 and "TRACE" in body:
            result["trace"] = True
    except (OSError, ssl.SSLError, http.client.HTTPException):
        pass
    return result


def analyze(host, options, collector, console=None):
    data = {
        "technologies": [],
        "cdn": [],
        "versions": [],
        "cookies": [],
        "methods": {},
        "robots": {"present": False, "disallow": []},
        "sitemap": {"present": False, "urls": 0},
        "paths": [],
        "cors": {},
        "redirect": None,
    }
    try:
        home = _fetch(host, "/", options)
    except OSError as error:
        if console:
            console.warn(f"web surface skipped: {error}")
        return data
    headers = home["headers"]
    lowered_home = home["body"][:6000].lower()
    challenged = home["status"] in (403, 429, 503) and any(marker in lowered_home for marker in CHALLENGE_MARKERS)
    data["challenged"] = challenged
    if challenged:
        collector.add(
            "Edge challenge blocks automated checks",
            "web",
            host,
            "The edge answered with a bot challenge, so header, cookie and path checks were not run against the real application",
            f'GET https://{host}/ -> {home["status"]}, challenge page returned',
            "Run the deep web checks from an allow-listed address, and review the same headers in a normal browser session.",
            cvss=0.0,
        )
        if console:
            console.warn("edge challenge returned, web surface checks limited")
        return data
    data.update(_fingerprint(headers, home["body"]))
    data["cookies"] = _parse_cookies(home.get("raw_headers", []))

    for name, (score, detail, remediation) in HEADER_CHECKS.items():
        if name in headers:
            continue
        collector.add(
            f"Missing security header: {name}",
            "headers",
            host,
            detail,
            f"GET {_base_label(host, options)}/ -> {home['status']}, header absent",
            remediation,
            cvss=score,
        )

    if "server" in headers:
        collector.add(
            "Server banner exposed",
            "headers",
            host,
            "The response names the platform and sometimes its version, which shortens reconnaissance",
            f"server: {headers['server']}",
            "Strip or generalise the Server header at the edge.",
            cvss=0.0,
        )
    if data["cdn"]:
        collector.add(
            "CDN or WAF detected",
            "headers",
            host,
            "Traffic is fronted by an edge provider; bypassing it means reaching the origin directly",
            "signatures: " + ", ".join(data["cdn"]),
            "Keep the origin unlisted and restricted to the edge provider's ranges.",
            cvss=0.0,
        )

    for cookie in data["cookies"]:
        missing = []
        if not cookie["secure"]:
            missing.append("Secure")
        if not cookie["httponly"]:
            missing.append("HttpOnly")
        if not cookie["samesite"]:
            missing.append("SameSite")
        if missing:
            collector.add(
                f"Cookie without {', '.join(missing)}: {cookie['name'] or 'unnamed'}",
                "cookies",
                host,
                "A cookie without these flags can be read by scripts or sent over a downgraded connection",
                cookie["raw"],
                "Set Secure, HttpOnly and SameSite=Lax or Strict on every session cookie.",
                cvss=3.1,
            )

    data["methods"] = _method_probe(host, options)
    if data["methods"]["trace"]:
        collector.add(
            "HTTP TRACE is enabled",
            "methods",
            host,
            "The server echoes the request back, which enables cross-site tracing tricks",
            "TRACE / -> 200 with the request echoed",
            "Disable the TRACE method at the edge or in the server configuration.",
            cvss=3.1,
        )
    allowed = data["methods"].get("allow", "")
    if allowed and any(word in allowed.upper() for word in ("PUT", "DELETE", "PATCH")):
        collector.add(
            "Write methods advertised",
            "methods",
            host,
            "The Allow header advertises state-changing methods on the root path",
            f"Allow: {allowed}",
            "Confirm these methods are required and authenticated, otherwise remove them.",
            cvss=3.1,
        )

    try:
        robots = _fetch(host, "/robots.txt", options, 200000)
        if robots["status"] == 200 and "disallow" in robots["body"].lower():
            entries = [line.split(":", 1)[1].strip() for line in robots["body"].splitlines() if line.lower().startswith("disallow:")]
            entries = [entry for entry in entries if entry and entry != "/"]
            data["robots"] = {"present": True, "disallow": entries[:20]}
            if entries:
                collector.add(
                    "robots.txt points at hidden paths",
                    "web",
                    host,
                    "A robots file lists paths that are not meant to be public, which is a map for an attacker",
                    "disallow: " + ", ".join(entries[:6]),
                    "Do not rely on robots.txt to hide anything; keep sensitive paths behind authentication.",
                    cvss=0.0,
                )
    except OSError:
        pass

    try:
        sitemap = _fetch(host, "/sitemap.xml", options, 400000)
        if sitemap["status"] == 200 and "<loc>" in sitemap["body"]:
            data["sitemap"] = {"present": True, "urls": sitemap["body"].count("<loc>")}
    except OSError:
        pass

    origin = "https://smrecon-probe.example"
    try:
        import http.client
        import ssl

        connection_headers = {"User-Agent": options["user_agent"], "Origin": origin}
        client = _connection(host, options)
        client.request("GET", "/", headers=connection_headers)
        answer = client.getresponse()
        answer.read(1024)
        allow_origin = answer.getheader("Access-Control-Allow-Origin", "")
        allow_credentials = answer.getheader("Access-Control-Allow-Credentials", "")
        client.close()
        data["cors"] = {"allow_origin": allow_origin, "allow_credentials": allow_credentials}
        if allow_origin == origin and allow_credentials.lower() == "true":
            collector.add(
                "Reflected CORS with credentials",
                "cors",
                host,
                "Any origin is trusted and cookies are allowed, so a hostile page can read authenticated responses",
                f"Origin: {origin} -> Access-Control-Allow-Origin: {allow_origin}, Allow-Credentials: {allow_credentials}",
                "Allow only known origins and never combine a reflected origin with credentials.",
                cvss=8.1,
            )
        elif allow_origin == origin:
            collector.add(
                "Reflected CORS policy",
                "cors",
                host,
                "The response mirrors whatever origin asks, so any site can read public responses",
                f"Origin: {origin} -> Access-Control-Allow-Origin: {allow_origin}",
                "Return an explicit allow-list of origins instead of reflecting the request.",
                cvss=5.3,
            )
        elif allow_origin == "*" and allow_credentials.lower() == "true":
            collector.add(
                "Wildcard CORS with credentials",
                "cors",
                host,
                "The wildcard with credentials is contradictory but some clients still honour it",
                "Access-Control-Allow-Origin: * with Allow-Credentials: true",
                "Use an explicit origin allow-list.",
                cvss=5.3,
            )
        elif allow_origin == "*":
            collector.add(
                "Wildcard CORS policy",
                "cors",
                host,
                "Any origin may read responses from this host in a browser",
                "Access-Control-Allow-Origin: *",
                "Restrict the policy to the origins that need the data.",
                cvss=3.1,
            )
    except (OSError, ssl.SSLError):
        pass

    baseline = _soft_404(host, options)
    limiter = Limiter(options.get("rate", 0))
    tasks = [(path, score, title, kind, marker) for path, score, title, kind, marker in PROBE_PATHS]
    tasks += [(path, score, title, "admin", None) for path, score, title in ADMIN_PATHS]

    def worker(task):
        path, score, title, kind, marker = task
        limiter.wait()
        answer = _path_exists(host, path, options, baseline)
        if not answer:
            return None
        body = answer["body"]
        lowered = body[:6000].lower()
        if kind == "admin":
            if answer["status"] != 200 or "password" not in lowered:
                return None
            return {"path": path, "status": answer["status"], "title": title, "cvss": score, "kind": kind, "evidence": f"GET /{path} -> {answer['status']}"}
        if marker and marker.lower() not in body[:8000].lower():
            return None
        if baseline and any(marker_text in lowered[:400] for marker_text in SOFT_404_MARKERS) and answer["status"] == 200 and not marker:
            return None
        return {"path": path, "status": answer["status"], "title": title, "cvss": score, "kind": kind, "evidence": f"GET /{path} -> {answer['status']}"}

    with ThreadPoolExecutor(max_workers=max(1, options.get("threads", 8))) as pool:
        for row in pool.map(worker, tasks):
            if row:
                data["paths"].append(row)
                collector.add(
                    row["title"],
                    "paths",
                    host,
                    f"/{row['path']} answered in a way a clean deployment would not",
                    row["evidence"],
                    "Remove the file from the deployment or block it at the edge.",
                    cvss=row["cvss"],
                )

    target = "https://smrecon-probe.example/"
    for parameter in REDIRECT_PARAMS:
        path = f"/?{parameter}={target}"
        try:
            response = _fetch(host, path, options, 4096)
        except OSError:
            break
        location = response["headers"].get("location", "")
        if urllib.parse.urlparse(location).hostname == "smrecon-probe.example":
            data["redirect"] = {"parameter": parameter, "location": location}
            collector.add(
                "Open redirect",
                "redirect",
                host,
                "A query parameter sends the browser to an arbitrary host, which is used to make phishing links look like yours",
                f"GET {path} -> {response['status']} Location: {location}",
                "Validate redirect targets against a fixed allow-list.",
                cvss=4.7,
            )
            break
    return data
