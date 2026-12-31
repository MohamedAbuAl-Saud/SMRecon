import html
import http.client
import re
import socket
import ssl
import urllib.parse

TITLE_PATTERN = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
GENERATOR_PATTERN = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.IGNORECASE)

SECURITY_HEADERS = {
    "strict-transport-security": ("medium", "HSTS missing: a downgrade to plain HTTP stays possible"),
    "content-security-policy": ("medium", "CSP missing: no browser-side control over injected scripts"),
    "x-content-type-options": ("low", "X-Content-Type-Options missing: MIME sniffing is allowed"),
    "x-frame-options": ("low", "X-Frame-Options missing: framing is not restricted by this header"),
    "referrer-policy": ("low", "Referrer-Policy missing: full URLs can leak to third parties"),
    "permissions-policy": ("info", "Permissions-Policy missing: browser features are unrestricted"),
}

TECH_SIGNATURES = {
    "next.js": ["/_next/", "next-router"],
    "react": ["react", "data-reactroot"],
    "vue": ["vue.js", "vue.min.js"],
    "wordpress": ["wp-content", "wp-includes"],
    "cloudflare": ["cf-ray"],
    "vercel": ["x-vercel-id"],
    "nginx": ["nginx"],
    "apache": ["apache"],
    "google analytics": ["gtag(", "googletagmanager"],
    "tailwind": ["tailwind"],
    "bootstrap": ["bootstrap.min.css"],
}


def _tls_info(host, port, timeout):
    context = ssl.create_default_context()
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert() or {}
            subject = dict(item[0] for item in cert.get("subject", ()))
            issuer = dict(item[0] for item in cert.get("issuer", ()))
            return {
                "trusted": True,
                "subject": subject.get("commonName", ""),
                "issuer": issuer.get("organizationName", issuer.get("commonName", "")),
                "expires": cert.get("notAfter", ""),
                "protocol": tls.version(),
                "sans": [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"],
                "error": None,
            }
    except ssl.SSLCertVerificationError as error:
        return {"trusted": False, "subject": "", "issuer": "", "expires": "", "protocol": "", "sans": [], "error": str(error)}
    finally:
        raw.close()


def fetch(host, port, use_tls, path, timeout, user_agent, max_body):
    if use_tls:
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl.create_default_context())
    else:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        connection.request("GET", path, headers={"User-Agent": user_agent, "Accept": "text/html,*/*"})
        response = connection.getresponse()
        raw = response.getheaders()
        headers = {key.lower(): value for key, value in raw}
        body = response.read(max_body).decode("utf-8", "replace")
        return {
            "status": response.status,
            "reason": response.reason,
            "headers": headers,
            "raw_headers": raw,
            "body": body,
        }
    finally:
        connection.close()


def _follow(host, port, use_tls, options):
    scheme = "https" if use_tls else "http"
    default = 443 if use_tls else 80
    authority = host if port == default else f"{host}:{port}"
    url = f"{scheme}://{authority}/"
    chain = []
    response = None
    for _ in range(options["max_redirects"] + 1):
        parsed = urllib.parse.urlparse(url)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        response = fetch(host, port, use_tls, path, options["timeout"], options["user_agent"], options["max_body"])
        location = response["headers"].get("location")
        if not location:
            return url, response, chain
        target = urllib.parse.urljoin(url, location)
        chain.append({"from": url, "to": target, "status": response["status"]})
        next_parsed = urllib.parse.urlparse(target)
        if next_parsed.hostname and next_parsed.hostname != host:
            return url, response, chain
        url = target
        use_tls = next_parsed.scheme == "https"
        port = next_parsed.port or (443 if use_tls else 80)
    return url, response, chain


def _fingerprint(headers, body):
    haystack = " ".join(f"{key}: {value}" for key, value in headers.items()).lower() + " " + body[:20000].lower()
    detected = []
    for name, needles in TECH_SIGNATURES.items():
        if any(needle in haystack for needle in needles):
            detected.append(name)
    return sorted(set(detected))


def inspect(host, options):
    result = {
        "host": host,
        "url": None,
        "status": None,
        "reason": "",
        "redirects": [],
        "headers": {},
        "title": "",
        "technologies": [],
        "tls": None,
        "findings": [],
        "error": None,
    }
    candidates = options.get("candidates") or [(True, 443), (False, 80)]
    best = None
    for use_tls, port in candidates:
        try:
            url, response, chain = _follow(host, port, use_tls, options)
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            result["error"] = str(error)
            continue
        candidate = (url, response, chain, port, "https" if use_tls else "http")
        if best is None or (best[1]["status"] >= 400 and response["status"] < 400):
            best = candidate
        if response["status"] < 400:
            break
    if best is None:
        result["findings"] = _audit(host, result)
        return result
    url, response, chain, port, scheme = best
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme:
        scheme = parsed.scheme
    if parsed.port:
        port = parsed.port
    elif parsed.scheme == "https":
        port = 443
    elif parsed.scheme == "http":
        port = 80
    result["port"] = port
    result["scheme"] = scheme
    result["url"] = url
    result["status"] = response["status"]
    result["reason"] = response["reason"]
    result["headers"] = response["headers"]
    result["redirects"] = chain
    match = TITLE_PATTERN.search(response["body"])
    if match:
        result["title"] = html.unescape(" ".join(match.group(1).split()))[:160]
    generator = GENERATOR_PATTERN.search(response["body"])
    if generator:
        result["technologies"].append(generator.group(1).strip().lower())
    result["technologies"] = sorted(set(result["technologies"] + _fingerprint(response["headers"], response["body"])))

    if scheme == "https":
        try:
            result["tls"] = _tls_info(host, port, options["timeout"])
        except (OSError, ssl.SSLError) as error:
            result["tls"] = {"trusted": False, "error": str(error)}

    result["findings"] = _audit(host, result)
    return result


def _audit(host, result):
    from . import findings

    items = []
    if not result["url"]:
        items.append(
            findings.make(
                "Host does not answer on 80/443",
                "http",
                host,
                "No HTTP response on the standard web ports",
                result["error"] or "",
                "Confirm the host is still deployed and serving.",
                cvss=0.0,
            )
        )
        return items
    if result["url"].startswith("http://"):
        items.append(
            findings.make(
                "Served over plain HTTP",
                "http",
                host,
                "Traffic to this host is not encrypted",
                result["url"],
                "Redirect every plain request to HTTPS and enable HSTS.",
                cvss=7.4,
            )
        )
    for hop in result["redirects"]:
        if hop["to"].split("//")[-1].split("/")[0].split(":")[0] != host:
            items.append(
                findings.make(
                    "Redirect leaves the host",
                    "http",
                    host,
                    "A response points the browser at another host, which widens the surface a visitor reaches",
                    f'{hop["status"]} {hop["from"]} -> {hop["to"]}',
                    "Keep redirects inside the host unless the destination is deliberate and documented.",
                    cvss=0.0,
                )
            )
            break
    return items
