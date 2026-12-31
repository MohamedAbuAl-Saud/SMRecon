import json
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CACHE_PATH = Path(__file__).resolve().parent.parent / "data" / "cve-cache.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


VENDOR_MAP = {
    "nginx": ("nginx", "nginx"),
    "openssh": ("openbsd", "openssh"),
    "dropbear": ("matt_johnston", "dropbear_ssh"),
    "apache": ("apache", "http_server"),
    "httpd": ("apache", "http_server"),
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "postgresql": ("postgresql", "postgresql"),
    "redis": ("redis", "redis"),
    "memcached": ("memcached", "memcached"),
    "mongodb": ("mongodb", "mongodb"),
    "elasticsearch": ("elastic", "elasticsearch"),
    "php": ("php", "php"),
    "jquery": ("jquery", "jquery"),
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "joomla": ("joomla", "joomla"),
    "iis": ("microsoft", "internet_information_services"),
    "openssl": ("openssl", "openssl"),
    "exim": ("exim", "exim"),
    "postfix": ("postfix", "postfix"),
    "vsftpd": ("beasts", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "pure-ftpd": ("pure-ftpd", "pure-ftpd"),
}

VERSION_PATTERN = re.compile(r"^\d+(\.\d+)*[a-z]?\d*$")


def _slug(text):
    return re.sub(r"[^a-z0-9._-]+", "_", str(text).lower()).strip("_")


def cpe(product, version, vendor="*"):
    return f"cpe:2.3:a:{_slug(vendor)}:{_slug(product)}:{_slug(version)}:*:*:*:*:*:*:*"


def version_tuple(text):
    numbers = re.findall(r"\d+", str(text))[:4]
    while len(numbers) < 3:
        numbers.append("0")
    return tuple(int(number) for number in numbers)


def _load_cache():
    if not CACHE_PATH.exists():
        return {}
    try:
        return json.loads(CACHE_PATH.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return {}


def _save_cache(data):
    try:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        CACHE_PATH.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
    except OSError:
        pass


def _applies(match, version):
    current = version_tuple(version)
    checks = (
        ("versionStartIncluding", lambda value: current >= version_tuple(value)),
        ("versionStartExcluding", lambda value: current > version_tuple(value)),
        ("versionEndIncluding", lambda value: current <= version_tuple(value)),
        ("versionEndExcluding", lambda value: current < version_tuple(value)),
    )
    for key, test in checks:
        if match.get(key) and not test(match[key]):
            return False
    return True


def _parse_nvd(payload, version):
    results = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve", {})
        configurations = cve.get("configurations", [])
        applicable = not configurations
        for configuration in configurations:
            for node in configuration.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if match.get("vulnerable") and _applies(match, version):
                        applicable = True
        if not applicable:
            continue
        metrics = cve.get("metrics", {})
        best = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for entry in metrics.get(key, []):
                data = entry.get("cvssData", {})
                if data.get("baseScore") is not None:
                    candidate = {
                        "score": data.get("baseScore"),
                        "vector": data.get("vectorString", ""),
                    }
                    if best is None or candidate["score"] > best["score"]:
                        best = candidate
        descriptions = cve.get("descriptions", [])
        text = next((entry["value"] for entry in descriptions if entry.get("lang") == "en"), "")
        results.append(
            {
                "id": cve.get("id", ""),
                "summary": text[:300],
                "cvss": best,
                "published": cve.get("published", ""),
            }
        )
    return results


def confirm(product, version):
    key = str(product).strip().lower()
    mapping = VENDOR_MAP.get(key)
    if not mapping:
        return {"ok": False, "reason": f"no confirmed vendor mapping for product {product!r}"}
    if not VERSION_PATTERN.match(str(version).strip()):
        return {"ok": False, "reason": f"version {version!r} is a range, truncated or unknown"}
    return {"ok": True, "vendor": mapping[0], "product": mapping[1]}


def lookup(product, version, timeout=6.0, limit=5):
    confirmed = confirm(product, version)
    if not confirmed["ok"]:
        return {"source": "not verified", "matches": [], "reason": confirmed["reason"], "cpe": None}
    vendor = confirmed["vendor"]
    entry_key = f"{_slug(product)}:{_slug(version)}"
    cache = _load_cache()
    if entry_key in cache:
        return {
            "source": "cache",
            "matches": cache[entry_key][:limit],
            "cpe": cache.get(entry_key + ":cpe") or cpe(confirmed["product"], version, vendor),
        }
    query = urllib.parse.urlencode({"cpeName": cpe(confirmed["product"], version, vendor), "resultsPerPage": 20})
    request = urllib.request.Request(
        f"{NVD_URL}?{query}",
        headers={"User-Agent": "SMRecon/2.1 (authorized assessment)"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as error:
        if error.code == 404:
            cache[entry_key] = []
            _save_cache(cache)
            return {"source": "nvd", "matches": [], "cpe": cpe(confirmed["product"], version, vendor)}
        return {"source": "unavailable", "matches": [], "error": f"HTTP {error.code}", "cpe": cpe(confirmed["product"], version, vendor)}
    except Exception as error:
        return {"source": "unavailable", "matches": [], "error": str(error)[:160], "cpe": cpe(confirmed["product"], version, vendor)}
    matches = _parse_nvd(payload, version)
    cache[entry_key] = matches
    cache[entry_key + ":cpe"] = cpe(product, version)
    _save_cache(cache)
    return {"source": "nvd", "matches": matches[:limit], "cpe": cpe(confirmed["product"], version, vendor)}
