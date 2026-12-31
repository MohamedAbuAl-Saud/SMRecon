import json
import urllib.error
import uuid
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from . import dnsclient


def _http_json(url, timeout, user_agent):
    request = urllib.request.Request(url, headers={"User-Agent": user_agent, "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


def _http_text(url, timeout, user_agent):
    request = urllib.request.Request(url, headers={"User-Agent": user_agent})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace")


def from_crtsh(domain, timeout, user_agent):
    url = f"https://crt.sh/?q={urllib.parse.quote('%25.' + domain)}&output=json"
    names = set()
    for row in _http_json(url, timeout, user_agent):
        for name in str(row.get("name_value", "")).splitlines():
            names.add(name.strip().lower())
    return names


def from_certspotter(domain, timeout, user_agent):
    url = (
        "https://api.certspotter.com/v1/issuances"
        f"?domain={urllib.parse.quote(domain)}&include_subdomains=true&expand=dns_names"
    )
    names = set()
    for row in _http_json(url, timeout, user_agent):
        for name in row.get("dns_names", []):
            names.add(str(name).strip().lower())
    return names


def from_hackertarget(domain, timeout, user_agent):
    url = f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}"
    names = set()
    for line in _http_text(url, timeout, user_agent).splitlines():
        if "," in line:
            names.add(line.split(",")[0].strip().lower())
    return names


SOURCES = {
    "crt.sh": from_crtsh,
    "certspotter": from_certspotter,
    "hackertarget": from_hackertarget,
}


def _clean(names, domain):
    result = set()
    for name in names:
        name = name.strip().lower().lstrip("*.").rstrip(".")
        if not name or " " in name or "@" in name:
            continue
        if name == domain or name.endswith("." + domain):
            result.add(name)
    return result


def passive(domain, sources, timeout, user_agent, console=None):
    found = {}
    errors = []
    for name in sources:
        handler = SOURCES.get(name)
        if handler is None:
            continue
        try:
            names = _clean(handler(domain, timeout, user_agent), domain)
            found[name] = sorted(names)
            if console:
                console.ok(f"passive source {name}: {len(names)} name(s)")
        except urllib.error.HTTPError as error:
            message = f"HTTP {error.code}"
            errors.append({"source": name, "error": message})
            if console:
                console.warn(f"passive source {name} unavailable ({message})")
        except (urllib.error.URLError, OSError) as error:
            message = str(error)
            errors.append({"source": name, "error": message})
            if console:
                console.warn(f"passive source {name} unavailable ({message})")
        except ValueError:
            message = "answered with non-JSON data, likely rate limited"
            errors.append({"source": name, "error": message})
            if console:
                console.warn(f"passive source {name} unavailable ({message})")
    merged = set()
    for names in found.values():
        merged.update(names)
    return {"names": sorted(merged), "by_source": found, "errors": errors}


def wildcard_probe(domain, servers, timeout):
    label = "smrecon-" + uuid.uuid4().hex[:10]
    name = f"{label}.{domain}"
    addresses = dnsclient.resolve(name, servers, timeout)
    return {"name": name, "addresses": addresses, "wildcard": bool(addresses)}


def brute(domain, wordlist, servers, threads, timeout, console=None):
    words = []
    if wordlist and wordlist.exists():
        for raw in wordlist.read_text(encoding="utf-8", errors="replace").splitlines():
            word = raw.strip().lower()
            if word and not word.startswith("#"):
                words.append(word)
    if not words:
        if console:
            console.warn("wordlist is missing or empty, skipping active enumeration")
        return {"names": [], "tested": 0}

    def test(word):
        candidate = f"{word}.{domain}"
        addresses = dnsclient.resolve(candidate, servers, timeout)
        return candidate if addresses else None

    hits = []
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        for result in pool.map(test, words):
            if result:
                hits.append(result)
    if console:
        console.ok(f"wordlist: {len(hits)} live name(s) out of {len(words)} tried")
    return {"names": sorted(set(hits)), "tested": len(words)}


def resolve_all(names, servers, threads, timeout):
    def worker(name):
        addresses = dnsclient.resolve(name, servers, timeout)
        return {"name": name, "addresses": addresses}

    results = []
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        for row in pool.map(worker, names):
            results.append(row)
    return sorted(results, key=lambda item: item["name"])
