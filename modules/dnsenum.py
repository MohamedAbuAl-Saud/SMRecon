from concurrent.futures import ThreadPoolExecutor

from . import dnsclient, subdomains

RECORD_TYPES = ("A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA", "CAA")


def records(host, servers, timeout):
    data = {}
    for record_type in RECORD_TYPES:
        data[record_type] = dnsclient.lookup(host, record_type, servers, timeout)["values"]
    return data


def wildcard(host, servers, timeout):
    return subdomains.wildcard_probe(host, servers, timeout)


def harvest(host, sources, timeout, user_agent, console=None):
    return subdomains.passive(host, sources, timeout, user_agent, console)


def permutations(names, words):
    generated = set()
    for name in names:
        label, _, rest = name.partition(".")
        for word in words:
            generated.add(f"{word}.{name}")
            generated.add(f"{label}-{word}.{rest}" if rest else f"{label}-{word}")
            generated.add(f"{label}{word}.{rest}" if rest else f"{label}{word}")
    return sorted(item for item in generated if item)


def brute(host, wordlist, extra_words, servers, threads, timeout, wildcard_addresses, console=None):
    words = []
    if wordlist and wordlist.exists():
        for raw in wordlist.read_text(encoding="utf-8", errors="replace").splitlines():
            word = raw.strip().lower()
            if word and not word.startswith("#"):
                words.append(word)
    words.extend(word.lower() for word in extra_words)
    words = sorted(set(words))
    if not words:
        return {"names": [], "tested": 0}

    def test(word):
        candidate = f"{word}.{host}"
        addresses = dnsclient.resolve(candidate, servers, timeout)
        if not addresses:
            return None
        if wildcard_addresses and set(addresses) <= set(wildcard_addresses):
            return None
        return candidate

    hits = []
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        for result in pool.map(test, words):
            if result:
                hits.append(result)
    if console:
        console.ok(f"wordlist and permutations: {len(hits)} real name(s) out of {len(words)} tried")
    return {"names": sorted(set(hits)), "tested": len(words)}


def resolve_all(names, servers, threads, timeout):
    def worker(name):
        return {"name": name, "addresses": dnsclient.resolve(name, servers, timeout)}

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        return sorted(pool.map(worker, names), key=lambda row: row["name"])
