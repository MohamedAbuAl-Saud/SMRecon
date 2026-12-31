import re

from . import dnsclient, probe

FINGERPRINTS = [
    {
        "service": "GitHub Pages",
        "cnames": ["github.io", "github.com"],
        "signatures": ["there isn't a github pages site here", "for root urls (like http://example.com) you must provide an index.html file"],
    },
    {
        "service": "Amazon S3",
        "cnames": ["s3.amazonaws.com", "s3-website", "s3.dualstack"],
        "signatures": ["nosuchbucket", "the specified bucket does not exist"],
    },
    {
        "service": "Heroku",
        "cnames": ["herokuapp.com", "herokudns.com"],
        "signatures": ["no such app", "heroku | no such app"],
    },
    {
        "service": "Netlify",
        "cnames": ["netlify.app", "netlify.com"],
        "signatures": ["not found - request id"],
    },
    {
        "service": "Vercel",
        "cnames": ["vercel-dns.com", "vercel.app", "now.sh"],
        "signatures": ["deployment_not_found", "the deployment could not be found"],
    },
    {
        "service": "Shopify",
        "cnames": ["myshopify.com"],
        "signatures": ["sorry, this shop is currently unavailable"],
    },
    {
        "service": "Fastly",
        "cnames": ["fastly.net"],
        "signatures": ["fastly error: unknown domain"],
    },
    {
        "service": "Surge.sh",
        "cnames": ["surge.sh"],
        "signatures": ["project not found"],
    },
    {
        "service": "Bitbucket",
        "cnames": ["bitbucket.io"],
        "signatures": ["repository not found"],
    },
    {
        "service": "Azure App Service",
        "cnames": ["azurewebsites.net", "cloudapp.net", "trafficmanager.net", "azurefd.net"],
        "signatures": ["404 web site not found", "error 404 - web app not found"],
    },
    {
        "service": "Pantheon",
        "cnames": ["pantheonsite.io"],
        "signatures": ["the gods are wise, but do not know of the site which you seek"],
    },
    {
        "service": "Zendesk",
        "cnames": ["zendesk.com"],
        "signatures": ["help center closed"],
    },
    {
        "service": "Read the Docs",
        "cnames": ["readthedocs.io", "readthedocs.org"],
        "signatures": ["the docs page you were looking for doesn't exist"],
    },
    {
        "service": "Tumblr",
        "cnames": ["domains.tumblr.com"],
        "signatures": ["whatever you were looking for doesn't currently exist"],
    },
    {
        "service": "Render",
        "cnames": ["onrender.com"],
        "signatures": ["service not found"],
    },
    {
        "service": "Fly.io",
        "cnames": ["fly.dev"],
        "signatures": ["could not find app"],
    },
    {
        "service": "Webflow",
        "cnames": ["webflow.io"],
        "signatures": ["this site is not published"],
    },
    {
        "service": "Ghost (Pro)",
        "cnames": ["ghost.io"],
        "signatures": ["domain is not configured"],
    },
    {
        "service": "Statuspage",
        "cnames": ["statuspage.io"],
        "signatures": ["page not found"],
    },
    {
        "service": "Discourse",
        "cnames": ["discourse.org"],
        "signatures": ["page not found"],
    },
    {
        "service": "Help Scout",
        "cnames": ["helpscoutdocs.com"],
        "signatures": ["no such account"],
    },
    {
        "service": "Unbounce",
        "cnames": ["unbouncepages.com"],
        "signatures": ["the requested url was not found on this server"],
    },
    {
        "service": "Kinsta",
        "cnames": ["kinsta.cloud"],
        "signatures": ["no site configured at this address"],
    },
    {
        "service": "Squarespace",
        "cnames": ["squarespace.com"],
        "signatures": ["no such app"],
    },
    {
        "service": "Wix",
        "cnames": ["wixsite.com"],
        "signatures": ["site not found"],
    },
    {
        "service": "Tilda",
        "cnames": ["tilda.ws"],
        "signatures": ["please renew your subscription"],
    },
]


def _match(cname):
    lowered = cname.lower()
    for fingerprint in FINGERPRINTS:
        for suffix in fingerprint["cnames"]:
            if lowered == suffix or lowered.endswith("." + suffix):
                return fingerprint
    return None


def _cname_chain(name, servers, timeout, depth=5):
    chain = []
    current = name
    for _ in range(depth):
        values = dnsclient.lookup(current, "CNAME", servers, timeout)["values"]
        if not values:
            break
        target = values[0].rstrip(".")
        chain.append({"from": current, "to": target})
        current = target
    return chain


def check(hosts, servers, timeout, user_agent, console=None):
    checked = []
    findings = []
    for host in hosts:
        chain = _cname_chain(host, servers, timeout)
        row = {"host": host, "chain": chain, "service": None, "dangling": False, "reason": ""}
        if not chain:
            row["reason"] = "no CNAME record, nothing can be pointed at a third party"
            checked.append(row)
            continue
        final = chain[-1]["to"]
        fingerprint = _match(final)
        if not fingerprint:
            row["reason"] = f"points at {final}, not a known takeover target"
            checked.append(row)
            continue
        row["service"] = fingerprint["service"]
        addresses = dnsclient.resolve(final, servers, timeout)
        if not addresses:
            row["dangling"] = True
            row["reason"] = f"CNAME points at {final} which no longer resolves"
        else:
            try:
                page = probe.fetch(final, 443, True, "/", timeout, user_agent, 60000)
                haystack = page["body"].lower()
                for signature in fingerprint["signatures"]:
                    if signature in haystack:
                        row["dangling"] = True
                        row["reason"] = f"service answered with an unclaimed-name page ({signature})"
                        break
                else:
                    row["reason"] = "service still serves content for this name"
            except (OSError, ValueError) as error:
                row["reason"] = f"could not fetch the edge response ({error})"
        if row["dangling"]:
            findings.append(
                {
                    "title": f"Possible subdomain takeover: {host}",
                    "severity": "high",
                    "detail": f"{fingerprint['service']} holds the CNAME target but no longer serves this name, so anyone can claim it",
                    "evidence": f"{host} -> {final} ({row['reason']})",
                    "module": "takeover",
                    "host": host,
                }
            )
        checked.append(row)
        if console:
            state = "DANGLING" if row["dangling"] else "ok"
            console.note(f"{host} -> {final} [{fingerprint['service']}] {state}")
    return {"checked": checked, "findings": findings}
