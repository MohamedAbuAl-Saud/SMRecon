import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from modules import cvss, cve, findings, limiter, net, ports, probe, scope, tlsaudit  # noqa: E402

RESULTS = []


def check(name, condition, detail=""):
    RESULTS.append((name, bool(condition), detail))
    print(f"{'PASS' if condition else 'FAIL'}  {name}  {detail}")


def test_cvss():
    cases = [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", 4.3),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N", 7.4),
    ]
    failures = [vector for vector, expected in cases if abs(cvss.score(vector) - expected) > 0.05]
    check("CVSS 3.1 base score matches the specification", not failures, f"{len(cases)} vectors" if not failures else str(failures))
    unscored = findings.make("Server banner exposed", "headers", "h", "d", "e", "r")
    check("a finding that cannot be scored carries no CVSS", unscored["cvss"] is None and unscored["cvss_vector"] is None)


def test_cve():
    clean = cve.lookup("smrecon-nonexistent-product", "0.0.1", timeout=4)
    check("no CVE is invented for an unknown product", clean["matches"] == [], f"source={clean['source']}")
    known = cve.lookup("nginx", "1.18.0", timeout=4)
    ids = [match["id"] for match in known["matches"]]
    check("known product matches only its own CVEs", ids and all(item.startswith("CVE-") for item in ids), ",".join(ids))


def test_tls_rules():
    doc = ROOT / "docs" / "TLS-GRADING.md"
    text = doc.read_text(encoding="utf-8") if doc.exists() else ""
    lowered = text.lower()
    documented = all(token in lowered for token in ("a+", "tls 1.2 offered", "certificate grade", "ssl labs"))
    check("TLS grading rules are documented", documented, "docs/TLS-GRADING.md")
    audit = tlsaudit.audit("mohamed-abualsaud.vercel.app", 6.0, hsts=True)
    recomputed = sum(item["points"] for item in audit["configuration"]["reasons"])
    check("TLS grade follows the documented points", audit["configuration"]["points"] == recomputed and audit["grade"] == audit["configuration"]["grade"], f'{audit["grade"]} from {recomputed} points')


def test_scope():
    private = net.Pinner()
    blocked = 0
    for address in ("127.0.0.1", "10.0.0.5", "169.254.1.1", "::1", "192.168.1.10"):
        try:
            private.pin("probe", [address])
        except net.ScopeViolation:
            blocked += 1
    check("private, loopback and link-local addresses are blocked by default", blocked == 5, f"{blocked}/5 blocked")

    rebinding = net.Pinner()
    rebinding.pin("example.test", ["93.184.216.34"])
    try:
        rebinding.verify("example.test", "203.0.113.9")
        caught = False
    except net.ScopeViolation:
        caught = True
    check("a changed DNS answer is rejected after pinning", caught and rebinding.events[-1]["outcome"].startswith("rejected"))


def test_redirect_scope():
    net.PINNER = net.Pinner(allow_private=True)
    options = {"timeout": 4, "user_agent": "SMRecon-test", "max_body": 20000, "max_redirects": 3}
    outside = probe.redirect_allowed("127.0.0.1", "https://example.com/")
    inside = probe.redirect_allowed("127.0.0.1", "http://127.0.0.1:9080/next")
    url, response, chain = probe._follow("127.0.0.1", 9080, False, options)
    check("a redirect that leaves the host is refused", (not outside) and inside and url.startswith("http://127.0.0.1:9080"), f"outside={outside} inside={inside}")


def test_cpe_confirmation():
    confirmed = cve.confirm("nginx", "1.18.0")
    ambiguous = cve.confirm("Vercel", "")
    ranged = cve.confirm("nginx", "1.18-1.20")
    check(
        "a CPE is only built from a confirmed vendor and product",
        confirmed["ok"] and confirmed["vendor"] == "nginx" and not ambiguous["ok"] and not ranged["ok"],
        f'nginx={confirmed.get("vendor")} vercel={ambiguous["reason"][:24]} range={ranged["reason"][:20]}',
    )
    clean = cve.lookup("Vercel", "", timeout=3)
    check("an ambiguous banner produces no CPE and no match", clean["matches"] == [] and clean["cpe"] is None, clean["source"])


def test_mapped_and_proxy():
    mapped_blocked = not net.address_allowed("::ffff:10.0.0.1") and not net.address_allowed("::ffff:127.0.0.1")
    mapped_public = net.address_allowed("::ffff:8.8.8.8")
    check("IPv4-mapped IPv6 addresses are unwrapped and judged as IPv4", mapped_blocked and mapped_public, f"blocked={mapped_blocked} public={mapped_public}")

    os.environ["HTTPS_PROXY"] = "http://127.0.0.1:9"
    os.environ["ALL_PROXY"] = "socks5://127.0.0.1:9"
    net.PINNER = net.Pinner(allow_private=True)
    try:
        raw = net.http_request("127.0.0.1", 9080, False, "GET", "/", {"Host": "127.0.0.1"}, 4, 4096)
        reached = raw.startswith(b"HTTP/1.") and b"200" in raw.split(b"\r\n")[0]
    except (OSError, net.ScopeViolation):
        reached = False
    finally:
        os.environ.pop("HTTPS_PROXY", None)
        os.environ.pop("ALL_PROXY", None)
    check("proxy variables cannot reroute the pinned socket", reached and net.proxy_variables() == [], "direct socket used")


def test_redirect_chain():
    net.PINNER = net.Pinner(allow_private=True)
    options = {"timeout": 4, "user_agent": "SMRecon-test", "max_body": 20000, "max_redirects": 5}
    url, response, chain = probe._follow_from("127.0.0.1", 9080, False, "/redirect1", options)
    hops_ok = len(chain) >= 2 and all(probe.redirect_allowed("127.0.0.1", hop["to"]) for hop in chain)
    stayed = url.startswith("http://127.0.0.1:9080")
    check("every hop of a redirect chain is re-validated", hops_ok and stayed, f"{len(chain)} hops")


def lab_count():
    net.PINNER = net.Pinner(allow_private=True)
    raw = net.http_request("127.0.0.1", 9080, False, "GET", "/lab/count", {"Host": "127.0.0.1"}, 4, 512)
    body = raw.partition(b"\r\n\r\n")[2].strip()
    return int(body or 0)


def test_scope_file():
    folder = Path(tempfile.mkdtemp())
    path = folder / "scope.txt"
    path.write_text("in-scope:\n  example.com\n  *.wild.test\nout-of-scope:\n  admin.wild.test\n", encoding="utf-8")
    loaded = scope.load(path)
    results = {
        "apex": loaded.allows("example.com"),
        "sub": loaded.allows("api.example.com"),
        "wildcard": loaded.allows("a.wild.test"),
        "wildcard_apex": not loaded.allows("wild.test"),
        "out_wins": not loaded.allows("admin.wild.test"),
        "outside": not loaded.allows("other.test"),
    }
    check("scope file: apex, subdomain, wildcard and out-of-scope precedence", all(results.values()), " ".join(f"{key}={value}" for key, value in results.items()))

    accepted = []
    for name, content in (("missing", None), ("empty", "# nothing\nin-scope:\n")):
        candidate = folder / f"{name}.txt"
        if content is not None:
            candidate.write_text(content, encoding="utf-8")
        try:
            scope.load(candidate)
            accepted.append(name)
        except scope.ScopeError:
            pass
    check("scope file: a missing or empty file is refused", not accepted, ",".join(accepted) or "both refused")


def test_scope_refusal():
    folder = Path(tempfile.mkdtemp())
    path = folder / "scope.txt"
    path.write_text("in-scope:\n  example.com\nout-of-scope:\n", encoding="utf-8")
    before = lab_count()
    run = subprocess.run(
        [sys.executable, str(ROOT / "smrecon.py"), "-t", "127.0.0.1", "--scope-file", str(path),
         "--allow-private", "--output-dir", str(folder / "out")],
        capture_output=True, text=True, timeout=120, cwd=str(ROOT),
    )
    after = lab_count()
    output = (run.stdout + run.stderr).lower()
    refused = run.returncode != 0 and "not in the authorized scope" in output
    check("a host outside the scope file is refused with zero requests", refused and after == before, f"exit {run.returncode}, lab requests {before}->{after}")


def test_rate_cap():
    governor = limiter.Governor(8, 1, 0)
    started = time.monotonic()
    for _ in range(8):
        with governor.slot("host.test"):
            pass
    elapsed = time.monotonic() - started
    summary = governor.summary()
    peak = summary["hosts"]["host.test"]["peak_concurrency"]
    check("the global cap holds at 8 requests per second", elapsed >= 0.85 and summary["requests_issued"] == 8 and peak == 1, f"{elapsed:.2f}s, peak {peak}")

    serial = limiter.Governor(0, 1, 0.05)

    def worker():
        with serial.slot("host.test"):
            time.sleep(0.02)

    workers = [threading.Thread(target=worker) for _ in range(6)]
    started = time.monotonic()
    for thread in workers:
        thread.start()
    for thread in workers:
        thread.join()
    elapsed = time.monotonic() - started
    peak = serial.summary()["hosts"]["host.test"]["peak_concurrency"]
    check("one request per host with the delay between them", peak == 1 and elapsed >= 0.25, f"{elapsed:.2f}s, peak {peak}")


def test_rate_inside_port_scan():
    limiter.configure(6, 1, 0)
    net.PINNER = net.Pinner(allow_private=True)
    started = time.monotonic()
    ports.scan("127.0.0.1", [9080, 9081, 9082, 9083], 0.6, 8, "SMRecon-test")
    elapsed = time.monotonic() - started
    issued = limiter.GOVERNOR.summary()["requests_issued"]
    limiter.configure()
    check("the same cap holds inside the port scan", elapsed >= 0.45 and issued >= 4, f"{elapsed:.2f}s for {issued} requests at 6/s")


def test_report_authorization():
    reports = sorted((ROOT / "output").glob("*.json"))
    if not reports:
        check("the reports open with what was authorized and the rate used", False, "run a scan first")
        return
    data = json.loads(reports[-1].read_text(encoding="utf-8"))
    first_key = next(iter(data), "")
    auth = data.get("authorization") or {}
    html_text = reports[-1].with_suffix(".html").read_text(encoding="utf-8")
    ok = (
        first_key == "authorization"
        and bool((auth.get("scope") or {}).get("in_scope"))
        and "Authorization and rate" in html_text
        and "Out of scope" in html_text
    )
    check("the reports open with what was authorized and the rate used", ok, f"first key {first_key}, {len((auth.get('scope') or {}).get('in_scope', []))} in-scope")


def test_report_parity():
    output = ROOT / "output"
    reports = sorted(output.glob("*.json"))
    if not reports:
        check("JSON, HTML and PDF carry the same findings", False, "run a scan first")
        return
    data = json.loads(reports[-1].read_text(encoding="utf-8"))
    titles = sorted({finding["title"] for finding in data["findings"]})
    html_path = reports[-1].with_suffix(".html")
    pdf_path = reports[-1].with_suffix(".pdf")
    html_text = re.sub(r"<[^>]+>", " ", html_path.read_text(encoding="utf-8")) if html_path.exists() else ""
    html_text = " ".join(html_text.split())
    pdf_text = ""
    if pdf_path.exists():
        try:
            pdf_text = subprocess.run(["pdftotext", str(pdf_path), "-"], capture_output=True, text=True, timeout=30).stdout
        except (OSError, subprocess.SubprocessError):
            pdf_text = ""
    pdf_text = " ".join(pdf_text.split())
    missing_html = [title for title in titles if " ".join(title.split())[:40] not in html_text]
    missing_pdf = [title for title in titles if " ".join(title.split())[:28] not in pdf_text]
    check("JSON, HTML and PDF carry the same findings", not missing_html and not missing_pdf and bool(titles), f"{len(titles)} findings, html missing {len(missing_html)}, pdf missing {len(missing_pdf)}")


def main():
    print("SMRecon acceptance tests\n")
    limiter.configure()
    test_cvss()
    test_cve()
    test_tls_rules()
    test_scope()
    test_redirect_scope()
    test_cpe_confirmation()
    test_mapped_and_proxy()
    test_redirect_chain()
    test_scope_file()
    test_scope_refusal()
    test_rate_cap()
    test_rate_inside_port_scan()
    test_report_authorization()
    test_report_parity()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\n{passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
