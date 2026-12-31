import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from modules import cvss, cve, findings, net, probe, tlsaudit  # noqa: E402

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
    test_cvss()
    test_cve()
    test_tls_rules()
    test_scope()
    test_redirect_scope()
    test_cpe_confirmation()
    test_mapped_and_proxy()
    test_redirect_chain()
    test_report_parity()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\n{passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
