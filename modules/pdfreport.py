from datetime import datetime
from pathlib import Path

from . import scoring

PAGE_WIDTH = 595.28
PAGE_HEIGHT = 841.89
MARGIN = 44.0
CONTENT_WIDTH = PAGE_WIDTH - 2 * MARGIN

COLORS = {
    "bg": (0.0, 0.0, 0.0),
    "panel": (0.039, 0.039, 0.039),
    "panel2": (0.055, 0.055, 0.055),
    "line": (0.118, 0.157, 0.212),
    "text": (0.902, 0.929, 0.969),
    "muted": (0.490, 0.557, 0.651),
    "dim": (0.290, 0.353, 0.439),
    "accent": (0.239, 0.863, 0.592),
    "critical": (1.0, 0.302, 0.310),
    "high": (1.0, 0.541, 0.239),
    "medium": (1.0, 0.831, 0.231),
    "low": (0.302, 0.671, 0.969),
    "info": (0.553, 0.608, 0.690),
}

FONTS = {"body": "F1", "bold": "F2", "mono": "F3", "monobold": "F4"}
WIDTH_FACTOR = {"F1": 0.505, "F2": 0.552, "F3": 0.600, "F4": 0.600}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _esc(text):
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _measure(text, size, font):
    return len(text) * size * WIDTH_FACTOR[font]


def _wrap(text, width, size, font):
    words = str(text).split()
    if not words:
        return [""]
    lines = []
    current = words[0]
    for word in words[1:]:
        candidate = current + " " + word
        if _measure(candidate, size, font) <= width:
            current = candidate
        else:
            lines.append(current)
            current = word
    lines.append(current)
    return lines


def _clip(text, width, size, font):
    text = str(text)
    if _measure(text, size, font) <= width:
        return text
    trimmed = text
    while trimmed and _measure(trimmed + "...", size, font) > width:
        trimmed = trimmed[:-1]
    return trimmed + "..."


class Document:
    def __init__(self):
        self.streams = [[]]
        self.page = 0

    def op(self, value):
        self.streams[self.page].append(value + "\n")

    def color(self, name, stroke=False):
        red, green, blue = COLORS[name]
        operator = "RG" if stroke else "rg"
        self.op(f"{red:.3f} {green:.3f} {blue:.3f} {operator}")

    def rect(self, x, y, width, height, name):
        self.color(name)
        self.op(f"{x:.2f} {y:.2f} {width:.2f} {height:.2f} re f")

    def box(self, x, y, width, height, fill, stroke, line_width=0.7):
        if fill:
            self.rect(x, y, width, height, fill)
        if stroke:
            self.color(stroke, stroke=True)
            self.op(f"{line_width:.2f} w {x:.2f} {y:.2f} {width:.2f} {height:.2f} re S")

    def line(self, x1, y1, x2, y2, name, width=0.6):
        self.color(name, stroke=True)
        self.op(f"{width:.2f} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S")

    def text(self, x, y, value, size, font="F1", name="text", align="left", width=0.0):
        payload = _esc(str(value))
        if align != "left" and width:
            offset = width - _measure(str(value), size, font)
            x = x + offset if align == "right" else x + offset / 2
        self.color(name)
        self.op(f"BT /{font} {size:.2f} Tf 1 0 0 1 {x:.2f} {y:.2f} Tm ({payload}) Tj ET")

    def new_page(self):
        self.streams.append([])
        self.page += 1

    def serialize(self):
        objects = {}
        objects[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objects[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
        objects[4] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
        objects[5] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"
        objects[6] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>"
        kids = []
        object_id = 7
        for stream in self.streams:
            content_id = object_id + 1
            page_body = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH:.2f} {PAGE_HEIGHT:.2f}] "
                "/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            )
            objects[object_id] = page_body.encode("latin-1")
            data = "".join(stream).encode("latin-1", "replace")
            objects[content_id] = (
                b"<< /Length " + str(len(data)).encode() + b" >>\nstream\n" + data + b"\nendstream"
            )
            kids.append(f"{object_id} 0 R")
            object_id += 2
        objects[2] = (
            f"<< /Type /Pages /Count {len(self.streams)} /Kids [{' '.join(kids)}] >>"
        ).encode("latin-1")

        output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = {}
        for identifier in sorted(objects):
            offsets[identifier] = len(output)
            output += f"{identifier} 0 obj\n".encode("latin-1") + objects[identifier] + b"\nendobj\n"
        xref_position = len(output)
        total = max(objects) + 1
        output += f"xref\n0 {total}\n".encode("latin-1")
        output += b"0000000000 65535 f \n"
        for identifier in range(1, total):
            offset = offsets.get(identifier, 0)
            output += f"{offset:010d} 00000 n \n".encode("latin-1")
        output += (
            f"trailer\n<< /Size {total} /Root 1 0 R >>\nstartxref\n{xref_position}\n%%EOF\n"
        ).encode("latin-1")
        return bytes(output)


class Report:
    def __init__(self, result):
        self.result = result
        self.doc = Document()
        self.y = PAGE_HEIGHT - MARGIN
        self.risk = result["risk"]

    def build(self):
        self.page_chrome()
        self.header()
        self.risk_panel()
        self.facts()
        self.authorization()
        self.findings()
        self.confidence()
        self.table_section("Out of scope - not touched", ["HOST", "FOUND BY"], self.skipped_rows(), [300, 207], "nothing outside the scope file surfaced")
        self.table_section("Hosts", ["HOST", "STATUS", "TECHNOLOGIES", "TLS ISSUER", "TITLE"], self.host_rows(), [165, 42, 88, 104, 108])
        self.table_section("TLS audit", ["CHECK", "VALUE"], self.tls_rows(), [110, 397])
        self.table_section("Open ports and services", ["PORT", "SERVICE", "PRODUCT", "BANNER"], self.port_rows(), [45, 70, 120, 272])
        self.table_section("Web surface", ["ITEM", "VALUE"], self.web_rows(), [90, 417])
        self.table_section("Cloud bucket checks", ["BUCKET", "STATUS", "STATE"], self.bucket_rows(), [200, 60, 247], "no bucket of interest answered")
        self.table_section("Subdomain surface", ["NAME", "ADDRESSES"], self.subdomain_rows(), [260, 250], self.subdomain_note())
        self.table_section("Takeover check", ["HOST", "CNAME TARGET", "SERVICE", "STATE"], self.takeover_rows(), [170, 190, 110, 40])
        self.table_section("DNS records", ["TYPE", "VALUE"], self.dns_rows(), [60, 450])
        self.finalize()
        return self.doc.serialize()

    def page_chrome(self):
        self.doc.rect(-2, -2, PAGE_WIDTH + 4, PAGE_HEIGHT + 4, "bg")

    def ensure(self, height):
        if self.y - height < MARGIN + 30:
            self.doc.new_page()
            self.page_chrome()
            self.y = PAGE_HEIGHT - MARGIN
            self.doc.text(MARGIN, self.y - 8, "SMRecon  ·  " + self.result["target"], 8, "F3", "dim")
            self.doc.line(MARGIN, self.y - 16, PAGE_WIDTH - MARGIN, self.y - 16, "line")
            self.y -= 32

    def header(self):
        top = PAGE_HEIGHT - MARGIN
        self.doc.text(MARGIN, top - 14, "SMRecon", 21, "F2", "text")
        self.doc.text(
            MARGIN,
            top - 28,
            "authorized reconnaissance report  ·  MIT  ·  Mohamed Abualsaud SM",
            7.5,
            "F1",
            "muted",
        )
        right = PAGE_WIDTH - MARGIN
        self.doc.text(right - 200, top - 4, "TARGET", 7, "F1", "muted", "right", 200)
        self.doc.text(right - 200, top - 17, self.result["target"], 10.5, "F3", "accent", "right", 200)
        self.doc.text(right - 200, top - 29, self.result["started_at"], 7.5, "F3", "muted", "right", 200)
        self.doc.line(MARGIN, top - 42, right, top - 42, "line")
        self.y = top - 60

    def risk_panel(self):
        height = 78
        self.ensure(height + 12)
        top = self.y
        self.doc.box(MARGIN, top - height, CONTENT_WIDTH, height, "panel", "line")
        self.doc.text(MARGIN + 18, top - 18, "RISK SCORE", 7, "F1", "muted")
        self.doc.text(MARGIN + 18, top - 50, str(self.risk["score"]), 30, "F2", "text")
        self.doc.text(
            MARGIN + 18,
            top - 66,
            f"GRADE {self.risk['grade']}  ·  {len(self.result['findings'])} FINDINGS",
            7,
            "F1",
            "muted",
        )
        cells_left = MARGIN + 150
        cells_width = CONTENT_WIDTH - 168
        cell = cells_width / 5
        for index, severity in enumerate(SEVERITY_ORDER):
            left = cells_left + index * cell
            self.doc.box(left + 3, top - 58, cell - 8, 44, "panel2", "line")
            self.doc.text(left + 12, top - 34, str(self.risk["counts"].get(severity, 0)), 16, "F2", severity)
            self.doc.text(left + 12, top - 48, severity.upper(), 6.5, "F1", "muted")
        self.y = top - height - 18

    def facts(self):
        pairs = [
            ("IPv4", ", ".join(self.result["dns"].get("A", [])) or "none"),
            ("HTTP STATUS", str(self.result["hosts"][0]["status"]) if self.result["hosts"] else "n/a"),
            ("TLS ISSUER", self.tls_value("issuer")),
            ("TLS EXPIRES", self.tls_value("expires")),
            ("NAMES FOUND", str(len(self.result["subdomains"]["names"]))),
            ("PORTS TESTED", str(len(self.result["ports_tested"]))),
            ("DURATION", f"{self.result['duration']}s"),
            ("THREADS", str(self.result.get("threads", "")) or "-"),
        ]
        column_width = CONTENT_WIDTH / 2
        row_height = 26
        rows = (len(pairs) + 1) // 2
        self.ensure(rows * row_height + 10)
        top = self.y
        for index, (label, value) in enumerate(pairs):
            column = index % 2
            row = index // 2
            left = MARGIN + column * column_width
            baseline = top - row * row_height
            self.doc.box(left, baseline - 22, column_width - 8, 22, "panel", None)
            self.doc.text(left + 8, baseline - 8, label, 6, "F1", "muted")
            self.doc.text(left + 8, baseline - 18, _clip(value, column_width - 24, 8.5, "F3"), 8.5, "F3", "text")
        self.y = top - rows * row_height - 14

    def authorization(self):
        auth = self.result.get("authorization") or {}
        scope_info = auth.get("scope") or {}
        rate = auth.get("rate") or {}
        requests = auth.get("requests") or {}
        pairs = [
            ("SCOPE FILE", scope_info.get("file", "-")),
            ("IN SCOPE", ", ".join(scope_info.get("in_scope", [])) or "-"),
            ("OUT OF SCOPE", ", ".join(scope_info.get("out_of_scope", [])) or "none"),
            (
                "RATE",
                f'{rate.get("requests_per_second", "-")} req/s  ·  {rate.get("host_concurrency", "-")} per host  ·  {rate.get("host_delay_seconds", "-")}s delay',
            ),
            ("REQUESTS ISSUED", str(requests.get("requests_issued", "-"))),
            ("SLOW MODE", "on" if rate.get("slow_mode") else "off"),
            ("RUN STARTED", auth.get("started_at", "-")),
            ("RUN FINISHED", auth.get("finished_at", "-")),
        ]
        self.heading("Authorization and rate")
        column_width = CONTENT_WIDTH / 2
        row_height = 26
        rows = (len(pairs) + 1) // 2
        self.ensure(rows * row_height + 10)
        top = self.y
        for index, (label, value) in enumerate(pairs):
            column = index % 2
            row = index // 2
            left = MARGIN + column * column_width
            baseline = top - row * row_height
            self.doc.box(left, baseline - 22, column_width - 8, 22, "panel", None)
            self.doc.text(left + 8, baseline - 8, label, 6, "F1", "muted")
            self.doc.text(left + 8, baseline - 18, _clip(value, column_width - 24, 8.5, "F3"), 8.5, "F3", "text")
        self.y = top - rows * row_height - 14

    def skipped_rows(self):
        rows = []
        for row in (self.result.get("authorization") or {}).get("out_of_scope_skipped", []):
            rows.append([row.get("host", ""), row.get("source", "")])
        return rows

    def tls_value(self, key):
        if not self.result["hosts"]:
            return "n/a"
        tls = self.result["hosts"][0].get("tls") or {}
        return tls.get(key) or "n/a"

    def heading(self, text, note=""):
        self.ensure(26)
        self.doc.text(MARGIN, self.y - 8, text.upper(), 7.5, "F2", "muted")
        if note:
            self.doc.text(MARGIN + 120, self.y - 8, note, 7, "F1", "dim")
        self.doc.line(MARGIN, self.y - 15, PAGE_WIDTH - MARGIN, self.y - 15, "line")
        self.y -= 24

    def findings(self):
        self.heading("Findings")
        findings = scoring.sorted_findings(self.result["findings"])
        if not findings:
            self.doc.text(MARGIN, self.y - 8, "No issues matched the enabled checks.", 9, "F1", "muted")
            self.y -= 20
            return
        for finding in findings:
            detail_lines = _wrap(finding["detail"], CONTENT_WIDTH - 34, 8, "F1")
            evidence_lines = _wrap(finding["evidence"], CONTENT_WIDTH - 34, 7.5, "F3")
            fix_lines = _wrap("fix  " + finding.get("remediation", ""), CONTENT_WIDTH - 34, 7.5, "F1")
            height = 20 + len(detail_lines) * 10 + len(evidence_lines) * 9 + len(fix_lines) * 9 + 18
            self.ensure(height + 6)
            top = self.y
            self.doc.box(MARGIN, top - height, CONTENT_WIDTH, height, "panel", "line")
            self.doc.rect(MARGIN, top - height, 3, height, finding["severity"])
            self.doc.text(MARGIN + 14, top - 13, _clip(finding["title"], CONTENT_WIDTH - 120, 9.5, "F2"), 9.5, "F2", "text")
            badge_width = 46
            self.doc.text(
                PAGE_WIDTH - MARGIN - 12 - badge_width,
                top - 13,
                (f'{finding["cvss"]} {finding["severity"].upper()}' if finding.get("cvss") is not None else f'NOT SCORED {finding["severity"].upper()}'), 
                6.5,
                "F2",
                finding["severity"],
                "right",
                badge_width,
            )
            cursor = top - 26
            for line in detail_lines:
                self.doc.text(MARGIN + 14, cursor, line, 8, "F1", "muted")
                cursor -= 10
            for line in evidence_lines:
                self.doc.text(MARGIN + 14, cursor, line, 7.5, "F3", "low")
                cursor -= 9
            for line in fix_lines:
                self.doc.text(MARGIN + 14, cursor, line, 7.5, "F1", "accent")
                cursor -= 9
            self.y = top - height - 6

    def confidence(self):
        self.heading("Assessment Confidence & Limitations")
        buckets = {"confirmed": [], "potential": [], "informational": [], "not verified": []}
        for finding in scoring.sorted_findings(self.result["findings"]):
            if finding.get("cvss") is None:
                buckets["informational"].append(finding["title"])
            elif finding.get("confidence") == "potential":
                buckets["potential"].append(f'{finding["title"]} - {finding.get("cvss_vector", "")}')
            else:
                buckets["confirmed"].append(f'{finding["title"]} ({finding["cvss"]} {finding.get("cvss_rating", "")})')
        buckets["not verified"] = list(self.result.get("limits", []))
        for name in ("confirmed", "potential", "informational", "not verified"):
            items = buckets[name] or ["none"]
            self.ensure(20 + len(items) * 11)
            self.doc.text(MARGIN, self.y - 9, f"{name.upper()} ({len(buckets[name])})", 7.5, "F2", "muted")
            self.y -= 16
            for item in items:
                for line in _wrap("- " + item, CONTENT_WIDTH - 12, 7.5, "F1"):
                    self.ensure(12)
                    self.doc.text(MARGIN + 6, self.y - 8, line, 7.5, "F1", "text")
                    self.y -= 10
            self.y -= 4

    def table_section(self, title, headers, rows, widths, note=""):
        self.heading(title, note)
        if not rows:
            self.doc.text(MARGIN, self.y - 8, "nothing found", 8.5, "F1", "muted")
            self.y -= 22
            return
        row_height = 16
        self.ensure(row_height * 2)
        self.doc.box(MARGIN, self.y - row_height, CONTENT_WIDTH, row_height, "panel2", "line")
        cursor = MARGIN + 8
        for index, header in enumerate(headers):
            self.doc.text(cursor, self.y - 11, header, 6.5, "F2", "muted")
            cursor += widths[index]
        self.y -= row_height
        for row in rows:
            self.ensure(row_height + 4)
            self.doc.line(MARGIN, self.y - row_height, PAGE_WIDTH - MARGIN, self.y - row_height, "line")
            cursor = MARGIN + 8
            for index, cell in enumerate(row):
                value = _clip(str(cell), widths[index] - 8, 7.5, "F3")
                self.doc.text(cursor, self.y - 11, value, 7.5, "F3", "text")
                cursor += widths[index]
            self.y -= row_height
        self.y -= 14

    def host_rows(self):
        return [
            [
                host["host"],
                str(host["status"] or "none"),
                ", ".join(host["technologies"]) or "-",
                (host.get("tls") or {}).get("issuer") or "-",
                host["title"] or "-",
            ]
            for host in self.result["hosts"]
        ]

    def tls_rows(self):
        tls = self.result.get("tls") or {}
        certificate = tls.get("certificate") or {}
        return [
            ["method", tls.get("method", "not run")],
            ["config grade", f'{tls.get("configuration", {}).get("grade", "-")} ({tls.get("configuration", {}).get("points", 0)}/{tls.get("configuration", {}).get("max", 0)})'],
            ["cert grade", f'{tls.get("certificate", {}).get("grade", "-")} ({tls.get("certificate", {}).get("points", 0)}/3)'],
            ["protocols", ", ".join(label for label, on in (tls.get("protocols") or {}).items() if on) or "none"],
            ["weak ciphers", ", ".join(tls.get("weak_ciphers", [])) or "none accepted"],
            ["issuer", certificate.get("issuer", {}).get("organizationName", "") or "-"],
            ["expires", certificate.get("not_after", "") or "-"],
            ["days left", str(tls.get("days_left", "-"))],
            ["hostname", "covered" if tls.get("hostname_matched") else "not covered"],

        ]

    def port_rows(self):
        return [
            [str(row["port"]), row["service"], " ".join(part for part in (row.get("product"), row.get("version")) if part) or "-", row["banner"] or "-"]
            for row in self.result["ports"]
        ]

    def web_rows(self):
        web = self.result.get("web") or {}
        cookies = ", ".join(cookie["name"] for cookie in web.get("cookies", [])) or "none"
        return [
            ["stack", ", ".join(web.get("technologies", [])) or "-"],
            ["edge / waf", ", ".join(web.get("cdn", [])) or "none detected"],
            ["cookies", cookies],
            ["methods", web.get("methods", {}).get("allow") or "not advertised"],
            ["robots", f'{len(web.get("robots", {}).get("disallow", []))} path(s)' if web.get("robots", {}).get("present") else "absent"],
            ["sitemap", f'{web.get("sitemap", {}).get("urls", 0)} url(s)' if web.get("sitemap", {}).get("present") else "absent"],
            ["paths found", str(len(web.get("paths", [])))],
        ]

    def bucket_rows(self):
        return [
            [row["bucket"], str(row["status"]), row["state"]]
            for row in self.result.get("buckets", [])
            if row.get("state") != "free"
        ]

    def subdomain_note(self):
        wildcard = self.result["subdomains"].get("wildcard") or {}
        if wildcard.get("wildcard"):
            return "wildcard dns active, wordlist disabled"
        return ""

    def subdomain_rows(self):
        return [
            [row["name"], ", ".join(row["addresses"]) or "no A/AAAA"]
            for row in self.result["subdomains"]["resolved"]
        ]

    def takeover_rows(self):
        rows = []
        for row in self.result["takeover"]["checked"]:
            target = row["chain"][-1]["to"] if row["chain"] else "-"
            rows.append([row["host"], target, row["service"] or "-", "dangling" if row["dangling"] else "clean"])
        return rows

    def dns_rows(self):
        rows = []
        for record_type, values in self.result["dns"].items():
            for value in values:
                rows.append([record_type, value])
        return rows

    def finalize(self):
        total = len(self.doc.streams)
        stamp = self.result["finished_at"]
        for index in range(total):
            self.doc.page = index
            self.doc.line(MARGIN, MARGIN + 16, PAGE_WIDTH - MARGIN, MARGIN + 16, "line")
            self.doc.text(
                MARGIN,
                MARGIN + 4,
                f"SMRecon {self.result['version']}  ·  generated {stamp}  ·  run only against hosts you are authorized to test",
                6.5,
                "F1",
                "dim",
            )
            self.doc.text(
                PAGE_WIDTH - MARGIN - 40,
                MARGIN + 4,
                f"{index + 1}/{total}",
                6.5,
                "F3",
                "muted",
                "right",
                40,
            )
        self.doc.page = total - 1


def write(result, output_dir, console=None, stamp=None):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = stamp or datetime.now().strftime("%Y%m%d-%H%M%S")
    safe_target = result["target"].replace(".", "_")
    path = output_dir / f"smrecon-{safe_target}-{stamp}.pdf"
    path.write_bytes(Report(result).build())
    if console:
        console.ok(f"pdf report: {path}")
    return str(path)
