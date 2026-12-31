import sys

from .config import Config
from .console import Console

FIELDS = (
    ("1", "target", "target"),
    ("2", "ports", "port profile"),
    ("3", "range", "port range"),
    ("4", "subdomains", "subdomain enumeration"),
    ("5", "web", "web surface checks"),
    ("6", "cloud", "cloud bucket checks"),
    ("7", "threads", "worker threads"),
    ("8", "timeout", "request timeout"),
    ("9", "dns", "DNS resolvers"),
    ("10", "output", "output directory"),
)


class Session:
    def __init__(self, settings, parser, version):
        self.settings = settings
        self.parser = parser
        self.version = version
        self.console = Console(settings.get("color", "auto"))

    def profile(self):
        if self.settings["port_range"]:
            return f'range {self.settings["port_range"]}'
        if self.settings["full_ports"]:
            return "full 65535"
        if self.settings["no_ports"]:
            return "off"
        return "top ports"

    def rate(self):
        config = Config()
        rate = config.get_float("RATE_LIMIT", 15)
        delay = config.get_float("HOST_DELAY", 0.15)
        if self.settings.get("slow"):
            factor = config.get_float("SLOW_FACTOR", 4)
            rate = rate / factor if rate else rate
            delay = delay * factor
        return {"rate": rate, "concurrency": config.get_int("HOST_CONCURRENCY", 1), "delay": delay}

    def values(self):
        return {
            "target": self.settings["target"] or "(not set)",
            "ports": self.profile(),
            "range": self.settings["port_range"] or "(unset)",
            "subdomains": "off" if self.settings["no_subdomains"] else "on",
            "web": "off" if self.settings["no_web"] else "on",
            "cloud": "off" if self.settings["no_cloud"] else "on",
            "threads": str(self.settings["threads"]),
            "timeout": str(self.settings["timeout"]),
            "dns": self.settings["dns"],
            "output": self.settings["output_dir"],
        }

    def draw(self):
        values = self.values()
        console = self.console
        console.write()
        console.write(console.paint("  SMRecon " + self.version + " - interactive", "bold"))
        scope = "private addresses blocked" if not self.settings["allow_private"] else "private addresses allowed"
        rate = self.rate()
        console.write(console.paint(f"  scope file: {self.settings['scope_file']} - {scope}", "grey"))
        console.write(console.paint(f"  rate: {rate['rate']} req/s, {rate['concurrency']} per host, {rate['delay']}s delay", "grey"))
        console.write()
        for key, field, label in FIELDS:
            value = values[field]
            console.write(f"  {console.paint(key.rjust(2) + ')', 'cyan')} {label.ljust(22)} {console.paint(value, 'text')}")
        console.write()
        console.write(f"  {console.paint('11)', 'green')} run scan")
        console.write(f"  {console.paint('12)', 'green')} help")
        console.write(f"  {console.paint(' 0)', 'yellow')} quit")
        console.write()

    def ask(self, prompt):
        try:
            value = input(prompt)
        except (EOFError, KeyboardInterrupt):
            self.console.write()
            return "0"
        if not sys.stdin.isatty():
            self.console.write(value)
        return value

    def run(self):
        console = self.console
        if console.width >= 60:
            console.splash(self.version, "authorized reconnaissance", ["Mohamed Abualsaud SM", "MIT license", "python 3.8+"])
        else:
            console.write()
            console.write(console.paint("  SMRecon " + self.version, "bold"))
            console.write(console.paint("  authorized reconnaissance", "grey"))
        console.write(console.paint("  type a number and press enter", "grey"))
        while True:
            self.draw()
            choice = self.ask(console.paint("  choose> ", "cyan")).strip()
            if choice in ("0", "q", "quit", "exit"):
                console.write(console.paint("  bye", "grey"))
                return 0
            if choice == "11":
                self.scan()
                continue
            if choice == "12":
                console.write()
                console.write(self.parser.format_help())
                continue
            field = next((field for key, field, _ in FIELDS if key == choice), None)
            if field is None:
                console.write(console.paint("  unknown choice", "yellow"))
                continue
            self.change(field)
            if not self.settings["target"]:
                console.write(console.paint("  set a target first", "yellow"))

    def change(self, field):
        console = self.console
        if field == "target":
            value = self.ask("  target host: ").strip()
            if value:
                self.settings["target"] = value
            return
        if field == "ports":
            value = self.ask("  port profile (1 top ports, 2 full 65535, 3 range, 0 off): ").strip()
            if value == "1":
                self.settings["full_ports"] = False
                self.settings["port_range"] = ""
                self.settings["no_ports"] = False
            elif value == "2":
                self.settings["full_ports"] = True
                self.settings["port_range"] = ""
                self.settings["no_ports"] = False
            elif value == "3":
                self.settings["full_ports"] = False
                self.settings["no_ports"] = False
                entered = self.ask("  port range (for example 1-1024): ").strip()
                if entered:
                    self.settings["port_range"] = entered
            elif value == "0":
                self.settings["no_ports"] = True
                self.settings["full_ports"] = False
                self.settings["port_range"] = ""
            return
        if field == "range":
            value = self.ask("  port range (empty to clear): ").strip()
            self.settings["port_range"] = value
            if value:
                self.settings["full_ports"] = False
                self.settings["no_ports"] = False
            return
        if field in ("subdomains", "web", "cloud"):
            key = {"subdomains": "no_subdomains", "web": "no_web", "cloud": "no_cloud"}[field]
            self.settings[key] = not self.settings[key]
            return
        if field in ("threads", "timeout"):
            raw = self.ask(f"  {field}: ").strip()
            try:
                if field == "threads":
                    self.settings["threads"] = max(1, int(raw))
                else:
                    self.settings["timeout"] = max(0.5, float(raw))
            except ValueError:
                console.write(console.paint("  that is not a number", "yellow"))
            return
        if field == "dns":
            value = self.ask("  resolvers (comma separated): ").strip()
            if value:
                self.settings["dns"] = value
            return
        if field == "output":
            value = self.ask("  output directory: ").strip()
            if value:
                self.settings["output_dir"] = value

    def scan(self):
        console = self.console
        if not self.settings["target"]:
            console.write(console.paint("  set a target first", "yellow"))
            return
        from smrecon import run_scan

        console.write()
        try:
            result = run_scan(self.settings, console)
        except KeyboardInterrupt:
            console.write()
            console.write(console.paint("  scan cancelled, nothing was written", "yellow"))
            return
        if not result:
            console.write(console.paint("  scan refused by the scope guard", "red"))
            return
        console.write()
        console.write(console.paint("  done", "green"))
        console.write(f'  findings {len(result["findings"])}  risk {result["risk"]["score"]}/100 grade {result["risk"]["grade"]}')
        console.write(f'  json  {result["reports"]["json"]}')
        console.write(f'  html  {result["reports"]["html"]}')
        console.write(f'  pdf   {result["reports"]["pdf"]}')
