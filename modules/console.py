import shutil
import sys
import time


class Console:
    ART = """
███████╗███╗   ███╗██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
██╔════╝████╗ ████║██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
███████╗██╔████╔██║██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
╚════██║██║╚██╔╝██║██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
███████║██║ ╚═╝ ██║██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
╚══════╝╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
"""
    ART_ASCII = r"""
  _____ __  __ _____
 / ____|  \/  |  __ \
| (___ | \  / | |__) |___  ___ ___  _ __
 \___ \| |\/| |  _  // _ \/ __/ _ \| '_ \
 ____) | |  | | | \ \  __/ (_| (_) | | | |
|_____/|_|  |_|_|  \_\___|\___\___/|_| |_|
"""
    ART_COMPACT = """
+------------------+
|     SMRecon      |
+------------------+
"""
    COLORS = {
        "reset": "\033[0m",
        "dim": "\033[2m",
        "bold": "\033[1m",
        "red": "\033[31m",
        "green": "\033[32m",
        "yellow": "\033[33m",
        "blue": "\033[34m",
        "magenta": "\033[35m",
        "cyan": "\033[36m",
        "grey": "\033[90m",
    }

    def __init__(self, mode="auto"):
        self.enabled = self._decide(mode)
        self.width = min(shutil.get_terminal_size((100, 24)).columns, 100)
        self.started = time.time()

    def _decide(self, mode):
        if mode == "always":
            return True
        if mode == "never":
            return False
        if not sys.stdout.isatty():
            return False
        if sys.platform == "win32":
            return bool(sys.stdout.isatty())
        return True

    def paint(self, text, color):
        if not self.enabled or color not in self.COLORS:
            return text
        return f"{self.COLORS[color]}{text}{self.COLORS['reset']}"

    def write(self, text=""):
        sys.stdout.write(text + "\n")
        sys.stdout.flush()

    def supports_unicode(self):
        encoding = getattr(sys.stdout, "encoding", None) or "ascii"
        try:
            "\u2588\u2554\u2550\u2557\u2502".encode(encoding)
            return True
        except (UnicodeEncodeError, LookupError):
            return False

    def separator(self):
        encoding = getattr(sys.stdout, "encoding", None) or "ascii"
        try:
            "\u00b7".encode(encoding)
            return "  \u00b7  "
        except (UnicodeEncodeError, LookupError):
            return "  -  "

    def splash(self, version, description, parts):
        if self.width >= 70 and self.supports_unicode():
            art = self.ART.strip("\n")
        elif self.width >= 48:
            art = self.ART_ASCII.strip("\n")
        else:
            art = self.ART_COMPACT.strip("\n")
        lines = art.splitlines()
        span = max(len(line) for line in lines)
        self.write()
        for line in lines:
            self.write(self.paint("  " + line, "green"))
        self.write()
        head = "  " + description
        tail = "v" + version
        gap = max(2, span + 2 - len(head) - len(tail))
        self.write(self.paint(head, "bold") + " " * gap + self.paint(tail, "yellow"))
        self.write(self.paint("  " + self.separator().join(parts), "grey"))
        self.write(self.paint("  " + "-" * min(span + 2, self.width), "cyan"))

    def step(self, index, total, text):
        head = self.paint(f"[{index}/{total}]", "cyan")
        self.write(f"{head} {self.paint(text, 'bold')}")

    def ok(self, text):
        self.write(f"  {self.paint('[+]', 'green')} {text}")

    def warn(self, text):
        self.write(f"  {self.paint('[!]', 'yellow')} {text}")

    def fail(self, text):
        self.write(f"  {self.paint('[-]', 'red')} {text}")

    def info(self, text):
        self.write(f"  {self.paint('[*]', 'grey')} {text}")

    def note(self, text):
        self.write(f"      {self.paint(text, 'grey')}")

    def table(self, headers, rows, empty="no data"):
        if not rows:
            self.info(empty)
            return
        widths = [len(str(head)) for head in headers]
        for row in rows:
            for position, cell in enumerate(row):
                widths[position] = max(widths[position], len(str(cell)))
        header_line = "  ".join(str(head).ljust(widths[i]) for i, head in enumerate(headers))
        self.write("      " + self.paint(header_line, "bold"))
        for row in rows:
            self.write("      " + "  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)))

    def elapsed(self):
        return round(time.time() - self.started, 1)
