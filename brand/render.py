import os
import subprocess
import sys
import tempfile
from pathlib import Path

BROWSERS = ["google-chrome", "chromium", "chromium-browser", "chrome"]


def _browser():
    override = os.environ.get("CHROME")
    if override:
        return override
    for name in BROWSERS:
        from shutil import which
        if which(name):
            return name
    raise SystemExit("no chrome binary found, set CHROME=/path/to/chrome")


def render(svg_path, out_path, width, height, scale=2):
    svg = Path(svg_path).read_text(encoding="utf-8")
    page = (
        "<!doctype html><html><head><meta charset=\"utf-8\"><style>"
        "html,body{margin:0;padding:0;background:#080b10;overflow:hidden}"
        "svg{display:block}"
        f"</style></head><body>{svg}</body></html>"
    )
    handle = Path(tempfile.gettempdir()) / "smrecon-brand.html"
    handle.write_text(page, encoding="utf-8")
    command = [
        _browser(),
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--hide-scrollbars",
        f"--force-device-scale-factor={scale}",
        f"--window-size={width},{height}",
        f"--screenshot={out_path}",
        "file://" + str(handle),
    ]
    subprocess.run(command, check=True, capture_output=True)
    print(f"{out_path} {width * scale}x{height * scale}")


def main():
    root = Path(__file__).resolve().parent
    out = root.parent / "assets"
    out.mkdir(exist_ok=True)
    scale = int(sys.argv[1]) if len(sys.argv) > 1 else 2
    render(root / "banner.svg", out / "banner.png", 1280, 640, scale)
    render(root / "square.svg", out / "square.png", 1080, 1080, scale)
    render(root / "avatar.svg", out / "avatar.png", 512, 512, scale)


if __name__ == "__main__":
    main()
