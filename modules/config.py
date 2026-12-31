import os
from pathlib import Path


class Config:
    def __init__(self, root=None):
        self.root = Path(root) if root else Path(__file__).resolve().parent.parent
        self.values = {}
        self._load(self.root / ".env")

    def _load(self, path):
        if not path.exists():
            return
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or "=" not in line or line.startswith("#"):
                continue
            key, value = line.split("=", 1)
            self.values[key.strip()] = value.strip().strip('"').strip("'")

    def get(self, key, default=None):
        value = os.environ.get(key)
        if value is not None:
            return value
        return self.values.get(key, default)

    def get_int(self, key, default):
        try:
            return int(self.get(key, default))
        except (TypeError, ValueError):
            return default

    def get_float(self, key, default):
        try:
            return float(self.get(key, default))
        except (TypeError, ValueError):
            return default

    def get_list(self, key, default=""):
        raw = self.get(key, default) or ""
        return [item.strip() for item in raw.split(",") if item.strip()]

    def get_path(self, key, default):
        raw = self.get(key, default) or default
        candidate = Path(raw)
        if candidate.is_absolute():
            return candidate
        return self.root / candidate
