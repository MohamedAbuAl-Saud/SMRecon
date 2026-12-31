import ipaddress
from pathlib import Path

IN_SCOPE = "in-scope"
OUT_OF_SCOPE = "out-of-scope"
SECTIONS = {
    "in-scope": IN_SCOPE,
    "in_scope": IN_SCOPE,
    "out-of-scope": OUT_OF_SCOPE,
    "out_of_scope": OUT_OF_SCOPE,
}


class ScopeError(Exception):
    pass


def normalize(target):
    value = (target or "").strip().lower()
    for prefix in ("https://", "http://"):
        if value.startswith(prefix):
            value = value[len(prefix):]
    value = value.split("/")[0].split("?")[0].split(":")[0]
    value = value.rstrip(".")
    if not value:
        raise ScopeError("empty target")
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    if "." not in value:
        raise ScopeError(f"not a domain: {value}")
    return value


class Rule:
    def __init__(self, raw):
        text = raw.strip()
        if text.startswith("- "):
            text = text[2:].strip()
        elif text.startswith("-"):
            text = text[1:].strip()
        self.wildcard = text.startswith("*.")
        self.host = normalize(text[2:] if self.wildcard else text)
        self.text = f"*.{self.host}" if self.wildcard else self.host
        try:
            ipaddress.ip_address(self.host)
            self.address = True
        except ValueError:
            self.address = False

    def matches(self, host):
        if self.address:
            return host == self.host
        if self.wildcard:
            return host.endswith("." + self.host)
        return host == self.host or host.endswith("." + self.host)


class Scope:
    def __init__(self, path, in_scope, out_of_scope):
        self.path = Path(path)
        self.in_scope = in_scope
        self.out_of_scope = out_of_scope

    def allows(self, host):
        name = normalize(host)
        if any(rule.matches(name) for rule in self.out_of_scope):
            return False
        return any(rule.matches(name) for rule in self.in_scope)

    def check(self, host):
        name = normalize(host)
        if self.allows(name):
            return name
        raise ScopeError(f"{name} is not in the authorized scope of {self.path}")

    def describe(self):
        return {
            "file": str(self.path),
            "in_scope": [rule.text for rule in self.in_scope],
            "out_of_scope": [rule.text for rule in self.out_of_scope],
            "in_scope_rules": len(self.in_scope),
            "out_of_scope_rules": len(self.out_of_scope),
        }


def load(path):
    path = Path(path)
    if not path.exists():
        raise ScopeError(
            f"scope file not found: {path}. Copy scope.txt.example to {path.name} and list the hosts you are authorized to test."
        )
    section = None
    in_scope = []
    out_of_scope = []
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        key = line.lower().rstrip(":")
        if key in SECTIONS:
            section = SECTIONS[key]
            continue
        if section is None:
            raise ScopeError(f"{path}:{number}: entry outside a section, start with 'in-scope:' or 'out-of-scope:'")
        try:
            rule = Rule(line)
        except ScopeError as error:
            raise ScopeError(f"{path}:{number}: {error}")
        (in_scope if section == IN_SCOPE else out_of_scope).append(rule)
    if not in_scope:
        raise ScopeError(f"{path} lists no in-scope host. Add at least one entry under 'in-scope:', the tool does not run without it.")
    return Scope(path, in_scope, out_of_scope)
