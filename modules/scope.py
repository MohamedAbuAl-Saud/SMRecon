import ipaddress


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


def check_scope(target, allowed):
    host = normalize(target)
    for entry in allowed:
        allowed_host = normalize(entry)
        if host == allowed_host or host.endswith("." + allowed_host):
            return host
    raise ScopeError(
        f"target {host} is outside the authorized scope ({', '.join(allowed) or 'none configured'})"
    )
