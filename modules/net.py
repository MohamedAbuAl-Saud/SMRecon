import ipaddress
import socket
import ssl

from . import limiter


class ScopeViolation(Exception):
    pass


BLOCKED_ATTRIBUTES = ("is_private", "is_loopback", "is_link_local", "is_reserved", "is_multicast", "is_unspecified")


PROXY_VARIABLES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")


def proxy_variables():
    import os

    return sorted(name for name in PROXY_VARIABLES if os.environ.get(name))


def address_allowed(text, allow_private=False):
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if allow_private:
        return True
    return not any(getattr(address, attribute) for attribute in BLOCKED_ATTRIBUTES)


class Pinner:
    def __init__(self, allow_private=False):
        self.allow_private = allow_private
        self.pinned = {}
        self.events = []

    def pin(self, host, addresses):
        approved = []
        for address in addresses:
            if not address_allowed(address, self.allow_private):
                self.events.append({"host": host, "address": address, "outcome": "blocked"})
                raise ScopeViolation(f"{host} resolves to a blocked address ({address})")
            approved.append(address)
        if not approved:
            raise ScopeViolation(f"{host} did not resolve to any address")
        self.pinned[host] = sorted(set(approved))
        self.events.append({"host": host, "address": ",".join(sorted(set(approved))), "outcome": "pinned"})
        return self.pinned[host]

    def resolve(self, host, port=None):
        if host in self.pinned:
            return self.pinned[host]
        try:
            infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        except OSError as error:
            raise ScopeViolation(f"could not resolve {host}: {error}")
        addresses = sorted({info[4][0] for info in infos})
        return self.pin(host, addresses)

    def verify(self, host, address):
        if host not in self.pinned:
            self.resolve(host)
        if address not in self.pinned[host]:
            self.events.append({"host": host, "address": address, "outcome": "rejected after resolution change"})
            raise ScopeViolation(f"{host} now points at {address}, which is not the pinned address")
        return True

    def connect(self, host, port, timeout):
        addresses = self.resolve(host, port)
        last_error = None
        with limiter.GOVERNOR.slot(host):
            for address in addresses:
                self.verify(host, address)
                family = socket.AF_INET6 if ":" in address else socket.AF_INET
                sock = socket.socket(family, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                try:
                    sock.connect((address, port))
                    return sock
                except OSError as error:
                    last_error = error
                    sock.close()
        raise last_error or OSError(f"no address for {host}")


PINNER = Pinner()


def tls_context(verify=True):
    if verify:
        return ssl.create_default_context()
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def http_request(host, port, use_tls, method, path, headers, timeout, max_body, verify=True):
    sock = PINNER.connect(host, port, timeout)
    try:
        if use_tls:
            context = tls_context(verify)
            sock = context.wrap_socket(sock, server_hostname=host)
        request = f"{method} {path} HTTP/1.0\r\n"
        for key, value in headers.items():
            request += f"{key}: {value}\r\n"
        request += "\r\n"
        sock.sendall(request.encode("latin-1", "replace"))
        chunks = []
        received = 0
        while received < max_body:
            chunk = sock.recv(min(65536, max_body - received))
            if not chunk:
                break
            chunks.append(chunk)
            received += len(chunk)
        return b"".join(chunks)
    finally:
        sock.close()


def parse_response(raw):
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    status_line = lines[0] if lines else ""
    parts = status_line.split(" ", 2)
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    reason = parts[2] if len(parts) > 2 else ""
    headers = {}
    raw_headers = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        headers[key] = value
        raw_headers.append((key, value))
    return {"status": status, "reason": reason, "headers": headers, "raw_headers": raw_headers, "body": body}
