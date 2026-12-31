import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor

from .limiter import Limiter

SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    67: "dhcp", 69: "tftp", 80: "http", 110: "pop3", 111: "rpcbind", 119: "nntp",
    123: "ntp", 135: "msrpc", 137: "netbios-ns", 139: "netbios-ssn", 143: "imap",
    161: "snmp", 162: "snmptrap", 179: "bgp", 389: "ldap", 443: "https",
    445: "smb", 465: "smtps", 500: "isakmp", 512: "exec", 513: "login",
    514: "syslog", 515: "lpd", 548: "afp", 554: "rtsp", 587: "submission",
    631: "ipp", 636: "ldaps", 873: "rsync", 902: "vmware", 989: "ftps-data",
    990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn",
    1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs", 2082: "cpanel",
    2083: "cpanel-ssl", 2181: "zookeeper", 2375: "docker", 2376: "docker-ssl",
    3000: "http-dev", 3128: "squid", 3260: "iscsi", 3306: "mysql", 3389: "rdp",
    4443: "https-alt", 5000: "http-alt", 5432: "postgres", 5672: "amqp",
    5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "k8s-api", 7001: "weblogic",
    7002: "weblogic-ssl", 8000: "http-alt", 8008: "http-alt", 8009: "ajp",
    8080: "http-proxy", 8081: "http-alt", 8082: "http-alt", 8088: "http-alt",
    8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9042: "cassandra",
    9092: "kafka", 9200: "elasticsearch", 9300: "elasticsearch", 9443: "https-alt",
    10000: "webmin", 11211: "memcached", 15672: "rabbitmq", 27017: "mongodb",
    27018: "mongodb", 50000: "db2",
}

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 179, 389, 443, 445,
    465, 500, 512, 513, 514, 515, 548, 554, 587, 631, 636, 873, 902, 989, 990,
    993, 995, 1080, 1194, 1433, 1521, 1723, 2049, 2082, 2083, 2181, 2375, 2376,
    3000, 3128, 3260, 3306, 3389, 4443, 5000, 5432, 5672, 5900, 5984, 6379, 6443,
    7001, 7002, 8000, 8008, 8009, 8080, 8081, 8082, 8088, 8443, 8888, 9000, 9042,
    9092, 9200, 9300, 9443, 10000, 11211, 15672, 27017, 27018, 50000,
]

HTTP_PORTS = {80, 3000, 5000, 8000, 8008, 8080, 8081, 8082, 8088, 8888, 9000, 9200, 10000, 15672}
TLS_PORTS = {443, 465, 636, 989, 990, 993, 995, 2083, 2376, 4443, 6443, 7002, 8443, 9443}

SSH_PATTERN = re.compile(r"SSH-\d\.\d-([A-Za-z][A-Za-z0-9]*)[_-]?([\d][\w.]*)?")
FTP_PATTERN = re.compile(r"^220[- ].*?\(?((?:vsFTPd|ProFTPD|Pure-FTPd|FileZilla|Serv-U)[\w.-]*)[ )]?([\d.]*)", re.IGNORECASE)
SMTP_PATTERN = re.compile(r"^220[- ](.*?)(?:ESMTP)?\s+(Postfix|Exim|Sendmail|Exchange|qmail|Haraka|Microsoft)", re.IGNORECASE)
GENERIC_VERSION = re.compile(r"([A-Za-z][A-Za-z0-9._-]{2,20})[/ ](\d+\.\d+(?:\.\d+)?)")


def _parse_banner(text, service):
    text = text.strip()
    if not text:
        return "", ""
    if text.startswith("SSH-") or service == "ssh":
        match = SSH_PATTERN.search(text)
        if match:
            return match.group(1), match.group(2)
    if service == "ftp":
        match = FTP_PATTERN.search(text)
        if match:
            return match.group(1), match.group(2)
    if service in ("smtp", "submission"):
        match = SMTP_PATTERN.search(text)
        if match:
            return match.group(2), ""
    match = GENERIC_VERSION.search(text)
    if match:
        return match.group(1), match.group(2)
    return "", ""


def _read_greeting(sock, timeout):
    sock.settimeout(timeout)
    try:
        data = sock.recv(512)
    except OSError:
        return ""
    return data.decode("utf-8", "replace")


def _http_banner(host, port, timeout, user_agent):
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return ""
    try:
        request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\n\r\n"
        sock.settimeout(timeout)
        sock.sendall(request.encode())
        data = b""
        while len(data) < 1024:
            chunk = sock.recv(512)
            if not chunk:
                break
            data += chunk
        return data.decode("utf-8", "replace")
    except OSError:
        return ""
    finally:
        sock.close()


def _tls_banner(host, port, timeout):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return {}
    try:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert() or {}
            subject = dict(item[0] for item in cert.get("subject", ()))
            return {
                "protocol": tls.version(),
                "cipher": (tls.cipher() or [""])[0],
                "subject": subject.get("commonName", ""),
            }
    except (OSError, ssl.SSLError):
        return {}
    finally:
        raw.close()


def _redis_version(host, port, timeout):
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return ""
    try:
        sock.settimeout(timeout)
        sock.sendall(b"PING\r\n")
        reply = sock.recv(64).decode("utf-8", "replace")
        if "PONG" not in reply:
            return reply.strip()
        sock.sendall(b"INFO server\r\n")
        data = sock.recv(2048).decode("utf-8", "replace")
        match = re.search(r"redis_version:([\d.]+)", data)
        return match.group(1) if match else "PONG"
    except OSError:
        return ""
    finally:
        sock.close()


def _mysql_version(host, port, timeout):
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return ""
    try:
        sock.settimeout(timeout)
        data = sock.recv(256)
        if len(data) > 6:
            text = data[5:].split(b"\x00")[0].decode("utf-8", "replace")
            return text.strip()
        return ""
    except OSError:
        return ""
    finally:
        sock.close()


def identify(host, port, timeout, user_agent):
    service = SERVICES.get(port, "unknown")
    row = {"port": port, "service": service, "product": "", "version": "", "banner": "", "tls": {}}
    if port in HTTP_PORTS:
        text = _http_banner(host, port, timeout, user_agent)
        row["banner"] = " ".join(text.split())[:160]
        server = re.search(r"^Server:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
        powered = re.search(r"^X-Powered-By:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
        status = text.split("\r\n")[0].strip()
        if server:
            match = GENERIC_VERSION.search(server.group(1))
            row["product"] = match.group(1) if match else server.group(1).strip()[:40]
            row["version"] = match.group(2) if match else ""
        elif powered:
            row["product"] = powered.group(1).strip()[:40]
        row["banner"] = (status or row["banner"])[:160]
        return row
    if port in TLS_PORTS:
        info = _tls_banner(host, port, timeout)
        row["tls"] = info
        if info:
            row["product"] = info.get("subject", "") or "tls"
            row["version"] = info.get("protocol", "")
            row["banner"] = f'{info.get("protocol", "")} {info.get("cipher", "")} cn={info.get("subject", "")}'[:160]
        return row
    if port == 6379:
        version = _redis_version(host, port, timeout)
        row["product"] = "redis"
        row["version"] = version if re.match(r"^[\d.]+$", version or "") else ""
        row["banner"] = (version or "")[:160]
        return row
    if port == 3306:
        version = _mysql_version(host, port, timeout)
        row["product"] = "mysql"
        row["version"] = version
        row["banner"] = version[:160]
        return row
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return row
    try:
        text = _read_greeting(sock, timeout)
    finally:
        sock.close()
    row["banner"] = " ".join(text.split())[:160]
    product, version = _parse_banner(text, service)
    if not text:
        http_text = _http_banner(host, port, timeout, user_agent)
        if http_text:
            server = re.search(r"^Server:\s*(.+)$", http_text, re.IGNORECASE | re.MULTILINE)
            status = http_text.split("\r\n")[0].strip()
            row["banner"] = (status or "http")[:160]
            if server:
                match = GENERIC_VERSION.search(server.group(1))
                product = match.group(1) if match else server.group(1).strip()[:40]
                version = match.group(2) if match else ""
            if not row["service"] or row["service"] == "unknown":
                row["service"] = "http"
    row["product"] = product
    row["version"] = version
    return row


def _probe(host, port, timeout, user_agent, limiter):
    limiter.wait()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        code = sock.connect_ex((host, port))
    finally:
        sock.close()
    if code != 0:
        return None
    return identify(host, port, timeout, user_agent)


def scan(host, port_list, timeout, threads, rate, user_agent, console=None, label="tcp"):
    limiter = Limiter(rate)
    found = []
    total = len(port_list)
    done = 0
    step = max(1, total // 10)
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        for row in pool.map(lambda port: _probe(host, port, timeout, user_agent, limiter), port_list):
            done += 1
            if console and total > 500 and done % step == 0:
                console.note(f"{label}: {done}/{total} ports tested, {len(found)} open")
            if row:
                found.append(row)
    return sorted(found, key=lambda item: item["port"])


def _udp_probe(host, port, timeout):
    payloads = {
        53: b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03",
        123: b"\x1b" + b"\x00" * 47,
        1900: b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n",
    }
    payload = payloads.get(port)
    if not payload:
        return None
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(payload, (host, port))
        data, _ = sock.recvfrom(1024)
        return data
    except OSError:
        return None
    finally:
        sock.close()


def scan_udp(host, port_list, timeout):
    open_ports = []
    for port in port_list:
        data = _udp_probe(host, port, timeout)
        if data is None:
            continue
        text = " ".join(data.decode("utf-8", "replace").split())[:120]
        open_ports.append({"port": port, "service": SERVICES.get(port, "udp"), "banner": text})
    return open_ports
