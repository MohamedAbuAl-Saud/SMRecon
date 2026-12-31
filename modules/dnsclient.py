import random
import socket
import struct

from . import limiter

TYPE_BY_NAME = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "CAA": 257,
    "AXFR": 252,
}
NAME_BY_TYPE = {value: key for key, value in TYPE_BY_NAME.items()}
RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def encode_name(name):
    payload = b""
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("idna")
        payload += bytes([len(raw)]) + raw
    return payload + b"\x00"


def build_query(name, qtype, qid):
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return header + encode_name(name) + struct.pack(">HH", TYPE_BY_NAME[qtype], 1)


def read_name(data, offset):
    labels = []
    end = offset
    jumped = False
    while offset < len(data):
        length = data[offset]
        if length == 0:
            if not jumped:
                end = offset + 1
            break
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack(">H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                end = offset + 2
            offset = pointer
            jumped = True
            continue
        labels.append(data[offset + 1:offset + 1 + length].decode("utf-8", "replace"))
        offset += 1 + length
    return ".".join(labels), end


def _format(rtype, rdata, packet, offset):
    if rtype == 1 and len(rdata) == 4:
        return socket.inet_ntoa(rdata)
    if rtype == 28 and len(rdata) == 16:
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in (2, 5, 12):
        return read_name(packet, offset)[0]
    if rtype == 15:
        preference = struct.unpack(">H", rdata[:2])[0]
        return f"{preference} {read_name(packet, offset + 2)[0]}"
    if rtype == 16:
        parts = []
        cursor = 0
        while cursor < len(rdata):
            size = rdata[cursor]
            parts.append(rdata[cursor + 1:cursor + 1 + size].decode("utf-8", "replace"))
            cursor += 1 + size
        return "".join(parts)
    if rtype == 6:
        primary, cursor = read_name(packet, offset)
        mailbox, cursor = read_name(packet, cursor)
        return f"{primary} {mailbox}"
    if rtype == 257 and len(rdata) > 2:
        flags = rdata[0]
        tag_length = rdata[1]
        tag = rdata[2:2 + tag_length].decode("utf-8", "replace")
        value = rdata[2 + tag_length:].decode("utf-8", "replace")
        return f"{flags} {tag} {value}"
    return rdata.hex()


def parse(packet):
    if len(packet) < 12:
        return {"rcode": 2, "records": []}
    _, flags, questions, answers, authority, additional = struct.unpack(">HHHHHH", packet[:12])
    offset = 12
    for _ in range(questions):
        _, offset = read_name(packet, offset)
        offset += 4
    records = []
    for _ in range(answers + authority + additional):
        if offset + 10 > len(packet):
            break
        name, offset = read_name(packet, offset)
        rtype, _, ttl, rdlen = struct.unpack(">HHIH", packet[offset:offset + 10])
        offset += 10
        rdata = packet[offset:offset + rdlen]
        records.append(
            {
                "name": name,
                "type": NAME_BY_TYPE.get(rtype, str(rtype)),
                "ttl": ttl,
                "value": _format(rtype, rdata, packet, offset),
                "section": "answer" if len(records) < answers else "extra",
            }
        )
        offset += rdlen
    return {"rcode": flags & 0x0F, "records": records}


def query(name, qtype, servers, timeout=4.0, attempts=2):
    qid = random.randint(0, 0xFFFF)
    packet = build_query(name, qtype, qid)
    last_error = "no server answered"
    for attempt in range(attempts):
        for server in servers:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            try:
                with limiter.GOVERNOR.slot(server):
                    sock.sendto(packet, (server, 53))
                    data, _ = sock.recvfrom(4096)
            except OSError as error:
                last_error = str(error)
                continue
            finally:
                sock.close()
            parsed = parse(data)
            parsed["rcode_name"] = RCODES.get(parsed["rcode"], str(parsed["rcode"]))
            return parsed
    return {"rcode": -1, "rcode_name": "TIMEOUT", "records": [], "error": last_error}


def lookup(name, qtype, servers, timeout=4.0):
    parsed = query(name, qtype, servers, timeout)
    values = [record["value"] for record in parsed["records"] if record["type"] == qtype]
    return {"rcode": parsed["rcode_name"], "values": values}


def resolve(name, servers, timeout=4.0):
    addresses = []
    for qtype in ("A", "AAAA"):
        for value in lookup(name, qtype, servers, timeout)["values"]:
            if value not in addresses:
                addresses.append(value)
    return addresses


def _recv_exact(sock, size):
    buffer = b""
    while len(buffer) < size:
        chunk = sock.recv(size - len(buffer))
        if not chunk:
            return None
        buffer += chunk
    return buffer


def _zone_candidates(domain, servers, timeout):
    candidates = []
    for value in lookup(domain, "NS", servers, timeout)["values"]:
        candidates.append(value.split()[0])
    for value in lookup(domain, "SOA", servers, timeout)["values"]:
        primary = value.split()[0]
        if primary not in candidates:
            candidates.append(primary)
    labels = domain.split(".")
    for cut in range(1, len(labels) - 1):
        parent = ".".join(labels[cut:])
        for value in lookup(parent, "NS", servers, timeout)["values"]:
            name = value.split()[0]
            if name not in candidates:
                candidates.append(name)
        if candidates:
            break
    return candidates[:4]


def axfr(domain, servers, timeout=5.0):
    result = {"nameservers": [], "records": [], "answered_by": None, "attempts": []}
    candidates = _zone_candidates(domain, servers, timeout)
    result["nameservers"] = candidates
    for nameserver in candidates:
        addresses = resolve(nameserver, servers, timeout)
        if not addresses:
            result["attempts"].append({"server": nameserver, "outcome": "no address"})
            continue
        qid = random.randint(0, 0xFFFF)
        query = struct.pack(">HHHHHH", qid, 0x0000, 1, 0, 0, 0)
        query += encode_name(domain) + struct.pack(">HH", TYPE_BY_NAME["AXFR"], 1)
        outcome = "no answer"
        try:
            with limiter.GOVERNOR.slot(addresses[0]):
                sock = socket.create_connection((addresses[0], 53), timeout=timeout)
            sock.settimeout(timeout)
        except OSError as error:
            result["attempts"].append({"server": nameserver, "outcome": str(error)})
            continue
        try:
            sock.sendall(struct.pack(">H", len(query)) + query)
            while True:
                header = _recv_exact(sock, 2)
                if not header:
                    break
                size = struct.unpack(">H", header)[0]
                packet = _recv_exact(sock, size)
                if not packet:
                    break
                parsed = parse(packet)
                if parsed["rcode"] != 0:
                    outcome = RCODES.get(parsed["rcode"], str(parsed["rcode"]))
                    break
                if parsed["records"]:
                    result["answered_by"] = nameserver
                    result["records"].extend(parsed["records"])
                    outcome = "transfer started"
        except OSError as error:
            outcome = str(error)
        finally:
            sock.close()
        result["attempts"].append({"server": nameserver, "outcome": outcome})
        if result["records"]:
            return result
    return result
