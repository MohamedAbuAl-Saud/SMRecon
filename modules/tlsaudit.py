import socket
import ssl
from datetime import datetime, timezone

VERSIONS = (
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
)

WEAK_SUITES = ("RC4-SHA", "RC4-MD5", "DES-CBC3-SHA", "NULL-SHA", "NULL-MD5", "EXP-RC4-MD5")
LEGACY_CIPHERS = "DEFAULT:DES-CBC3-SHA:RC4-SHA:@SECLEVEL=0"


def _handshake(host, port, timeout, minimum=None, maximum=None, ciphers=None):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if minimum:
        context.minimum_version = minimum
    if maximum:
        context.maximum_version = maximum
    if ciphers:
        try:
            context.set_ciphers(ciphers)
        except ssl.SSLError:
            return None
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None
    try:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            return {"version": tls.version(), "cipher": (tls.cipher() or [""])[0]}
    except (OSError, ssl.SSLError):
        return None
    finally:
        raw.close()


def _leaf(host, port, timeout):
    context = ssl.create_default_context()
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except OSError as error:
        return {"valid": False, "error": str(error)}
    try:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert()
            return {
                "valid": True,
                "subject": dict(item[0] for item in cert.get("subject", ())),
                "issuer": dict(item[0] for item in cert.get("issuer", ())),
                "not_before": cert.get("notBefore", ""),
                "not_after": cert.get("notAfter", ""),
                "sans": [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"],
                "protocol": tls.version(),
                "cipher": (tls.cipher() or [""])[0],
            }
    except ssl.SSLCertVerificationError as error:
        return {"valid": False, "error": str(error)}
    except (OSError, ssl.SSLError) as error:
        return {"valid": False, "error": str(error)}
    finally:
        raw.close()


def _expiry_days(stamp):
    try:
        moment = datetime.strptime(stamp, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return (moment - datetime.now(timezone.utc)).days


def _covers(host, sans):
    for entry in sans:
        if entry.startswith("*."):
            suffix = entry[1:]
            if host.endswith(suffix) and host.count(".") == entry.count("."):
                return True
        elif entry == host:
            return True
    return False


def audit(host, timeout, port=443, hsts=False):
    result = {
        "protocols": {},
        "weak_ciphers": [],
        "certificate": {},
        "grade": "F",
        "notes": [],
    }
    for label, version in VERSIONS:
        outcome = _handshake(host, port, timeout, minimum=version, maximum=version, ciphers=LEGACY_CIPHERS)
        result["protocols"][label] = bool(outcome)
    for suite in WEAK_SUITES:
        outcome = _handshake(host, port, timeout, maximum=ssl.TLSVersion.TLSv1_2, ciphers=f"{suite}:@SECLEVEL=0")
        if outcome and outcome["cipher"] == suite:
            result["weak_ciphers"].append(suite)
    cert = _leaf(host, port, timeout)
    result["certificate"] = cert
    days = _expiry_days(cert.get("not_after", ""))
    result["days_left"] = days
    if cert.get("sans"):
        result["hostname_matched"] = _covers(host, cert["sans"])
    else:
        result["hostname_matched"] = None
    score = 0
    if result["protocols"].get("TLSv1.3"):
        score += 1
    if result["protocols"].get("TLSv1.2"):
        score += 1
    if not result["protocols"].get("TLSv1.0"):
        score += 1
    if not result["protocols"].get("TLSv1.1"):
        score += 1
    if not result["weak_ciphers"]:
        score += 1
    if cert.get("valid"):
        score += 1
    if days is not None and days > 30:
        score += 1
    if hsts:
        score += 1
    grades = {8: "A+", 7: "A", 6: "B", 5: "C", 4: "D", 3: "E"}
    result["grade"] = grades.get(score, "F")
    result["points"] = score
    return result
