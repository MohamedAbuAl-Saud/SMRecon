import socket
import ssl
from datetime import datetime, timezone

from . import net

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
        raw = net.PINNER.connect(host, port, timeout)
    except (OSError, net.ScopeViolation):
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
        raw = net.PINNER.connect(host, port, timeout)
    except (OSError, net.ScopeViolation) as error:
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


CONFIG_RULES = (
    ("tls12", "TLS 1.2 offered", 1),
    ("tls13", "TLS 1.3 offered", 1),
    ("no_tls10", "TLS 1.0 refused", 1),
    ("no_tls11", "TLS 1.1 refused", 1),
    ("no_weak", "no RC4, 3DES, NULL or EXPORT suite accepted", 1),
    ("hsts", "HSTS sent on the HTTPS response", 1),
)

CONFIG_GRADES = ((6, "A+"), (5, "A"), (4, "B"), (3, "C"), (2, "D"), (1, "E"), (0, "F"))
CERT_GRADES = ((3, "A"), (2, "B"), (1, "C"), (0, "F"))


def _grade(points, table):
    for threshold, label in table:
        if points >= threshold:
            return label
    return "F"


def audit(host, timeout, port=443, hsts=False):
    result = {
        "enabled": True,
        "method": "SMRecon TLS grade v1 - own scheme, category names inspired by public TLS grading, not an SSL Labs score",
        "protocols": {},
        "weak_ciphers": [],
        "configuration": {},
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
    result["certificate"]["leaf"] = cert
    days = _expiry_days(cert.get("not_after", ""))
    result["days_left"] = days
    matched = _covers(host, cert.get("sans", [])) if cert.get("sans") else None
    result["hostname_matched"] = matched

    config_points = 0
    reasons = []
    checks = {
        "tls12": result["protocols"].get("TLSv1.2", False),
        "tls13": result["protocols"].get("TLSv1.3", False),
        "no_tls10": not result["protocols"].get("TLSv1.0", False),
        "no_tls11": not result["protocols"].get("TLSv1.1", False),
        "no_weak": not result["weak_ciphers"],
        "hsts": bool(hsts),
    }
    for key, label, weight in CONFIG_RULES:
        if checks[key]:
            config_points += weight
            reasons.append({"rule": label, "result": "pass", "points": weight})
        else:
            reasons.append({"rule": label, "result": "fail", "points": 0})
    result["configuration"] = {
        "points": config_points,
        "max": sum(weight for _, _, weight in CONFIG_RULES),
        "grade": _grade(config_points, CONFIG_GRADES),
        "reasons": reasons,
    }

    cert_points = 0
    cert_reasons = []
    if cert.get("valid"):
        cert_points += 1
        cert_reasons.append({"rule": "chain and hostname validate", "result": "pass", "points": 1})
    else:
        cert_reasons.append({"rule": "chain and hostname validate", "result": "fail", "points": 0, "detail": (cert.get("error") or "")[:160]})
    if matched:
        cert_points += 1
        cert_reasons.append({"rule": "certificate covers this hostname", "result": "pass", "points": 1})
    else:
        cert_reasons.append({"rule": "certificate covers this hostname", "result": "fail", "points": 0})
    if days is not None and days > 30:
        cert_points += 1
        cert_reasons.append({"rule": "more than 30 days before expiry", "result": "pass", "points": 1})
    else:
        cert_reasons.append({"rule": "more than 30 days before expiry", "result": "fail", "points": 0, "detail": f"{days} days"})
    result["certificate"].update(
        {
            "points": cert_points,
            "max": 3,
            "grade": _grade(cert_points, CERT_GRADES),
            "reasons": cert_reasons,
        }
    )
    result["grade"] = result["configuration"]["grade"]
    result["certificate_grade"] = result["certificate"]["grade"]
    result["points"] = config_points
    return result
