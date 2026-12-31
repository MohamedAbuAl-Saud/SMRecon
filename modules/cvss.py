import math

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class VectorError(ValueError):
    pass


def _roundup(value):
    scaled = int(round(value * 100000))
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


def parse(vector):
    if not vector:
        raise VectorError("empty vector")
    text = vector.strip()
    if text.startswith("CVSS:3.1/"):
        text = text[len("CVSS:3.1/"):]
    parts = {}
    for chunk in text.split("/"):
        if ":" not in chunk:
            raise VectorError(f"malformed metric: {chunk}")
        key, value = chunk.split(":", 1)
        parts[key] = value
    missing = [name for name in ORDER if name not in parts]
    if missing:
        raise VectorError("missing metrics: " + ", ".join(missing))
    for name in ORDER:
        if parts[name] not in {"AV": AV, "AC": AC, "PR": PR_UNCHANGED, "UI": UI, "C": CIA, "I": CIA, "A": CIA}.get(name, {"U": 0, "C": 1}):
            raise VectorError(f"invalid value for {name}: {parts[name]}")
    return parts


def score(vector):
    parts = parse(vector)
    changed = parts["S"] == "C"
    iss = 1 - ((1 - CIA[parts["C"]]) * (1 - CIA[parts["I"]]) * (1 - CIA[parts["A"]]))
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr_table = PR_CHANGED if changed else PR_UNCHANGED
    exploitability = 8.22 * AV[parts["AV"]] * AC[parts["AC"]] * pr_table[parts["PR"]] * UI[parts["UI"]]
    if impact <= 0:
        return 0.0
    if changed:
        base = min(1.08 * (impact + exploitability), 10.0)
    else:
        base = min(impact + exploitability, 10.0)
    return _roundup(base)


def rating(base):
    if base == 0.0:
        return "none"
    if base < 4.0:
        return "low"
    if base < 7.0:
        return "medium"
    if base < 9.0:
        return "high"
    return "critical"


def normalize(vector):
    if not vector:
        return None
    try:
        parts = parse(vector)
    except VectorError:
        return None
    canonical = "CVSS:3.1/" + "/".join(f"{name}:{parts[name]}" for name in ORDER)
    base = score(canonical)
    return {"vector": canonical, "score": base, "rating": rating(base)}
