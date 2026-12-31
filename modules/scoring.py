WEIGHTS = {"critical": 20, "high": 10, "medium": 4, "low": 1, "info": 0}
ORDER = ["critical", "high", "medium", "low", "info"]


def merge(findings):
    grouped = {}
    order = []
    for finding in findings:
        key = (finding["module"], finding["title"])
        if key not in grouped:
            row = dict(finding)
            row["hosts"] = [finding["host"]] if finding.get("host") else []
            grouped[key] = row
            order.append(key)
            continue
        row = grouped[key]
        host = finding.get("host")
        if host and host not in row["hosts"]:
            row["hosts"].append(host)
        row["cvss"] = max(row.get("cvss", 0), finding.get("cvss", 0))
        row["severity"] = finding["severity"]
    merged = []
    for key in order:
        row = grouped[key]
        if len(row["hosts"]) > 1:
            row["detail"] = f'{row["detail"]} (seen on {len(row["hosts"])} hosts)'
        merged.append(row)
    return merged


def summarize(findings):
    counts = {level: 0 for level in ORDER}
    total = 0.0
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
        total += min(10.0, float(finding.get("cvss", 0) or 0))
    weighted = sum(WEIGHTS.get(level, 0) * count for level, count in counts.items())
    score = min(100, weighted)
    if score == 0:
        grade = "A"
    elif score < 12:
        grade = "B"
    elif score < 28:
        grade = "C"
    elif score < 50:
        grade = "D"
    else:
        grade = "E"
    return {"score": score, "grade": grade, "counts": counts, "cvss_total": round(total, 1)}


def sorted_findings(findings):
    def key(finding):
        severity = finding["severity"]
        rank = ORDER.index(severity) if severity in ORDER else len(ORDER)
        return (rank, -float(finding.get("cvss", 0) or 0), finding["module"], finding["title"])

    return sorted(findings, key=key)
