BANDS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))


def severity_for(score):
    for threshold, name in BANDS:
        if score >= threshold:
            return name
    return "info"


def make(title, module, host, detail, evidence, remediation, cvss=0.0, references=None):
    score = round(float(cvss), 1)
    return {
        "title": title,
        "module": module,
        "host": host,
        "detail": detail,
        "evidence": evidence,
        "remediation": remediation,
        "cvss": score,
        "severity": severity_for(score),
        "references": list(references or []),
    }


class Collector:
    def __init__(self):
        self.items = []

    def add(self, *args, **kwargs):
        finding = make(*args, **kwargs)
        self.items.append(finding)
        return finding

    def extend(self, findings):
        self.items.extend(findings)

    def as_list(self):
        return list(self.items)
