"""Compare normalized hostnames locally. This module never resolves or visits domains."""

import unicodedata

CONFUSABLES = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "l": "i",
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "ӏ": "i",
        "т": "t",
        "ԁ": "d",
        "α": "a",
        "ο": "o",
        "ρ": "p",
        "ι": "i",
        "τ": "t",
        "χ": "x",
        "ν": "v",
    }
)


def normalize(host):
    host = host.strip().lower().rstrip(".")
    try:
        return host.encode("idna").decode("ascii").rstrip(".")
    except UnicodeError:
        return host


def within(host, domain):
    return host == domain or host.endswith("." + domain)


def skeleton(host):
    try:
        host = host.encode("ascii").decode("idna")
    except UnicodeError:
        pass
    return (
        unicodedata.normalize("NFKC", host)
        .casefold()
        .translate(CONFUSABLES)
        .replace("rn", "m")
        .replace("vv", "w")
    )


def distance(left, right):
    prior = list(range(len(right) + 1))
    for i, a in enumerate(left, 1):
        current = [i]
        for j, b in enumerate(right, 1):
            current.append(min(current[-1] + 1, prior[j] + 1, prior[j - 1] + (a != b)))
        prior = current
    return prior[-1]


def compare(host, protected, max_distance=2):
    host = normalize(host or "")
    if not host or len(host) > 253 or "." not in host:
        return []
    domains = sorted({normalize(domain) for domain in protected})
    if any(within(host, domain) for domain in domains):
        return []
    matches = []
    for domain in domains:
        label = domain.split(".")[0]
        candidate = ".".join(host.split(".")[-len(domain.split(".")) :])
        if f".{domain}." in f".{host}." or any(
            part.startswith(label + "-") or part.endswith("-" + label)
            for part in host.split(".")[:-1]
            if len(label) >= 2
        ):
            technique, edits = "brand_embedding", None
        elif skeleton(candidate) == skeleton(domain):
            technique, edits = "confusable", 0
        elif (
            len(domain) >= 5
            and abs(len(candidate) - len(domain)) <= max_distance
            and (
                candidate.rsplit(".", 1)[-1] == domain.rsplit(".", 1)[-1]
                or candidate.rsplit(".", 1)[0] == domain.rsplit(".", 1)[0]
            )
            and 0 < (edits := distance(candidate, domain)) <= max_distance
        ):
            technique = "edit_distance"
        else:
            continue
        matches.append(
            {
                "target": domain,
                "technique": technique,
                "distance": edits,
                "idn": "xn--" in host or not host.isascii(),
                "explanation": f"{host} resembles protected domain {domain} ({technique.replace('_', ' ')}).",
            }
        )
    return matches
