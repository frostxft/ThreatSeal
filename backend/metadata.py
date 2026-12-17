"""Reduce source records to investigative metadata before persistence."""

import csv
import hashlib
import re
from functools import lru_cache
from urllib.parse import unquote, urlsplit

from .policy import POLICY


def directory(c, folder, hashes):
    c.executescript("""
 create table ldap(actor,month,role,department,team,supervisor,primary key(actor,month));
 create table users(actor primary key,role,department,team,supervisor,first_month,last_seen_month,leaver);
 """)
    c.execute("create table employee_names(actor primary key, display_name)")
    names = {}
    paths = sorted((folder / "LDAP").glob("*.csv"))
    for path in paths:
        hashes["LDAP/" + path.stem] = hashlib.sha256(path.read_bytes()).hexdigest()
        with path.open(encoding="utf-8-sig") as f:
            rows = list(csv.DictReader(f))
        c.executemany(
            "insert or replace into employee_names values(?,?)",
            ((r["user_id"], r["employee_name"]) for r in rows),
        )
        names.update({r["employee_name"]: r["user_id"] for r in rows})
        c.executemany(
            "insert into ldap values(?,?,?,?,?,?)",
            [
                (
                    r["user_id"],
                    path.stem,
                    r["role"],
                    r["department"],
                    r["team"],
                    names.get(r["supervisor"]),
                )
                for r in rows
            ],
        )
    c.execute("""insert into users select actor,role,department,team,supervisor,first,last,last<(select max(month) from ldap)
 from ldap join (select actor,min(month) first,max(month) last from ldap group by actor) using(actor)
 where month=last""")


@lru_cache(maxsize=65536)
def flags(host):
    parts = host.split(".")
    suffixes = {".".join(parts[i:]) for i in range(len(parts))}
    return (
        bool(suffixes.intersection(POLICY.internal)),
        bool(suffixes.intersection(POLICY.competitors)),
        {k for k, v in POLICY.domains.items() if suffixes.intersection(v)},
    )


WORDS = {word: k for k, v in POLICY.keywords.items() for word in v}
TOKEN = re.compile("[a-z]+")
HEADERS = {"4D-5A": "exe", "D0-CF": "office", "25-50": "pdf", "50-4B": "zip"}


def tags(content, path=""):
    words = WORDS.keys() & content.lower().split()
    if path:
        words.update(WORDS.keys() & TOKEN.findall(unquote(path).lower()))
    return {WORDS[w] for w in words}


def mail(r):
    addresses = {
        a.strip().lower()
        for key in ("to", "cc", "bcc")
        for a in r[key].split(";")
        if a.strip()
    }
    domains = set()
    own = False
    sender = r["from"].partition("@")[0].lower()
    for a in addresses:
        name, _, host = a.rpartition("@")
        if not host or not name:
            raise ValueError
        domains.add(host)
        if not flags(host)[0] and name == sender:
            own = True
    if not domains:
        raise ValueError
    outside = sorted(d for d in domains if not flags(d)[0])
    count, size = int(r["attachments"]), int(r["size"])
    if min(count, size) < 0:
        raise ValueError
    return (
        f"{', '.join(outside) or 'Internal'} · {count} attachment(s)",
        count if outside else 0,
        "Send",
        ",".join(sorted(tags(r.get("content", "")))),
        None,
        None,
        len(addresses),
        ",".join(sorted(domains)),
        int(any(flags(d)[1] for d in domains)),
        int(own),
        size,
        count,
    )


def metadata(source, r):
    if source == "email":
        return mail(r)
    content = r.get("content", "")
    if source == "http":
        url = urlsplit(r["url"])
        host = url.hostname
        if not host:
            raise ValueError
        _, competitor, watch = flags(host)
        found = watch | tags(content, host + "/" + url.path)
        return (
            host,
            0,
            "Visit",
            ",".join(sorted(found)),
            None,
            None,
            None,
            None,
            int(competitor),
            None,
            None,
            None,
        )
    if source == "file":
        name = r["filename"]
        if not name:
            raise ValueError
        return (
            name,
            0,
            "Copy",
            None,
            name.rpartition(".")[2].lower() if "." in name else "",
            HEADERS.get(content[:5].upper(), "other"),
            None,
            None,
            None,
            None,
            None,
            None,
        )
    if not r["activity"]:
        raise ValueError
    return (r["activity"], 0, r["activity"]) + (None,) * 9
