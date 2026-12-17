"""Display metadata for directory identities and CERT event records."""

import csv
import hashlib
import json
import re
import sqlite3
import sys
from pathlib import Path

from .importer import DB
from .metadata import flags

PLAIN_TITLES = {
    "after_logon": "Late-night or early-morning login",
    "usb": "Unusual spike in USB drive use",
    "after_usb": "USB drive plugged in after work hours",
    "files": "Unusual spike in files copied to USB",
    "external": "Unusual spike in external attachments",
    "http": "Unusual spike in web browsing",
    "foreign": "Logged into a coworker’s computer",
    "supervisor": "Logged into their manager’s computer",
    "job": "Heavy browsing of job-search websites",
    "competitor_mail": "Emailed a competitor company",
    "competitor_web": "Heavy browsing of competitor websites",
    "hacking": "Visited monitoring or keylogger websites",
    "exe": "Copied a program (.exe) to a USB drive",
    "archive": "Copied zipped files to a USB drive",
    "new_type": "Copied a new type of file to USB",
    "personal": "Sent an attachment to a personal-looking email",
    "competitor_attach": "Sent an attachment to a competitor",
    "leak": "Visited a public leak website",
    "cloud": "Visited a cloud storage website",
    "recipients": "Sent an email to unusually many people",
    "switch": "Email sent as someone else after PC use",
    "after_file": "Files copied to USB after work hours",
    "first_usb": "First time using a USB drive",
}

_STATS_RE = re.compile(
    r"^(\d+) observed(?:,\s*own median ([\d.]+) \([^)]*\))?(?:,\s*role median ([\d.]+) \([^)]*\))?(;\s*absent from prior active days in window)?\.?\s*"
)
_ACTOR_RE = re.compile(r"\b([A-Z]{3}\d{4})\b")


def plain_reason(reason, directory):
    """Add non-technical title/summary with resolved employee names, keeping raw fields intact."""
    key = reason.get("key")
    plain_title = PLAIN_TITLES.get(key, reason.get("title", ""))
    raw = reason.get("explanation") or ""
    match = _STATS_RE.match(raw)
    parts = []
    rest = raw
    if match:
        count, own_med, _peer_med, novel = match.groups()
        times = "1 time" if count == "1" else f"{count} times"
        if own_med is not None:
            med_text = f"usually {own_med} per day"
            if novel:
                med_text += " — first time in 60 days"
            parts.append(f"{times} today ({med_text}).")
        elif novel:
            parts.append(f"{times} today (first time in 60 days).")
        else:
            parts.append(f"{times} today.")
        rest = raw[match.end() :].strip()
    if rest:
        rest = rest.replace("Email attributed to ", "An email sent from ")
        rest = rest.replace(
            "Possible credential misuse, sender identity unconfirmed.",
            "Needs review: it is not confirmed who was actually at the keyboard.",
        )
        rest = _ACTOR_RE.sub(
            lambda m: directory.get(m.group(1), {}).get("display_name") or m.group(1),
            rest,
        )
        parts.append(rest)
    plain_summary = " ".join(parts).strip() or raw
    return {
        **reason,
        "plain_title": plain_title,
        "plain_summary": plain_summary,
    }


def backfill_names(database, folder):
    """Add names to an existing v2 snapshot from the same hashed LDAP inputs."""
    with sqlite3.connect(database) as conn:
        hashes = json.loads(conn.execute("select data from manifest").fetchone()[0])[
            "sha256"
        ]
        names = {}
        for key, digest in sorted(hashes.items()):
            if not key.startswith("LDAP/"):
                continue
            path = folder / (key + ".csv")
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError(f"LDAP checksum mismatch for {key}")
            for row in csv.DictReader(raw.decode("utf-8-sig").splitlines()):
                names[row["user_id"]] = row["employee_name"]
        if not names:
            raise ValueError("Snapshot has no verified LDAP inputs")
        conn.execute(
            "create table if not exists employee_names(actor primary key, display_name)"
        )
        conn.executemany(
            "insert or replace into employee_names values(?,?)", names.items()
        )


def identities(conn):
    tables = {
        row[0]
        for row in conn.execute("select name from sqlite_master where type='table'")
    }
    if "users" not in tables:
        return {}
    names = "display_name" if "employee_names" in tables else "null"
    join = "left join employee_names using(actor)" if "employee_names" in tables else ""
    return {
        actor: {"display_name": name, "role": role, "department": dept}
        for actor, name, role, dept in conn.execute(
            f"select actor,{names},role,department from users {join}"
        )
    }


def person(directory, actor):
    return directory.get(
        actor, {"display_name": None, "role": None, "department": None}
    )


def usual_account(conn, pc, day):
    row = conn.execute(
        "select actor from owners where pc=? and day<? order by day desc limit 1",
        (pc, day),
    ).fetchone()
    return row[0] if row else None


def summarize(event):
    source, pc = event["source"], event["pc"]
    detail = event.get("detail") or ""
    action = event.get("action") or detail
    if source == "device":
        verb = {"Connect": "connected", "Disconnect": "disconnected"}.get(action)
        return (
            f"USB drive {verb} on {pc}"
            if verb
            else f"Device activity on {pc}: {detail}"
        )
    if source == "file":
        if event.get("file_header_type") == "exe" or event.get("file_ext") == "exe":
            return f"Executable copied to USB: {detail} (Windows EXE)"
        kind = event.get("file_header_type")
        extension = event.get("file_ext") or detail.rpartition(".")[2].lower()
        # Office Open XML shares ZIP magic bytes. Prefer its specific extension.
        if (
            extension in {"docx", "xlsx", "pptx", "doc", "xls", "ppt"}
            or kind == "office"
        ):
            label = "Office document"
        elif extension == "pdf" or kind == "pdf":
            label = "PDF document"
        elif extension == "zip" or kind == "zip":
            label = "ZIP archive"
        else:
            label = "File"
        return f"{label} copied to USB: {detail}"
    if source == "http":
        tagged = "leak" in (event.get("tags") or "").split(",")
        return f"Visited {'leak/watchlisted site' if tagged else 'website'}: {detail}"
    if source == "email":
        domains = (event.get("recipient_domains") or "").split(",")
        competitors = [host for host in domains if host and flags(host)[1]]
        attachments = event.get("attachments")
        if attachments is None:
            count = event.get("email_to_count")
            return (
                f"Email recorded under this account · {count} recipients"
                if count is not None
                else "Email recorded under this account"
            )
        description = (
            f"Emailed competitor domain ({', '.join(competitors)})"
            if competitors
            else f"Emailed {', '.join(filter(None, domains)) or 'recorded recipients'}"
        )
        return f"{description} · {attachments} {'attachment' if attachments == 1 else 'attachments'}"
    if source == "logon":
        if action == "Logoff":
            return f"Logged off {pc}"
        owner = event.get("usual_account")
        if action == "Logon" and owner and owner != event["actor"]:
            name = event.get("usual_account_name") or owner
            return f"Logged into {name}’s computer ({pc})"
        if action == "Logon":
            return f"Logged onto {pc}"
    return detail or f"{source} activity on {pc}"


def describe_events(conn, rows, directory, has_owners):
    owners = {}
    for row in rows:
        key = (row["pc"], row["ts"][:10])
        if key not in owners:
            owners[key] = usual_account(conn, *key) if has_owners else None
        owner = owners[key]
        enriched = {
            **row,
            **person(directory, row["actor"]),
            "usual_account": owner,
            "usual_account_name": person(directory, owner)["display_name"],
        }
        yield {**enriched, "summary": summarize(enriched)}


if __name__ == "__main__":
    backfill_names(DB, Path(sys.argv[1]))
