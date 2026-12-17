"""Build a local, replaceable snapshot from extracted CERT r4.2 CSVs."""

import csv
import hashlib
import io
import json
import sqlite3
import sys
import tarfile
from datetime import datetime
from pathlib import Path

from .metadata import directory, metadata
from .policy import POLICY

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / ".data/cert-v2.sqlite"
FIELDS = {
    "file": "filename",
    "email": "to cc bcc from size attachments",
    "device": "activity",
    "logon": "activity",
    "http": "url",
}


def labels(path):
    with tarfile.open(path) as archive:
        rows = csv.DictReader(
            io.TextIOWrapper(archive.extractfile("answers/insiders.csv"))
        )
        return [r for r in rows if r["dataset"] == "4.2"]


def cohort(folder, answers):
    with (folder / "logon.csv").open("rb") as stream:
        people = {
            line.split(b",", 3)[2].decode() for line in stream if line.startswith(b"{")
        }
    known = {r["user"] for r in answers}

    def pick(group, n):
        return sorted(
            group, key=lambda s: hashlib.sha256(("cp1" + s).encode()).digest()
        )[:n]

    if len(known) != 70 or known - people or len(people) < 300:
        raise ValueError("Expected complete r4.2 cohort")
    return known | set(pick(people - known, 230))


def normalize(source, r):
    actor = r["user"].strip()
    if not actor or not r["id"] or not r["pc"]:
        raise ValueError
    raw = r["date"]
    ts = datetime.fromisoformat(
        raw[6:10] + "-" + raw[:2] + "-" + raw[3:5] + "T" + raw[11:]
    ).isoformat()
    return (source, r["id"], actor, ts, r["pc"], *metadata(source, r))


COLUMNS = "source,id,actor,ts,pc,detail,external,action,tags,file_ext,file_header_type,email_to_count,recipient_domains,competitor_flag,self_send_flag,size,attachments"
INSERT = (
    f"insert into events({COLUMNS}) values({','.join('?' for _ in COLUMNS.split(','))})"
)


def ingest(conn, path, source, users):
    rejected = 0
    digest = hashlib.sha256()
    selected = {user.encode() for user in users}
    with path.open("rb") as f:
        header = f.readline()
        digest.update(header)
        keys = header.decode("utf-8-sig").strip().split(",")
        if keys[:3] != ["id", "date", "user"]:
            raise ValueError(f"Unexpected {source} column order")
        required = {"user", "id", "date", "pc", *FIELDS[source].split()}
        if not required.issubset(keys):
            raise ValueError(f"{source} missing {required - set(keys)}")
        for line in f:
            # Release uses one physical line per event and unquoted account IDs.
            digest.update(line)
            parts = line.split(b",", 3)
            if len(parts) < 4:
                rejected += 1
                continue
            if not parts[2].strip():
                rejected += 1
                continue
            if parts[2] not in selected:
                continue
            try:
                row = normalize(
                    source,
                    dict(
                        zip(keys, next(csv.reader([line.decode("utf-8")], strict=True)))
                    ),
                )
            except (ValueError, IndexError, KeyError, csv.Error):
                rejected += 1
                continue
            try:
                conn.execute(INSERT, row)
            except sqlite3.IntegrityError:
                if (
                    conn.execute(
                        f"select {COLUMNS} from events where source=? and id=?", row[:2]
                    ).fetchone()
                    != row
                ):
                    raise
    return rejected, digest.hexdigest()


def build(folder, users, db=DB, scenario_count=None):
    db.parent.mkdir(exist_ok=True)
    tmp = db.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    c = sqlite3.connect(tmp)
    try:
        c.executescript(f"""pragma cache_size=-750000;
  create table events({COLUMNS},endpoint,object_id,token_owner,object_owner,status,device_fingerprint,file_hash,primary key(source,id));
  create table manifest(data);""")
        rejected = {}
        hashes = {}
        directory(c, folder, hashes)
        for source in FIELDS:
            path = folder / (source + ".csv")
            if path.exists():
                print("Reading", source, flush=True)
                rejected[source], hashes[source] = ingest(c, path, source, users)
        if not c.execute("select 1 from events limit 1").fetchone():
            raise ValueError("Empty snapshot")
        c.execute("create index timeline on events(actor,ts,source,id)")
        c.execute(
            "create index if not exists idx_events_source_actor on events(source,actor,ts)"
        )
        c.execute(
            "insert into manifest values(?)",
            (
                json.dumps(
                    {
                        "rejected": rejected,
                        "sha256": hashes,
                        "users": sorted(users),
                        "missing": sorted(FIELDS.keys() - rejected.keys()),
                        "release": "CERT r4.2 · synthetic",
                        "seed": "cp1",
                        "version": POLICY.version,
                        "policy": POLICY.model_dump(),
                        "cohort": {
                            "size": len(users),
                            "scenario_accounts": scenario_count,
                            "prevalence": scenario_count / len(users)
                            if scenario_count
                            else None,
                            "sampling": "dense needles, enriched synthetic sample",
                        },
                    }
                ),
            ),
        )
        c.commit()
    finally:
        c.close()
    tmp.replace(db)


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    build(
        folder,
        cohort(folder, labels(folder.parent / "answers.tar.bz2")),
        scenario_count=70,
    )
