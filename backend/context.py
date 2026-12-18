"""Retain minimal cross-account records outside the ranked population."""

import csv
import sqlite3
import sys
from pathlib import Path

from .importer import DB, cohort, labels, normalize


def build_context(folder, users, path):
    tmp = path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    c = sqlite3.connect(tmp)
    try:
        c.executescript("""create table context(source,id,actor,ts,pc,action,email_to_count,primary key(source,id));
  pragma cache_size=-256000;""")
        for source in ("logon", "email"):
            with (folder / (source + ".csv")).open() as f:
                for r in csv.DictReader(f):
                    if r["user"] in users:
                        continue
                    row = normalize(source, r)
                    c.execute(
                        "insert into context values(?,?,?,?,?,?,?)",
                        (*row[:5], row[7], row[11]),
                    )
        c.execute("create index machine on context(pc,ts)")
        c.execute(
            "create index if not exists idx_context_source_actor on context(source, actor, ts)"
        )
        c.execute("create table ranked(actor primary key)")
        c.executemany("insert into ranked values(?)", [(a,) for a in users])
        c.commit()
    finally:
        c.close()
    tmp.replace(path)


if __name__ == "__main__":
    root = Path(sys.argv[1])
    build_context(
        root,
        cohort(root, labels(root.parent / "answers.tar.bz2")),
        DB.with_name("context.sqlite"),
    )
