"""Append case digests under an exclusive file lock and verify retained exports."""

import argparse
import hashlib
import json
import os
import re
from fcntl import LOCK_EX, LOCK_SH, flock
from pathlib import Path

from .importer import DB


class ChainError(ValueError):
    """The export log or a retained case failed integrity verification."""


def encode(value):
    return json.dumps(value, sort_keys=True, indent=2).encode("utf-8")


def digest(body):
    return hashlib.sha256(body).hexdigest()


def entries(stream):
    stream.seek(0)
    previous = None
    for number, line in enumerate(stream, 1):
        try:
            entry = json.loads(line)
            if set(entry) != {"prev_export_sha256", "export_sha256", "entry_sha256"}:
                raise ValueError
            record = {
                key: entry[key] for key in ("prev_export_sha256", "export_sha256")
            }
            current = record["export_sha256"]
            if (
                not line.endswith(b"\n")
                or record["prev_export_sha256"] != previous
                or not isinstance(current, str)
                or re.fullmatch(r"[a-f0-9]{64}", current) is None
                or entry["entry_sha256"] != digest(encode(record))
            ):
                raise ValueError
        except (TypeError, ValueError) as exc:
            raise ChainError(f"Invalid export log entry {number}") from exc
        previous = current
        yield record


def append_export(path, case):
    with path.open("a+b") as stream:
        flock(stream, LOCK_EX)
        previous = None
        for entry in entries(stream):
            previous = entry["export_sha256"]
        body = encode({**case, "prev_export_sha256": previous})
        checksum = digest(body)
        record = {"prev_export_sha256": previous, "export_sha256": checksum}
        record["entry_sha256"] = digest(encode(record))
        stream.write(json.dumps(record, sort_keys=True).encode() + b"\n")
        stream.flush()
        os.fsync(stream.fileno())
    return body, checksum


def verify(path, case_paths=(), expected_head=None):
    with path.open("rb") as stream:
        flock(stream, LOCK_SH)
        chain = list(entries(stream))
    head = chain[-1]["export_sha256"] if chain else None
    if expected_head is not None and head != expected_head:
        raise ChainError("Export log head differs from the saved checksum")
    indexed = {row["export_sha256"]: row["prev_export_sha256"] for row in chain}
    for case_path in case_paths:
        body = case_path.read_bytes()
        checksum = digest(body)
        if checksum not in indexed:
            raise ChainError(f"Export missing from chain or changed: {case_path}")
        if json.loads(body)["prev_export_sha256"] != indexed[checksum]:
            raise ChainError(f"Export links to the wrong predecessor: {case_path}")
    return len(chain), head


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Verify the local ThreatSeal export chain"
    )
    parser.add_argument("--log", type=Path, default=DB.with_name("exports.log"))
    parser.add_argument(
        "--expected-head", help="Latest exported checksum saved separately"
    )
    parser.add_argument("files", type=Path, nargs="*")
    args = parser.parse_args()
    try:
        count, head = verify(args.log, args.files, args.expected_head)
    except (OSError, ChainError) as exc:
        parser.exit(1, f"{exc}\n")
    print(f"{count} exports verified. Latest checksum: {head}")
