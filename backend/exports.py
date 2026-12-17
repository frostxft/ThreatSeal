"""Append case digests under an exclusive file lock and verify retained exports."""

import argparse
import hashlib
import json
import os
import re
from contextlib import contextmanager
from datetime import UTC, date, datetime
from pathlib import Path

from .importer import DB


class ChainError(ValueError):
    """The export log or a retained case failed integrity verification."""


def encode(value):
    return json.dumps(value, sort_keys=True, indent=2).encode("utf-8")


def digest(body):
    return hashlib.sha256(body).hexdigest()


@contextmanager
def locked(stream, *, exclusive=False):
    if os.name == "nt":
        import msvcrt

        # Lock a fixed byte range. Windows permits locking beyond EOF.
        stream.seek(0)
        mode = msvcrt.LK_LOCK if exclusive else msvcrt.LK_RLCK
        msvcrt.locking(stream.fileno(), mode, 1)
        try:
            yield
        finally:
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        try:
            yield
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


def entries(stream):
    stream.seek(0)
    previous = None
    for number, line in enumerate(stream, 1):
        try:
            entry = json.loads(line)
            core = {"prev_export_sha256", "export_sha256", "entry_sha256"}
            metadata = {"exported_at", "actor", "day"}
            if not isinstance(entry, dict) or set(entry) not in (core, core | metadata):
                raise ValueError
            record = {
                key: value for key, value in entry.items() if key != "entry_sha256"
            }
            if "exported_at" in record:
                timestamp = record["exported_at"]
                if not isinstance(timestamp, str) or not timestamp.endswith("Z"):
                    raise ValueError
                datetime.fromisoformat(timestamp)
                if not isinstance(record["actor"], str) or not record["actor"]:
                    raise ValueError
                date.fromisoformat(record["day"])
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
    with path.open("a+b") as stream, locked(stream, exclusive=True):
        previous = None
        for entry in entries(stream):
            previous = entry["export_sha256"]
        body = encode({**case, "prev_export_sha256": previous})
        checksum = digest(body)
        record = {
            "prev_export_sha256": previous,
            "export_sha256": checksum,
            "exported_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "actor": case["actor"],
            "day": case["day"],
        }
        record["entry_sha256"] = digest(encode(record))
        stream.write(json.dumps(record, sort_keys=True).encode() + b"\n")
        stream.flush()
        os.fsync(stream.fileno())
    return body, checksum


def read_chain(path):
    try:
        with path.open("rb") as stream, locked(stream):
            return list(entries(stream))
    except FileNotFoundError:
        return []


def verify_bytes(body, chain):
    checksum = digest(body)
    for row in chain:
        if row["export_sha256"] == checksum:
            case = json.loads(body)
            if (
                not isinstance(case, dict)
                or case.get("prev_export_sha256") != row["prev_export_sha256"]
            ):
                raise ChainError("Export links to the wrong predecessor")
            return checksum, row["prev_export_sha256"]
    raise ChainError("Export missing from chain or changed")


def verify(path, case_paths=(), expected_head=None):
    chain = read_chain(path)
    head = chain[-1]["export_sha256"] if chain else None
    if expected_head is not None and head != expected_head:
        raise ChainError("Export log head differs from the saved checksum")
    for case_path in case_paths:
        try:
            verify_bytes(case_path.read_bytes(), chain)
        except ChainError as exc:
            raise ChainError(f"{exc}: {case_path}") from exc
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
