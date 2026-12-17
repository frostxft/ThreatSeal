import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.exports import ChainError, append_export, encode, verify


class ExportChain(unittest.TestCase):
    def test_chain_detects_modified_log_and_file(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / "exports.log"
            case = {"actor": "A", "day": "2010-01-02", "events": []}
            first, first_hash = append_export(log, case)
            second, second_hash = append_export(log, case)
            self.assertEqual(first, encode({**case, "prev_export_sha256": None}))
            self.assertEqual(second, encode({**case, "prev_export_sha256": first_hash}))
            copy = root / "case.json"
            copy.write_bytes(second)
            self.assertEqual(verify(log, [copy], second_hash), (2, second_hash))
            copy.write_bytes(second + b" ")
            with self.assertRaises(ChainError):
                verify(log, [copy])
            original = log.read_bytes()
            log.write_bytes(original.replace(second_hash.encode(), b"f" * 64))
            with self.assertRaises(ChainError):
                append_export(log, case)
            log.write_bytes(original.splitlines(keepends=True)[0])
            with self.assertRaises(ChainError):
                verify(log, expected_head=second_hash)

    def test_legacy_entries_and_api_read_only(self):
        import json

        from fastapi.testclient import TestClient

        from backend.exports import digest
        from backend.main import create_app

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / "exports.log"
            with TestClient(create_app(root / "missing.sqlite")) as client:
                self.assertEqual(client.get("/v1/exports/verify").json()["count"], 0)
                self.assertFalse(log.exists())
                old = encode(
                    {"actor": "A", "day": "2010-01-02", "prev_export_sha256": None}
                )
                legacy = {"prev_export_sha256": None, "export_sha256": digest(old)}
                legacy["entry_sha256"] = digest(encode(legacy))
                log.write_text(json.dumps(legacy) + "\n")
                current, checksum = append_export(
                    log, {"actor": "B", "day": "2010-01-03"}
                )
                before = log.read_bytes()
                summary = client.get(
                    "/v1/exports/verify", params={"expected_head": checksum}
                ).json()
                self.assertTrue(summary["ok"])
                self.assertEqual(summary["count"], 2)
                self.assertEqual(summary["recent"][0]["actor"], "B")
                self.assertTrue(summary["recent"][0]["exported_at"].endswith("Z"))
                payload = {"case_json": current.decode(), "expected_head": checksum}
                good = client.post("/v1/exports/verify-file", json=payload).json()
                self.assertTrue(good["ok"])
                self.assertEqual(good["prev_export_sha256"], digest(old))
                bad = client.post(
                    "/v1/exports/verify-file",
                    json={**payload, "case_json": payload["case_json"] + " "},
                ).json()
                self.assertFalse(bad["ok"])
                self.assertFalse(bad["in_chain"])
                self.assertFalse(
                    client.get(
                        "/v1/exports/verify", params={"expected_head": "f" * 64}
                    ).json()["ok"]
                )
                self.assertEqual(before, log.read_bytes())
