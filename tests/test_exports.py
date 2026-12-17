import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.exports import ChainError, append_export, encode, verify


class ExportChain(unittest.TestCase):
    def test_chain_detects_modified_log_and_file(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / "exports.log"
            case = {"actor": "A", "events": []}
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
