import hashlib
import shutil
import subprocess
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient

from backend.api_sec.analyzer import analyze_event, format_raw_http, parse_raw_http
from backend.api_sec.file_hash import hash_bytes, normalize_hash
from backend.api_sec.models import ApiEvent
from backend.api_sec.policy import ApiSecPolicy
from backend.main import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent
BASE_TIME = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
DIRECTORY = {
    "JLM0364": {"display_name": "Jacqueline Lee Morales", "role": "Analyst"},
    "RKD0604": {"display_name": "Robert Kent Dawson", "role": "Engineer"},
    "FBA0348": {"display_name": "Francis Brian Armstrong", "role": "Manager"},
}


def ts(seconds: int = 0) -> str:
    return (BASE_TIME + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def codes(alert: dict) -> set[str]:
    return {r["code"] for r in alert["reasons"]}


def make_policy() -> ApiSecPolicy:
    return ApiSecPolicy()


def make_registry(policy: ApiSecPolicy) -> dict[str, dict]:
    return {
        normalize_hash(entry.sha256): entry.model_dump()
        for entry in policy.sensitive_files
    }


def analyze_seq(
    events: list[ApiEvent],
    policy: ApiSecPolicy | None = None,
    registry: dict[str, dict] | None = None,
) -> list[dict]:
    pol = policy or make_policy()
    reg = make_registry(pol) if registry is None else registry
    history: list[dict] = []
    alerts: list[dict] = []
    for event in events:
        alert = analyze_event(event, history, pol, reg, DIRECTORY)
        alerts.append(alert)
        history.append(event.model_dump())
    return alerts


class BolaDetectionTests(unittest.TestCase):
    def test_owner_mismatch(self):
        event = ApiEvent(
            ts=ts(0),
            actor="JLM0364",
            token_owner="JLM0364",
            object_owner="RKD0604",
            endpoint="/api/v1/contracts/42",
            object_id="42",
        )
        alert = analyze_seq([event])[0]
        self.assertIn("bola_owner_mismatch", codes(alert))

    def test_same_owner_is_clean(self):
        event = ApiEvent(
            ts=ts(0),
            actor="JLM0364",
            token_owner="JLM0364",
            object_owner="JLM0364",
            endpoint="/api/v1/contracts/42",
            object_id="42",
            device_fingerprint="fp-jlm-1",
        )
        alert = analyze_seq([event])[0]
        self.assertNotIn("bola_owner_mismatch", codes(alert))
        self.assertEqual(alert["verdict"], "low")

    def test_cross_tenant_mismatch(self):
        event = ApiEvent(
            ts=ts(0),
            actor="JLM0364",
            endpoint="/api/v1/invoices/99",
            object_id="99",
            tenant_id="tenant-alpha",
            object_tenant_id="tenant-beta",
        )
        alert = analyze_seq([event])[0]
        self.assertIn("bola_cross_tenant", codes(alert))

    def test_sequential_numeric_ids(self):
        events = [
            ApiEvent(
                ts=ts(i * 5),
                actor="JLM0364",
                endpoint=f"/api/v1/contracts/{1001 + i}",
                object_id=str(1001 + i),
            )
            for i in range(4)
        ]
        alerts = analyze_seq(events)
        self.assertIn("bola_sequential_ids", codes(alerts[-1]))

    def test_high_velocity_enumeration(self):
        ids = ["a1", "b9", "c3", "d7", "e5"]
        events = [
            ApiEvent(
                ts=ts(i * 4),
                actor="JLM0364",
                endpoint=f"/api/v1/records/{obj_id}",
                object_id=obj_id,
            )
            for i, obj_id in enumerate(ids)
        ]
        alerts = analyze_seq(events)
        self.assertIn("bola_enumeration", codes(alerts[-1]))

    def test_forbidden_to_ok_burst(self):
        events = [
            ApiEvent(
                ts=ts(i * 5),
                actor="JLM0364",
                endpoint=f"/api/v1/hr/salaries/{201 + i}",
                object_id=str(201 + i),
                status=403,
            )
            for i in range(3)
        ]
        events.append(
            ApiEvent(
                ts=ts(20),
                actor="JLM0364",
                endpoint="/api/v1/hr/salaries/204",
                object_id="204",
                status=200,
            )
        )
        alerts = analyze_seq(events)
        self.assertIn("bola_403_to_200", codes(alerts[-1]))


class FingerprintDetectionTests(unittest.TestCase):
    def test_new_device_after_prior_device(self):
        events = [
            ApiEvent(
                ts=ts(0),
                actor="JLM0364",
                endpoint="/api/v1/profile",
                device_fingerprint="fp-old",
            ),
            ApiEvent(
                ts=ts(3600),
                actor="JLM0364",
                endpoint="/api/v1/profile",
                device_fingerprint="fp-new",
            ),
        ]
        alerts = analyze_seq(events)
        self.assertIn("fingerprint_new_device", codes(alerts[1]))

    def test_mid_session_change_within_window(self):
        events = [
            ApiEvent(
                ts=ts(0),
                actor="JLM0364",
                endpoint="/api/v1/profile",
                device_fingerprint="fp-workstation",
            ),
            ApiEvent(
                ts=ts(120),
                actor="JLM0364",
                endpoint="/api/v1/profile",
                device_fingerprint="fp-hijack",
            ),
        ]
        alerts = analyze_seq(events)
        self.assertIn("fingerprint_changed", codes(alerts[1]))
        self.assertIn("fingerprint_new_device", codes(alerts[1]))

    def test_shared_device_across_two_actors(self):
        events = [
            ApiEvent(
                ts=ts(0),
                actor="JLM0364",
                endpoint="/api/v1/profile",
                device_fingerprint="fp-shared-01",
            ),
            ApiEvent(
                ts=ts(60),
                actor="RKD0604",
                endpoint="/api/v1/profile",
                device_fingerprint="fp-shared-01",
            ),
        ]
        alerts = analyze_seq(events)
        self.assertIn("fingerprint_shared_device", codes(alerts[1]))


class SensitiveFileHashTests(unittest.TestCase):
    def test_hash_helpers_and_exact_and_renamed_match(self):
        policy = make_policy()
        registry = make_registry(policy)
        first = policy.sensitive_files[0]
        self.assertEqual(hash_bytes(b"abc"), hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(normalize_hash(first.sha256.upper()), first.sha256.lower())
        self.assertIsNone(normalize_hash("not-a-hash"))

        exact_event = ApiEvent(
            ts=ts(0),
            actor="JLM0364",
            endpoint="/api/v1/files/download",
            file_hash=first.sha256,
            file_name=first.name,
        )
        exact_alert = analyze_seq([exact_event], policy, registry)[0]
        self.assertIsNotNone(exact_alert["matched_file"])
        self.assertFalse(exact_alert["matched_file"]["renamed"])
        self.assertIn("sensitive_file_hash", codes(exact_alert))
        self.assertNotIn("sensitive_file_renamed", codes(exact_alert))

        renamed_event = ApiEvent(
            ts=ts(10),
            actor="JLM0364",
            endpoint="/api/v1/files/download",
            file_hash=first.sha256.upper(),
            file_name="7ESLQOMY.zip",
        )
        alert = analyze_seq([renamed_event], policy, registry)[0]
        self.assertTrue(alert["matched_file"]["renamed"])
        self.assertEqual(alert["matched_file"]["observed_name"], "7ESLQOMY.zip")
        self.assertIn("sensitive_file_hash", codes(alert))
        self.assertIn("sensitive_file_renamed", codes(alert))
        self.assertEqual(alert["verdict"], "high")


class StaticHttpAndParserTests(unittest.TestCase):
    def test_parse_and_format_raw_http(self):
        raw = (
            "GET /api/v1/contracts/1042 HTTP/1.1\r\n"
            "Host: api.dtaa.internal\r\n"
            "X-Actor: JLM0364\r\n"
            "X-Object-Owner: RKD0604\r\n"
            "X-Device-Fingerprint: fp-123\r\n"
            "User-Agent: Mozilla/5.0\r\n"
            "\r\n"
        )
        event = parse_raw_http(raw)
        self.assertEqual(event.method, "GET")
        self.assertEqual(event.endpoint, "/api/v1/contracts/1042")
        self.assertEqual(event.object_id, "1042")
        self.assertEqual(event.actor, "JLM0364")
        self.assertEqual(event.object_owner, "RKD0604")
        self.assertEqual(event.device_fingerprint, "fp-123")
        rendered = format_raw_http(event)
        self.assertIn("GET /api/v1/contracts/1042 HTTP/1.1", rendered)

    def test_suspicious_endpoint_and_scanner_ua(self):
        raw = (
            "GET /api/v1/admin/export HTTP/1.1\n"
            "X-Actor: JLM0364\n"
            "User-Agent: sqlmap/1.8\n"
        )
        event = parse_raw_http(raw)
        alert = analyze_seq([event])[0]
        self.assertIn("http_suspicious_endpoint", codes(alert))
        self.assertIn("http_scanner_ua", codes(alert))


class ApiSecEndpointsTests(unittest.TestCase):
    def test_hashes_endpoints(self):
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "absent.sqlite"
            with TestClient(create_app(db_path)) as client:
                initial = client.get("/v1/api-sec/hashes")
                self.assertEqual(initial.status_code, 200)
                hashes = initial.json()
                self.assertGreaterEqual(len(hashes), 1)
                first = hashes[0]

                # Exact match
                exact = client.post(
                    "/v1/api-sec/hashes/check",
                    json={"sha256": first["sha256"], "file_name": first["name"]},
                )
                self.assertEqual(exact.status_code, 200)
                self.assertTrue(exact.json()["matched"])
                self.assertFalse(exact.json()["renamed"])

                # Renamed match
                renamed = client.post(
                    "/v1/api-sec/hashes/check",
                    json={"sha256": first["sha256"], "file_name": "7ESLQOMY.zip"},
                )
                self.assertEqual(renamed.status_code, 200)
                self.assertTrue(renamed.json()["matched"])
                self.assertTrue(renamed.json()["renamed"])

                # Unknown hash
                unknown = client.post(
                    "/v1/api-sec/hashes/check",
                    json={"sha256": "0" * 64, "file_name": "notes.txt"},
                )
                self.assertEqual(unknown.status_code, 200)
                self.assertFalse(unknown.json()["matched"])

                # Add a new hash and check via content_text
                sample_text = "CONFIDENTIAL-DTAA-SYNTHETIC-BUDGET-2026"
                sample_sha = hashlib.sha256(sample_text.encode("utf-8")).hexdigest()
                created = client.post(
                    "/v1/api-sec/hashes",
                    json={
                        "sha256": sample_sha,
                        "name": "budget_2026.csv",
                        "classification": "confidential",
                        "owner": "FBA0348",
                        "description": "Synthetic test budget file",
                    },
                )
                self.assertEqual(created.status_code, 201)

                by_text = client.post(
                    "/v1/api-sec/hashes/check",
                    json={"content_text": sample_text, "file_name": "renamed.tmp"},
                )
                self.assertEqual(by_text.status_code, 200)
                self.assertTrue(by_text.json()["matched"])
                self.assertTrue(by_text.json()["renamed"])
                self.assertEqual(by_text.json()["sha256"], sample_sha)

    def test_analyze_payload_limits_and_validation(self):
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "absent.sqlite"
            with TestClient(create_app(db_path)) as client:
                oversized = client.post(
                    "/v1/api-sec/analyze",
                    content=b"x" * 262_145,
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(oversized.status_code, 413)

                invalid = client.post("/v1/api-sec/analyze", json={"raw_http": ""})
                self.assertEqual(invalid.status_code, 422)

                empty_obj = client.post("/v1/api-sec/analyze", json={})
                self.assertEqual(empty_obj.status_code, 422)

    def test_file_comparisons_use_registry_and_observed_hashes(self):
        with (
            TemporaryDirectory() as tmp,
            TestClient(create_app(Path(tmp) / "db")) as client,
        ):
            for scenario in ("roster_renamed", "blueprint_renamed", "roster_edited"):
                with self.subTest(scenario=scenario):
                    result = client.post(
                        "/v1/api-sec/generate",
                        json={"scenario": scenario, "record": False},
                    )
                    self.assertEqual(result.status_code, 200)
                    original, copy = result.json()["alerts"]
                    self.assertTrue(original["synthetic"] and copy["synthetic"])
                    self.assertFalse(original["matched_file"]["renamed"])
                    self.assertEqual(
                        original["matched_file"]["sha256"], original["file_hash"]
                    )
                    if scenario == "roster_edited":
                        self.assertEqual(original["file_name"], copy["file_name"])
                        self.assertNotEqual(original["file_hash"], copy["file_hash"])
                        self.assertIsNone(copy["matched_file"])
                        self.assertNotIn("sensitive_file_hash", codes(copy))
                    else:
                        self.assertEqual(original["file_hash"], copy["file_hash"])
                        self.assertNotEqual(original["file_name"], copy["file_name"])
                        self.assertEqual(
                            copy["matched_file"]["name"], original["file_name"]
                        )
                        self.assertIn("sensitive_file_renamed", codes(copy))
                        self.assertEqual(copy["verdict"], "high")
            self.assertEqual(client.get("/v1/api-sec/alerts").json(), [])

    def test_generator_and_lifecycle(self):
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "absent.sqlite"
            with TestClient(create_app(db_path)) as client:
                scenarios = client.get("/v1/api-sec/scenarios")
                self.assertEqual(scenarios.status_code, 200)
                self.assertEqual(len(scenarios.json()), 11)

                benign = client.post(
                    "/v1/api-sec/generate",
                    json={
                        "scenario": "benign_browsing",
                        "actor": "JLM0364",
                        "record": True,
                    },
                )
                self.assertEqual(benign.status_code, 200)
                benign_alerts = benign.json()["alerts"]
                self.assertTrue(benign_alerts)
                self.assertTrue(all(a["verdict"] == "low" for a in benign_alerts))

                attack = client.post(
                    "/v1/api-sec/generate",
                    json={
                        "scenario": "full_attack_chain",
                        "actor": "JLM0364",
                        "record": True,
                    },
                )
                self.assertEqual(attack.status_code, 200)
                attack_alerts = attack.json()["alerts"]
                self.assertTrue(any(a["verdict"] == "high" for a in attack_alerts))

                actor_alerts = client.get("/v1/api-sec/alerts?actor=JLM0364")
                self.assertEqual(actor_alerts.status_code, 200)
                self.assertGreaterEqual(len(actor_alerts.json()), len(attack_alerts))

                first_id = attack_alerts[0]["id"]
                detail = client.get(f"/v1/api-sec/alerts/{first_id}")
                self.assertEqual(detail.status_code, 200)
                self.assertEqual(detail.json()["id"], first_id)

                cleared = client.delete("/v1/api-sec/simulated")
                self.assertEqual(cleared.status_code, 200)
                self.assertGreater(cleared.json()["deleted"], 0)

                after = client.get("/v1/api-sec/alerts?actor=JLM0364")
                self.assertEqual(after.status_code, 200)
                self.assertEqual(after.json(), [])


class FrontendSafetyTests(unittest.TestCase):
    def test_api_sec_js_syntax_and_no_innerhtml(self):
        js_path = REPO_ROOT / "frontend" / "api-sec.js"
        source = js_path.read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", source)
        self.assertNotIn("outerHTML", source)
        self.assertNotIn("insertAdjacentHTML", source)

        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        proc = subprocess.run(
            [node, "--check", str(js_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
