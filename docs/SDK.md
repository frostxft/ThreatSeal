# ThreatSeal Python Sidecar SDK

`backend/sentinel_sdk.py` is a zero-dependency Python 3.12 client (standard library only) for calling ThreatSeal's local sidecar API from a host application.

## 5-Line Quickstart

```python
from backend.sentinel_sdk import SentinelClient

ts = SentinelClient("http://127.0.0.1:8080")

@ts.protect(actor_param="user_id", resource_param="doc_id", owner_resolver=lambda d: "FBA0348")
def download_contract(user_id: str, doc_id: str) -> str:
    return f"served {doc_id}"
```

## Client Options

```python
ts = SentinelClient(
    base_url="http://127.0.0.1:8080",
    timeout=2.0,
    fail_open=False,          # fail-closed by default when ThreatSeal is unreachable
    api_key=None,             # sent as X-Sentinel-Key; enforced when THREATSEAL_API_KEY is set on the server
    admin_actor="FBA0348",    # default X-Admin-Actor header for quarantine actions
)
```

## Method Reference

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `authorize(...)` | `POST /v1/authorize` | Pre-flight policy check (BOLA, MFA, bulk export, dual approval, payload hash, AD checks, quarantine). |
| `@ts.protect(...)` | `POST /v1/authorize` | Decorator enforcing `authorize()` before invoking a function. Supports `owner_resolver`, `pc_resolver`, `size_resolver`, `mfa_resolver`, `file_hash_resolver`, and `approver_resolver`. |
| `ingest_events(events)` | `POST /v1/api-sec/ingest` | Submit a batch of structured API events for analysis. |
| `analyze_email(raw_eml=..., **fields)` | `POST /v1/email/analyze` | Score a raw RFC 822 `.eml` or structured email for phishing and impersonation. |
| `check_file_hash(sha256=..., content_text=..., file_name=...)` | `POST /v1/api-sec/hashes/check` | Match a SHA-256 digest or content against registered sensitive files (including rename detection). |
| `quarantine_status(actor)` | `GET /v1/api-sec/quarantine/{actor}` | Read an account's live quarantine status and audit history. |
| `quarantine(actor, reason=..., admin_actor=...)` | `POST /v1/api-sec/quarantine/{actor}` | Block an account immediately and record admin attribution. |
| `release_quarantine(actor, admin_actor=...)` | `DELETE /v1/api-sec/quarantine/{actor}` | Restore an account and record admin attribution. |
| `get_user(actor)` | `GET /v1/directory/{actor}` | Fetch an account's AD/LDAP directory profile. |
| `verify_exports(expected_head=...)` | `GET /v1/exports/verify` | Verify the SHA-256 hash chain in `exports.log`. |

Standalone hashing helpers: `hash_bytes(data: bytes) -> str` and `hash_file(path: str | Path) -> str`.

## Error Handling & `fail_open`

- **`SentinelError` (subclass of `PermissionError`):** Raised when `authorize()` returns `allowed: false`, or when ThreatSeal is unreachable/times out while `fail_open=False`. Inspect `err.reason`, `err.alert_id`, and `err.decision`.
- **`fail_open=True`:** If ThreatSeal cannot be reached (`URLError` / `TimeoutError`), `authorize()` returns `{"allowed": True, "decision": "fail_open", "reason": ...}` instead of raising. Policy denials (`allowed: false`) and HTTP 4xx/5xx responses still raise.
- **`SentinelAPIError` (subclass of `RuntimeError`):** Raised when an endpoint returns a non-2xx HTTP status (for example `404` or `422`), exposing `err.status` and `err.detail`.

## Running the Live Demo

With ThreatSeal running on port `8080`:

```bash
uv run python -m examples.host_app_demo http://127.0.0.1:8080
```

## Secure comms

The four helpers use the same stdlib HTTP client and optional API key. Run against the trusted loopback service. The server performs the cryptography and sees plaintext at send and decrypt time.

```python
import os
from backend.sentinel_sdk import SentinelClient

client = SentinelClient(api_key=os.getenv("THREATSEAL_API_KEY"))
branches = client.list_branches()
sent = client.send_secure_message(
    "SCRANTON", "STAMFORD", "FBA0348", "Dispatch", "Dock two at noon."
)
inbox = client.list_secure_messages()
assert any(row["msg_id"] == sent["msg_id"] for row in inbox)
message = client.decrypt_secure_message(sent["msg_id"], "STAMFORD")
assert message["subject"] == "Dispatch"
```

Pass `strict_ad_lifecycle=True` to reject departed directory senders. For a local negative test pass either `simulate_tamper=True` or `simulate_rogue=True`. Expect `SentinelAPIError` with HTTP 403. Avoid logging the returned plaintext. In a standalone copy import from `sentinel_sdk`.

## Corporate Vault and forensic audit

Four stdlib helpers share the client's API key and HTTP error handling. Use the local trusted service. This example creates a persistent synthetic document and two audit events.

```python
from backend.sentinel_sdk import SentinelClient

client = SentinelClient(admin_actor="FBA0348", timeout=10)
inventory = client.list_vault_docs()
doc = client.upload_vault_doc(
    title="Dispatch checklist", file_name="dispatch.txt",
    content_text="Confirm dock assignment.", classification="restricted",
    owner_actor="FBA0348", home_branch="SCRANTON",
)
opened = client.open_vault_doc(
    doc["doc_id"], "FBA0348", mfa_verified=True, second_approver="AMM0014"
)
assert opened["allowed"]
receipt = client.verify_audit()
assert receipt["ok"]
```

Upload accepts allowed_actors, allowed_roles and require_dual_approval. Opening accepts strict_ad_lifecycle, pc and simulate_tamper. A denial raises SentinelAPIError with the server’s reasons. Avoid logging decrypted content. Preserve the verification head independently for later comparison.
