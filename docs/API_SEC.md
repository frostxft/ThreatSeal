# ThreatSeal API Security · v1

Offline API security, OWASP API1:2023 (BOLA), device-fingerprint anomaly, and sensitive file SHA-256 inspection endpoints. All routes are mounted on the same loopback server (`http://127.0.0.1:8080`) when `api_sec.enabled` is `true` in `policy.yaml`.

State is stored in an isolated `api-sec.sqlite` database next to the CERT snapshot; the CERT snapshot is only read (when present) to enrich display names and roles. Without a local CERT snapshot, the router falls back to a small built-in directory (`JLM0364`, `FBA0348`, `RKD0604`, `TNM0961`).

The module also provides a pre-flight authorization sidecar at `POST /v1/authorize` (alias `POST /v1/api-sec/authorize`) used by `backend/sentinel_sdk.py`. `api_sec.enforcement_mode` selects `enforce` (default, deny policy violations) or `monitor` (log as `allow_monitored` but allow).

## Endpoints

| Endpoint | Parameters / Body | Response |
| --- | --- | --- |
| `GET /v1/api-sec/summary` | None | Store totals (alerts, events, verdicts, categories, hashes, `quarantined_count`) plus `scenario_count`. |
| `GET /v1/api-sec/alerts` | `q` (max 128), `verdict` (`low`/`medium`/`high`), `category`, `actor`, `limit` (1–200, default 50) | Array of alert summaries matching all supplied filters. |
| `GET /v1/api-sec/alerts/{alert_id}` | Alert ID | Full alert record including `reasons`, `matched_file`, and `raw_http`, or `404`. |
| `POST /v1/api-sec/analyze` | JSON with `raw_http` **or** `event`, plus optional `record` (default `false`). 256 KB limit (`413`). | Single analyzed alert. Persisted only when `record` is `true`. |
| `POST /v1/api-sec/ingest` | JSON `{"events": [ApiEvent, ...]}` (1–200 events). 1 MB limit (`413`). | `{"ingested": N, "alerts": [...]}`. Events are analyzed sequentially against growing history and recorded. |
| `GET /v1/api-sec/scenarios` | None | Array of 6 built-in simulation scenarios (`id`, `title`, `description`, `expected_verdict`). |
| `POST /v1/api-sec/generate` | JSON `{"scenario": "...", "actor": "JLM0364", "record": true}` | `{"scenario": "...", "generated_count": N, "alerts": [...]}`. |
| `DELETE /v1/api-sec/simulated` | None | `{"deleted": N}` after removing synthetic simulated records. |
| `GET /v1/api-sec/hashes` | None | Array of registered sensitive file entries. |
| `POST /v1/api-sec/hashes` | JSON `SensitiveFile` (`sha256`, `name`, `classification`, `owner`, `description`) | `201 Created` with the normalized entry (`sha256` must be 64-char hex). |
| `POST /v1/api-sec/hashes/check` | JSON with `sha256` **or** `content_text`, plus optional `file_name`. 1 MB limit (`413`). | `{"sha256": "...", "matched": bool, "entry": ... \| null, "renamed": bool}`. |
| `POST /v1/authorize` | JSON `AuthorizeRequest` (alias: `POST /v1/api-sec/authorize`). | Pre-flight decision for a host-app request; see below. |
| `GET /v1/api-sec/quarantine` | None | Active quarantined actors with reason and timestamp. |
| `POST /v1/api-sec/quarantine/{actor}` | Optional JSON `{"reason": "..."}` | Quarantines the actor; returns `actor`, `reason`, `quarantined_at`, `active: true`. |
| `DELETE /v1/api-sec/quarantine/{actor}` | None | Releases the actor; returns `{"actor": "...", "released": bool}`. |

Invalid payloads, unknown scenarios, bad query ranges, or malformed SHA-256 digests return `422`.

## Pre-flight authorization (`POST /v1/authorize`)

`AuthorizeRequest` fields:

- Required: `actor`, `endpoint`.
- Optional: `action` (default `"read"`), `method` (default `"GET"`), `object_id`, `token_owner` (defaults to `actor`), `object_owner`, `device_fingerprint`, `file_hash`, `file_name`, `tenant_id`, `object_tenant_id`, `source_ip`, `user_agent`.
- Defaults: `synthetic: false`, `record: true`.

The endpoint builds an `ApiEvent`, runs the API security analyzer against recent history (up to 500 stored events), and applies policy:

- An active quarantine always returns `allowed: false`, `decision: "deny"`, `verdict: "high"`, and `score: 100`.
- A high verdict or a blocking reason (`bola_owner_mismatch`, `bola_cross_tenant`, `sensitive_file_hash`) is a policy violation.
- In `enforce` mode a policy violation returns `allowed: false`, `decision: "deny"`; in `monitor` mode it returns `allowed: true`, `decision: "allow_monitored"`.
- Otherwise the request returns `allowed: true`, `decision: "allow"`.
- When `record` is `true`, the event/alert is persisted and `alert_id` is returned; otherwise `alert_id` is `null`.

Example response:

```json
{
  "allowed": false,
  "decision": "deny",
  "enforcement_mode": "enforce",
  "quarantined": false,
  "verdict": "medium",
  "score": 55,
  "reason": "Accessed another employee's record",
  "reasons": [
    {
      "code": "bola_owner_mismatch",
      "category": "bola",
      "points": 55,
      "severity": "high",
      "plain_title": "Accessed another employee's record"
    }
  ],
  "alert_id": "alr_...",
  "latency_ms": 1.42
}
```

`reasons` entries include the full explanation, plain-English summary, and evidence; the snippet above is abbreviated.

## Python sidecar SDK

`backend/sentinel_sdk.py` provides a zero-dependency client using `urllib.request`:

- `SentinelClient(base_url="http://127.0.0.1:8080", timeout=2.0, fail_open=False)`.
- `authorize(...)` posts to `/v1/authorize` and returns the decision dict, or raises `SentinelError` (attributes: `decision`, `alert_id`, `reason`) when blocked. With `fail_open=True`, network failures return `{"allowed": true, "decision": "fail_open", "reason": "..."}`.
- `@client.protect(actor_param="user_id", resource_param="doc_id", action="read", endpoint_prefix="/api/v1/vault", owner_resolver=...)` checks authorization before running the wrapped function, deriving `object_id`, endpoint, and optional object owner.

Example host app:

```bash
uv run python examples/host_app_demo.py http://127.0.0.1:8080
```

The demo vault allows the owner, blocks a cross-owner download with `SentinelError`, and allows a routine own-document read.

## Example requests

### Analyze a raw HTTP/1.1 request

```json
POST /v1/api-sec/analyze
{
  "raw_http": "GET /api/v1/contracts/1004 HTTP/1.1\nHost: api.dtaa.com\nX-Actor: JLM0364\nX-Token-Owner: JLM0364\nX-Object-Owner: FBA0348\nX-Device-Fingerprint: fp-jlm0364-ws01\nX-Status: 200\n",
  "record": false
}
```

### Generate a simulation scenario

```json
POST /v1/api-sec/generate
{
  "scenario": "bola_403_bypass",
  "actor": "JLM0364",
  "record": true
}
```

Available scenario IDs: `benign_browsing`, `bola_enumeration`, `bola_403_bypass`, `fingerprint_hijack`, `sensitive_file_exfil`, `full_attack_chain`.

### Register and check a sensitive file hash

```json
POST /v1/api-sec/hashes
{
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "name": "Q4_Board_Deck.pdf",
  "classification": "confidential",
  "owner": "FBA0348",
  "description": "Quarterly executive board briefing."
}
```

```json
POST /v1/api-sec/hashes/check
{
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "file_name": "7ESLQOMY.zip"
}
```

Example response:

```json
{
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "matched": true,
  "entry": {
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "name": "Q4_Board_Deck.pdf",
    "classification": "confidential",
    "owner": "FBA0348",
    "description": "Quarterly executive board briefing."
  },
  "renamed": true
}
```

## CLI traffic generator

`backend.api_sec.generator` doubles as a standalone HTTP request generator using Python's standard library (`urllib.request`):

```bash
uv run python -m backend.api_sec.generator \
  --scenario full_attack_chain \
  --actor JLM0364 \
  --url http://127.0.0.1:8080
```

It posts the generated batch to `POST {url}/v1/api-sec/ingest` and prints the ingested count alongside `high`, `medium`, and `low` alert totals.
