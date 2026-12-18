# ThreatSeal API Security · v1

Offline API security, OWASP API1:2023 (BOLA), device-fingerprint anomaly, and sensitive file SHA-256 inspection endpoints. All routes are mounted on the same loopback server (`http://127.0.0.1:8080`) when `api_sec.enabled` is `true` in `policy.yaml`.

State is stored in an isolated `api-sec.sqlite` database next to the CERT snapshot; the CERT snapshot is read in place for directory context and retrospective investigations. Without a local CERT snapshot, the router falls back to a small built-in directory (`JLM0364`, `FBA0348`, `RKD0604`, `TNM0961`).

## Endpoints

| Endpoint | Parameters / Body | Response |
| --- | --- | --- |
| `GET /v1/api-sec/summary` | None | Store totals (alerts, events, verdicts, hashes) plus `scenario_count`. |
| `GET /v1/api-sec/alerts` | `q` (max 128), `verdict` (`low`/`medium`/`high`), `category`, `actor`, `limit` (1–200, default 50) | Array of alert summaries matching all supplied filters. |
| `GET /v1/api-sec/alerts/{alert_id}` | Alert ID | Full alert record including `reasons`, `matched_file`, and `raw_http`, or `404`. |
| `POST /v1/api-sec/analyze` | JSON with `raw_http` **or** `event`, plus optional `record` (default `false`). 256 KB limit (`413`). | Single analyzed alert. Persisted only when `record` is `true`. |
| `POST /v1/api-sec/ingest` | JSON `{"events": [ApiEvent, ...]}` (1–200 events). 1 MB limit (`413`). | `{"ingested": N, "alerts": [...]}`. Events are analyzed sequentially against growing history and recorded. |
| `GET /v1/api-sec/scenarios` | None | Array of 11 built-in simulation scenarios (`id`, `title`, `description`, `expected_verdict`). |
| `POST /v1/api-sec/generate` | JSON `{"scenario": "...", "actor": "JLM0364", "record": true}` | `{"scenario": "...", "generated_count": N, "alerts": [...]}`. |
| `DELETE /v1/api-sec/simulated` | None | `{"deleted": N}` after removing synthetic simulated records. |
| `GET /v1/api-sec/hashes` | None | Array of registered sensitive file entries. |
| `POST /v1/api-sec/hashes` | JSON `SensitiveFile` (`sha256`, `name`, `classification`, `owner`, `description`) | `201 Created` with the normalized entry (`sha256` must be 64-char hex). |
| `POST /v1/api-sec/hashes/check` | JSON with `sha256` **or** `content_text`, plus optional `file_name`. 1 MB limit (`413`). | `{"sha256": "...", "matched": bool, "entry": ... \| null, "renamed": bool}`. |

Invalid payloads, unknown scenarios, bad query ranges, or malformed SHA-256 digests return `422`.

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

### Compare filenames and SHA-256 digests

In **API security → Simulate traffic**, choose an employee and run one of these scenarios. Each produces two synthetic observations. The first uses a registered sample. The second changes either the filename or the sample bytes. Select either result to inspect its signals.

| Scenario ID | Observed copy | Expected file result |
| --- | --- | --- |
| `roster_renamed` | Client roster renamed to `Meeting-Notes.csv` | Same SHA-256, flagged as renamed |
| `blueprint_renamed` | Architecture PDF renamed to `Holiday-Photo.jpg` | Same SHA-256, flagged as renamed |
| `roster_edited` | Edited bytes under the original roster name | Different SHA-256, no registry match for the copy |

The generator hashes synthetic byte strings. These comparisons require the corresponding default registry entries. The scenario verdict covers the highest risk event in the pair. Other signals can still flag an event independently of the file check.

Existing scenarios include `benign_browsing`, `bola_enumeration`, `bola_403_bypass`, `fingerprint_hijack`, `sensitive_file_exfil`, `full_attack_chain`.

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

## Directory-aware access decisions

`GET /v1/directory` searches the historical directory. `GET /v1/directory/{actor}` includes the usual PC, supervisor, privilege, lifecycle and case link. `POST` and `DELETE /v1/api-sec/quarantine/{actor}` change the **local gate** only. They do not disable an operating-system account. [Email inspections](API.md#employee-directory-and-linked-investigations) include `ad_status`. `GET /v1/email/{id}` resolves uncached CERT messages on demand.

Example request to `POST /v1/authorize`

```json
{
  "actor": "APG0307", "endpoint": "/api/v1/export/customers.csv",
  "pc": "PC-6381", "response_bytes": 50331648, "mfa_verified": false,
  "strict_ad_lifecycle": false, "synthetic": true, "record": false
}
```

The gate denies this request. Check `allowed`, `decision`, `reasons`, `latency_ms` and `alert_id` (null without recording). The trusted host must authenticate actors and approvers, resolve object ownership and supply reliable response estimates and hashes. The gate compares supplied values. An approver ID alone does not prove consent.

- Admin routes require a privileged role. Cross-owner HR access requires HR, management or director privileges. Independent ownership and tenant checks still apply.
- An unusual PC blocks access except for a daytime ITAdmin support warning (20 points). Departed status blocks only with `strict_ad_lifecycle=true` or policy `enforce_departed_block=true`. Quarantine always blocks.
- Different `expected_payload_sha256` and `payload_sha256` values deny the action when both are supplied. Hex case is ignored. Transfers, treasury operations and responses of at least 100 MiB require a different active privileged `second_approver` in enforce mode. Other checks can still deny approved requests.
- Standard roles cannot exceed 25 MiB. Single responses at or above 25 MiB and 100 MiB within 900 seconds raise signals. After-hours export, dump or backup requests raise a signal from 10 MiB. Explicitly false MFA raises one on those paths at any size or for other responses of at least 10 MiB. Omitted MFA stays unknown.
- Eight distinct successful object reads within 120 seconds raise an over-query signal even with matching owners. Volume windows include the current event, exclude future rows and previous gate denials, and separate simulated from live traffic.

Events also accept `pc`, `response_bytes`, `mfa_verified` and `payload_sha256`. Raw equivalents are `X-PC`, `X-Response-Bytes` (fallback `Content-Length`), `X-MFA-Verified` and `X-Payload-SHA256`. A request length can differ from response size. Prefer measured response bytes. The API store adds missing columns once when opened. Try `large_download_exposure` and `snowflake_no_mfa_export` via the generator.

## Internal activity

`GET /v1/api-sec/internal-threats?kind=all&limit=100` reads the snapshot once under a lock. Restart after replacing data. A missing snapshot yields an empty list. Use a specific filter to see more of that group.

- `handoff` finds consecutive different logons on one PC within 30 minutes. PCs with three or more owners are excluded. After-hours activity, management workstations, scored signals, a preceding executable copy or a subsequent email to six or more recipients increase priority. Routine IT support gets lower priority.
- `offboarding` requires a scored stage for the month immediately after last LDAP observation. Only activity at least two months later receives the historical ghost label.
- `drip` reports each actor’s highest-volume 14-day window with at least four active egress days and ten external attachments plus removable copies combined. ZIP copies appear as a subset. These thresholds are review heuristics. CERT lacks reliable transfer byte sizes.

## Check status and local attribution

Open `/?view=check&actor=APG0307` to compare the account's directory lifecycle with its current quarantine. An unquarantined account can still fail individual policy checks. The page sends simulated requests to `POST /v1/authorize`. The API returns a decision object over HTTP 200, including `raw_http_request` and `raw_http_response`. The embedded 200 or 403 describes what the protected operation would receive.

`GET /v1/api-sec/quarantine/{actor}` returns `actor`, `active`, `current` (null after release) and newest-first `history`. POST and DELETE accept an optional `X-Admin-Actor` header. POST also accepts `admin_actor` in JSON. The header takes precedence. Unknown IDs return 422. Omitted IDs retain the legacy `analyst` attribution. Existing records without attribution remain unknown.

The browser offers privileged directory accounts and remembers the selection in session storage. This is self-reported attribution. The server does not authenticate the header or enforce admin sign-in. Keep the prototype on loopback. Quarantine history is stored in SQLite separately from simulated events and the export checksum chain.
