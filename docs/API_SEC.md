# ThreatSeal API Security · v1

Offline API security, OWASP API1:2023 (BOLA), device-fingerprint anomaly, and sensitive file SHA-256 inspection endpoints. All routes are mounted on the same loopback server (`http://127.0.0.1:8080`) when `api_sec.enabled` is `true` in `policy.yaml`.

State is stored in an isolated `api-sec.sqlite` database next to the CERT snapshot; the CERT snapshot is only read (when present) to enrich display names and roles. Without a local CERT snapshot, the router falls back to a small built-in directory (`JLM0364`, `FBA0348`, `RKD0604`, `TNM0961`).

## Endpoints

| Endpoint | Parameters / Body | Response |
| --- | --- | --- |
| `GET /v1/api-sec/summary` | None | Store totals (alerts, events, verdicts, hashes) plus `scenario_count`. |
| `GET /v1/api-sec/alerts` | `q` (max 128), `verdict` (`low`/`medium`/`high`), `category`, `actor`, `limit` (1–200, default 50) | Array of alert summaries matching all supplied filters. |
| `GET /v1/api-sec/alerts/{alert_id}` | Alert ID | Full alert record including `reasons`, `matched_file`, and `raw_http`, or `404`. |
| `POST /v1/api-sec/analyze` | JSON with `raw_http` **or** `event`, plus optional `record` (default `false`). 256 KB limit (`413`). | Single analyzed alert. Persisted only when `record` is `true`. |
| `POST /v1/api-sec/ingest` | JSON `{"events": [ApiEvent, ...]}` (1–200 events). 1 MB limit (`413`). | `{"ingested": N, "alerts": [...]}`. Events are analyzed sequentially against growing history and recorded. |
| `GET /v1/api-sec/scenarios` | None | Array of 9 built-in simulation scenarios (`id`, `title`, `description`, `expected_verdict`). |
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
