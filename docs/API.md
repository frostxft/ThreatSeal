# ThreatSeal investigation API · v1

Run `uv run uvicorn backend.main:app --host 127.0.0.1 --port 8080` after precomputing the v2 features and scores. The default snapshot is `.data/cert-v2.sqlite`. Keep `.data/context.sqlite` beside it to resolve evidence involving accounts outside the ranked cohort. OpenAPI is available at `/docs`.

| Endpoint | Parameters | Response |
| --- | --- | --- |
| `GET /v1/summary` | None | Dataset, cohort counts, source coverage, policy version, date range, and held-out self-baseline metrics when the local benchmark report is present. |
| `GET /v1/cases` | `q` optional account substring, `stage` optional S0–S4, `limit` default 50 and range 1–300 | Array of campaign summaries in rank order. Apply filters before the limit. |
| `GET /v1/cases/{actor}` | Account ID | Campaign summary plus `timeline` and `ldap`. |
| `GET /v1/actors/{actor}/series` | `from`, `to` | Account ID and daily observations, with self and role reference bands. |
| `GET /v1/graph/{actor}` | `from`, `to` | Account ID, nodes and edges for evidence linked to reasons in the requested window. |
| `GET /v1/investigate/{actor}` | `day` | Findings, known dates, and source events. Includes linked records from other accounts and dates where available. |
| `GET /v1/investigate/{actor}/export` | `day` | Downloadable investigation JSON with `X-Checksum-SHA256` and `X-Prev-Checksum-SHA256` (`genesis` for the first export) over the response bytes. |
| `GET /v1/suspects` | `q` optional account substring | Compatibility queue for the existing static frontend. |

Dates are ISO calendar dates in source time. Ranges are inclusive and span at most 60 days. Invalid dates, ranges, stages and limits return 422. Unknown scored accounts and unavailable days return 404. Detail, graph and series return 503 when precomputed scores are unavailable. An uninitialized queue returns an empty array.

## Campaign summary

```json
{
  "actor": "MCF0600",
  "role": "ProductionLineWorker",
  "dept": "3 - Assembly",
  "score": 43.0,
  "ranking_method": "peak_self_baseline",
  "peak_day": "2010-09-20",
  "window": {"from": "2010-08-01", "to": "2010-09-29"},
  "stages": ["S1", "S2", "S3", "S4"],
  "campaign_score": 1199.658,
  "top_reason": "After-hours USB connection",
  "departure": true,
  "departure_window": true,
  "model_agreement": 0.9999
}
```

`score` is the highest daily self-baseline score over the loaded history. Scores are unbounded by 100. Account ID breaks ties. `campaign_score` selects an evidence window containing the peak day. It can include retrospective HR weighting. `departure` means later LDAP snapshots omit the account. `departure_window` indicates that the peak day falls within the policy's estimated pre-departure window. `model_agreement` is the Isolation Forest training percentile at the peak day on a 0–1 scale. The campaign score, LDAP and model percentile leave the ranking score unchanged.

`timeline` contains `day`, stage `score`, `self_score`, `stages`, `departure_window` and `reasons` per observed day. `ldap` contains the latest available directory entry and first and last observed months. A reason carries `key`, `stage`, `title`, `contribution`, `explanation` and `refs`. Each ref is `[source,id]`. `points` aliases `contribution` for compatibility. Fetch the day investigation to resolve refs. Account attribution comes from the source record.

## Series and graph

The following abbreviated series response shows one of the returned features. Reference bands are descriptive median ± robust scale with the lower bound floored at zero. `null` indicates insufficient history. Dates with no recorded activity are omitted.

```json
{
  "actor": "RKD0604",
  "days": [{
    "day": "2010-07-13",
    "history_days": 41,
    "features": {
      "after_usb": {
        "value": 1,
        "own": {"median": 0, "scale": 1, "lower": 0, "upper": 1, "z": 1},
        "peer": {"median": 0, "scale": 1, "lower": 0, "upper": 1, "z": 1},
        "novel": false
      }
    }
  }]
}
```

An abbreviated graph response shows a logged connection between an account and workstation. Nodes use namespaced IDs and edges group observations by relation. File and device records extend the workstation branch. Web and mail domains are attached to the observed web or email events. Context email may have a recipient count with no domains. Interpret edges as recorded activity. The graph does not infer that a file reached a domain.

```json
{
  "actor": "RKD0604",
  "nodes": [
    {"id": "actor:RKD0604", "type": "actor", "label": "RKD0604"},
    {"id": "pc:PC-9379", "type": "pc", "label": "PC-9379", "usual_account": "RKD0604"}
  ],
  "edges": [{
    "from": "actor:RKD0604", "to": "pc:PC-9379", "relation": "recorded_on",
    "observations": [{"ts": "2010-07-13T20:04:04", "ref": ["logon", "{O0O5-K8PS89TF-2737TESN}"]}]
  }]
}
```

## Display metadata and export chain

Case summaries, case detail, investigations and graphs include display_name, role and department from the latest available LDAP record. The existing actor and dept fields retain their meanings. Unknown values are null. Case search matches IDs or names.

Investigation events include a plain-English summary alongside their existing id and detail. Workstation observations include usual_account and usual_account_name where available from prior logons. Graph observations preserve the original [source, id] pair and include the event summary and detail.

Successful exports append a digest record to the local log. The prev_export_sha256 field links each export to its predecessor. The first export uses null. Repeated requests for the same case include different predecessors. X-Checksum-SHA256 hashes the exact bytes sent. A broken log returns 409 and an unavailable log returns 503.

## Checkpoint 2 · Email threats

These routes are available on the same loopback server when phishing.enabled is true. They use the existing snapshots in read-only mode. The first catalog request scans CERT metadata; subsequent requests use the in-process queue of up to 200 flags. Restart the server after replacing the snapshot or changing policy. The Checkpoint 1 case-detail response adds email_alerts, an array of the same queue summaries, for relevant sender, target or suspected account IDs.

| Endpoint | Request | Response |
| --- | --- | --- |
| GET /v1/email/flags | q, source = all / cert / synthetic, category, min_score 0–100, limit 1–200 | Ranked JSON array. The synthetic view includes benign controls. |
| GET /v1/email/{email_id} | Source record ID (URL encoded) or synthetic sample ID | Queue fields plus headers, URLs, attachments, lookalikes, reasons and linked_case_url when available. |
| GET /v1/email/sender/{address} | CERT account ID or email address | Domain/lookalikes, observed count and period, and retained flags. CERT counts are available for account IDs. Exact sender mailboxes are absent from the snapshot. |
| POST /v1/email/analyze | JSON with raw_eml, or a structured message with from_addr and optional display_name, to, reply_to, return_path, subject, body, auth_results, and attachments | One full inspection with source live. The message remains local and is not added to the queue. |
| GET /v1/email/samples | None | Labeled regression fixtures with either raw_eml or payload. |

Example structured check:

```json
{
  "from_addr": "staff@dtaa.com",
  "subject": "Routine check",
  "body": "Meeting notes.",
  "auth_results": {"spf": "pass", "dkim": "pass"},
  "attachments": ["notes.pdf"]
}
```

Abbreviated CERT result:

```json
{
  "id": "{U8N6-A0EI13OP-0818CGPA}",
  "source": "cert",
  "synthetic": false,
  "sender": "FBA0348",
  "target_actor": "FBA0348",
  "suspected_actor": "JLM0364",
  "subject": null,
  "score": 72,
  "verdict": "high",
  "auth_status": "not_present_in_source",
  "linked_case_url": "/?actor=JLM0364&day=2011-04-29"
}
```

The source cert indicates an observed row from the synthetic CERT research dataset. The synthetic flag identifies the separately authored regression fixtures. Header claims supplied to the analyzer use header_claims_unverified when present and not_present otherwise. CERT has no authentication headers. Scores prioritize review and are capped at 100, with raw_score retained for sorting. URLs are parsed without network requests. Full inspection returns attachment filenames and URL evidence, while omitting raw message bodies.

## Audit verification

- GET /v1/exports/verify accepts an optional expected_head SHA-256. It returns ok, count, head, expected_head_match, error, and the ten most recent records, newest first. No log is a valid empty chain. Legacy entries have no recorded actor, case day or time.
- POST /v1/exports/verify-file accepts case_json as exact UTF-8 file text (up to 10 MiB), plus an optional expected_head. It returns ok, sha256, prev_export_sha256, in_chain, head, and error. Whitespace is included in the digest. Both verifiers are read-only. Save the latest digest separately to detect truncation or replacement.

Example request body:

```json
{"case_json":"<exact exported JSON contents>","expected_head":null}
```

## Case presentation and email grouping

- Case detail includes narrative, a short explanation based on the strongest evidence in the case window. Day investigations include peak_score, the account's maximum self-baseline score, or null. The daily score and stage_score are rounded to two decimals and represent distinct signals.
- Email flags default to dedupe=true. Matching CERT sender, workstation, source date and top reason are grouped within the retained catalog after filters and before the response limit. duplicate_count is the group size, including the returned email. Use dedupe=false for individual flags. Email alerts include suspected_actor_name when LDAP resolves it.

## Custom investigation dates

Use GET /v1/investigate/{actor}?day=YYYY-MM-DD for any recorded activity day. A day without findings still returns summarized events when present. No recorded activity returns 404.

GET /v1/investigate/{actor}/events?from=YYYY-MM-DD&to=YYYY-MM-DD returns actor, from, to and events. The window includes both dates, covers at most 60 calendar days and uses the same event summaries, LDAP context and source IDs as the day view. Range results contain the selected account's own recorded activity. The day view can also include linked evidence from other accounts or dates.

## Employee directory and linked investigations

| Route | Contract |
| --- | --- |
| `GET /v1/directory` | Search with `q`, exact `role`, `status` (empty, active, departed, quarantined or privileged) and `limit` (1–1000, default 150). Returns `{summary, users}`. Counts and role options cover the entire directory before filtering. Privilege overlaps employment status. |
| `GET /v1/directory/{actor}` | One profile or 404. Without the snapshot the list is empty. |
| `GET /v1/api-sec/internal-threats` | `kind=all|handoff|offboarding|drip` and `limit=100` (1–1000). The combined feed interleaves groups. Each finding includes identities, time, severity, summary and a nullable investigation link. |
| `POST /v1/authorize` | Requires `actor` and `endpoint`. Optional additions include `pc`, `response_bytes`, `mfa_verified`, `payload_sha256`, `expected_payload_sha256`, `second_approver` and `strict_ad_lifecycle`. See [policy and examples](API_SEC.md). |

Example directory record from the historical snapshot

```json
{
  "actor": "APG0307", "display_name": "Aaron Porter Gutierrez",
  "email": "Aaron.Porter.Gutierrez@dtaa.com", "role": "ProductionLineWorker",
  "department": "3 - Assembly", "team": "1 - AssemblyDept",
  "supervisor": "SCP0130", "supervisor_name": "Shannon Chantale Price",
  "usual_pc": "PC-6381", "first_month": "2009-12", "last_seen_month": "2011-05",
  "leaver": false, "quarantined": false, "status": "active", "privilege": "standard",
  "in_scored_cohort": false, "peak_score": null, "linked_case_url": null
}
```

The directory derives mailboxes from names. The most frequent workstation assignment across snapshots gives the usual PC. Local quarantine overrides the LDAP status. `in_scored_cohort` reflects membership in the current ranked queue (253 positive peaks among 300 imported histories). Open a profile with `/?view=ad&actor=APG0307`.

Every email inspection includes `ad_status` with one of `verified_member`, `service_mailbox`, `not_in_directory`, `name_email_mismatch`, `departed_member` or `external`. A match describes identity metadata only. Sender authentication remains separate. An incomplete name-only fallback cannot establish mailbox absence, so it adds no unknown-sender points.

`GET /v1/email/{id}` checks the queue and fixtures, then looks up exact email IDs in the events and attached context databases. URL-encode the ID for both this route and `/?view=email&id=…`. Even zero-score messages are inspectable. Missing IDs return 404. CERT responses use the attributed sender for AD status, `auth_status="not_present_in_source"` and `body_preview=null`. A linked investigation can refer to a different suspected operator.

## Secure comms

Available with API security enabled. Prefix all routes below with `/v1/comms`. POST and DELETE require `X-Sentinel-Key` when `THREATSEAL_API_KEY` is configured. The local dashboard assumes the default unkeyed loopback demo. Unknown body fields return 422.

| Route | Request and response |
| --- | --- |
| GET /branches | Array with branch_id, display_name, status, cert_verified, SHA-256 fingerprints (sign, kem, x25519) and algorithms |
| POST /branches/{branch_id}/revoke or /trust | No body. Optional X-Admin-Actor attribution is echoed. Trust restores the existing certificate without rotating keys. |
| POST /send | JSON below. Returns the verified inbox record. Optional booleans simulate_tamper, simulate_rogue and strict_ad_lifecycle default to false. |
| POST /relay | Supply a raw_envelope object directly. Optional strict_ad_lifecycle query flag. Returns the accepted record or 403 for replay or verification failure. |
| GET /messages | Newest first. Each record contains signed header fields, raw_envelope, ciphertext_preview, signature_verified, envelope_sha256, entropy and byte counts. |
| POST /messages/{msg_id}/decrypt | Send `{"as_branch":"STAMFORD"}`. Returns subject and body with Cache-Control no-store. Wrong recipient or revoked participant returns 403, missing message returns 404. |
| DELETE /messages | Returns cleared count. Resets nonce history as well as messages. Trust and API alerts remain. |

```json
{"from_branch":"SCRANTON","to_branch":"STAMFORD","sender_actor":"FBA0348","subject":"Dispatch","body":"Dock two at noon."}
```

The directory uses local profiles with fallback demo identities. Quarantine always blocks sends. Strict mode additionally checks the historical leaver flag. An account ID and as_branch are supplied claims in this simulation. A shared API key does not authenticate individual branches. Security denials create synthetic secure_comms alerts without subject or message body.

### Wire encoding

Canonical JSON uses sorted keys, UTF-8, compact separators and no ASCII escaping. Binary fields use padded standard base64. The AAD is canonical JSON over msg_id (32 lowercase hex characters), from_branch, to_branch, sender_actor, ts (Unix seconds), nonce (12 random bytes), kem_alg (`X25519+ML-KEM-768`) and sig_alg (`ML-DSA-65`). The raw envelope adds x25519_epk, kem_ct, ciphertext and signature.

HKDF-SHA256 takes the X25519 secret followed by the ML-KEM secret, salted by the nonce with UTF-8 info `threatseal-pqc-v1|SCRANTON->STAMFORD` for this example. The 32-byte result keys AES-GCM over canonical subject/body JSON. The ciphertext includes the 16-byte tag. ML-DSA-65 signs SHA-256 over AAD followed by the raw ephemeral public key, KEM ciphertext and authenticated ciphertext. Acceptance allows ±300 seconds. Reading historical deliveries does not reapply the clock window.

`x25519_bytes`, `mlkem_ct_bytes`, `mldsa_sig_bytes` and `ciphertext_bytes` measure decoded components. `total_wire_bytes` and `envelope_sha256` measure canonical raw envelope JSON. Entropy is Shannon bits per ciphertext byte including the tag.

Email analysis returns `body_preview: null`, `body_length` in parsed characters and `body_sha256` over parsed UTF-8 text when available. Missing content yields zero and null. A digest can reveal repeated or guessable content. Header, URL and attachment signals remain visible.

## Vault and forensic audit

These routes are mounted with API security. Set `X-Sentinel-Key` on POST requests and custody packet downloads when the server has an API key. A supplied `X-Admin-Actor` is checked against the directory. Unknown IDs return 422. The dashboard uses the unkeyed loopback configuration. The fallback directory enables fixture accounts without a CERT snapshot.

### Corporate Vault

| Method and route | Behavior |
| --- | --- |
| GET /v1/overview/posture | Ranked cases, CERT email flags, envelope and active branch counts, document count and audit verification |
| GET /v1/vault/docs | Verified metadata only, including document identifiers and SHA-256 |
| POST /v1/vault/docs | Encrypt UTF-8 text up to 65,536 bytes. Supply title, file_name, content_text, classification and owner_actor. Optional home_branch defaults to CORPORATE. allowed_actors and allowed_roles default to empty lists. require_dual_approval defaults to false. |
| POST /v1/vault/docs/{id}/open | Return allowed, reasons, risk_context and transient content_text on success. Policy and integrity denials return 403 with reasons and alert_id. |
| POST /v1/vault/docs/{id}/acl | Supply grant_actor, revoke_actor or a replacement allowed_roles list. Requires a non-quarantined owner or privileged analyst header. |
| POST /v1/vault/docs/{id}/verify | Verify signed metadata, branch trust, signature, GCM tag, document ID and digest. Returns ok without text. |
| POST /v1/vault/docs/{id}/share | Supply sender_actor and to_branch. An optional note accompanies a signed encrypted reference containing doc_id, title, classification and content_sha256. Avoid sensitive notes. |

Example open request

```json
{"actor":"FBA0348","mfa_verified":true,"second_approver":"AMM0014","strict_ad_lifecycle":false,"simulate_tamper":false,"pc":null}
```

The owner, an explicit grant or a matching role satisfies the ACL. Active employees also have internal access. Quarantine blocks opening. Strict lifecycle blocks historical leavers. Restricted documents, explicit dual approval and CP1 scores of at least 15 on non-internal documents require MFA and another active privileged, non-quarantined approver. The CP2 email count supplies context only. Identity and approvals are simulated. Sharing a reference checks permissions and branch delivery separately from content release.

The vault uses CP3 with a distinct `vault-v1|` HKDF prefix. The encrypted subject binds the document ID and the body contains base64-encoded UTF-8 bytes. The local root signs metadata separately. Seed and upload register the content hash without replacing existing registry entries. Hash matches establish byte equality and cannot identify modified versions. Metadata, access rules, digests and audit notes are readable on disk.

### Audit and investigations

| Method and route | Behavior |
| --- | --- |
| POST /v1/audit/session | event_type is dashboard.sign_in, dashboard.sign_out, dashboard.view or case.viewed. target_id identifies the tab or suspect. Views without attribution use anonymous_viewer. |
| GET /v1/audit/events | Newest first. Filter with event_type (exact or family), actor, target, case_id, outcome and limit (1–500). |
| GET /v1/audit/verify | Check sequence, predecessor digest, digest and ML-DSA-65 signature for each entry through the first failure. Returns ok, checked_count, head_sha256, root_fingerprint, first_broken_seq and error. |
| GET /v1/audit/custody | Assigned investigations including their current status |
| GET /v1/audit/custody/{actor} | custody, custody_history and related_audit_events |
| POST /v1/audit/custody/{actor}/claim | Requires an active privileged analyst. A second claim returns 409. |
| POST /v1/audit/custody/{actor}/transfer | Current custodian supplies another active privileged to_actor and nonblank reason. |
| POST /v1/audit/custody/{actor}/status | Current custodian supplies status (open, in_review, escalated or closed) and optional note. Repeating a status creates a note. |
| GET /v1/audit/custody/{actor}/export | Downloads a signed JSON packet, logs the export and records a receipt containing its digest. |

The audit ledger uses WAL and serialized writes. Custody mutations and their signed records commit together. Cross-system hooks are best effort because stores are separate. An unavailable ledger can leave gaps. The chain covers recorded events, not all possible actions. Dashboard views are deduplicated per analyst and target for ten seconds.

### Verify a custody packet

1. Compare SHA-256 of the exact downloaded bytes with the separately retained X-Checksum-SHA256 header. Check X-Signature-Alg equals ML-DSA-65.
2. Parse JSON and remove only packet_sha256 and ml_dsa_65_signature. Hash the remaining canonical JSON using sorted keys, compact separators and unescaped Unicode encoded as UTF-8. Compare against packet_sha256.
3. Check the SHA-256 fingerprint of the independently trusted raw root public key against root_pubkey_fingerprint. Verify the decoded base64 signature over the 32 digest bytes. Never share the private comms key file.
4. Compare the audit and case-export heads with independent receipts. The audit head includes the custody export action and precedes the packet receipt. Related events are a filtered subset. Verify the complete ledger separately.

Serialization is deterministic for a given signed packet. Each new download records a new event, timestamp and signature, so successive files differ. Linked vault records include only IDs and digests for documents owned by or directly granted to the suspect.
