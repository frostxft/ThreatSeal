# ThreatSeal

**A local, offline investigation desk for insider leaks, suspicious email, and API security.**

ThreatSeal turns the CMU CERT r4.2 synthetic insider-threat dataset into a ranked review queue, links every finding back to its exact source records, and supports checksummed case exports. It adds an offline email/phishing analyzer, an API security workbench (OWASP BOLA, device fingerprints, sensitive-file hashes), and an optional pre-flight authorization sidecar for host applications. Everything runs on `127.0.0.1` with no external network calls.

[Product requirements](docs/PRD.md) · [Design](docs/DESIGN.md) · [API contract](docs/API.md) · [API security](docs/API_SEC.md) · [Benchmark results](docs/RESULTS.md) · [Checkpoints](CHECKPOINTS.md)

> **Diagrams:** all diagrams are native draw.io files in [`docs/diagrams/`](docs/diagrams) (`.drawio` sources + `.png` previews in the README, with `.svg` vector exports also included). Open the `.drawio` files in draw.io / diagrams.net or the VS Code draw.io extension to edit them.

---

## Table of Contents

- [Highlights](#highlights)
- [System Architecture](#system-architecture)
- [Data Pipeline](#data-pipeline)
- [Investigation Workflow](#investigation-workflow)
- [Campaign Stages](#campaign-stages)
- [API Security & Authorization Sidecar](#api-security--authorization-sidecar)
- [Project Structure](#project-structure)
- [Quick Start](#quick-start)
- [Using the Desk](#using-the-desk)
- [API Overview](#api-overview)
- [Detection Approach](#detection-approach)
- [Configuration](#configuration)
- [Testing](#testing)
- [Benchmark Snapshot](#benchmark-snapshot)
- [Security & Limitations](#security--limitations)
- [Documentation](#documentation)

---

## Highlights

| Capability | What it does |
| --- | --- |
| **Leak investigation (CP1)** | Ranks accounts by their strongest daily deviation from their own 60-day history using 24 causal behavioral features. |
| **Campaign stages** | Groups evidence into five review hypotheses (S0–S4) without declaring a verdict. |
| **Plain-English evidence** | Signal titles and summaries are translated for reviewers, with resolved employee names; raw API fields stay intact. |
| **Evidence-first UI** | Selecting a reason highlights the supporting source records and surrounding activity; each record shows a `Ref:` source ID. |
| **Cross-account context** | Retains minimal logon/email records for linked accounts outside the ranked cohort. |
| **Case exports** | Deterministic JSON with SHA-256 checksums and an append-only predecessor chain. |
| **Phishing review (CP2)** | Offline email analyzer plus a CERT metadata queue with lookalike, header, content, and behavioral signals. |
| **Separated email views** | Queue inspection and the live email check work independently, so one never overwrites the other. |
| **API security workbench** | Analyzes raw HTTP or structured API events for BOLA, device-fingerprint anomalies, sensitive-file SHA-256 transfers, and static HTTP risks. |
| **Pre-flight authorization** | `POST /v1/authorize` plus `backend/sentinel_sdk.py` lets a host app allow, monitor, or block a request and quarantine actors. |
| **Policy-driven** | Behavior is configured in `policy.yaml` and validated with Pydantic. |
| **Zero build frontend** | Vanilla HTML, CSS, and ES modules served directly by FastAPI, with Cases, Email threats, and API security views. |

---

## System Architecture

![ThreatSeal system architecture](docs/diagrams/system-architecture.png)

*Editable source: [docs/diagrams/system-architecture.drawio](docs/diagrams/system-architecture.drawio)*

**Design principles**

- **Offline compute, read-only serving.** Expensive feature extraction, scoring, and benchmarking run once; the API reads precomputed snapshots only.
- **Single process, minimal dependencies.** FastAPI + SQLite + NumPy/scikit-learn; no external services.
- **Evidence over verdicts.** Every score maps to source references and explanations for human review.
- **Isolated security state.** API security events, alerts, hashes, and quarantine records live in a separate SQLite database; the CERT snapshot is never modified.

---

## Data Pipeline

![ThreatSeal data pipeline](docs/diagrams/data-pipeline.png)

*Editable source: [docs/diagrams/data-pipeline.drawio](docs/diagrams/data-pipeline.drawio)*

| Step | Command | Output |
| --- | --- | --- |
| 1. Import ranked cohort | `python -m backend.importer <r4.2>` | `.data/cert-v2.sqlite` |
| 2. Build cross-account context | `python -m backend.context <r4.2>` | `.data/context.sqlite` |
| 3. Extract daily features | `python -m backend.features` | `daily`, `sessions`, `owners` tables |
| 4. Precompute scores | `python -m backend.scoring` | `scores` table |
| 5. Evaluate benchmark | `python -m backend.benchmark <answers.tar.bz2>` | `.data/v2-results.json` |
| 6. Run server | `uvicorn backend.main:app --port 8080` | Local web desk + API |

At runtime, the API security module creates `.data/api-sec.sqlite` independently and can run without a CERT snapshot using its built-in fallback directory and simulation scenarios.

---

## Investigation Workflow

![ThreatSeal investigation workflow](docs/diagrams/investigation-workflow.png)

*Editable source: [docs/diagrams/investigation-workflow.drawio](docs/diagrams/investigation-workflow.drawio)*

---

## Campaign Stages

Stages organize evidence into review hypotheses. They are not verdicts.

![ThreatSeal campaign stages](docs/diagrams/campaign-stages.png)

*Editable source: [docs/diagrams/campaign-stages.drawio](docs/diagrams/campaign-stages.drawio)*

**How ranking and evidence differ**

- **Ranking score (`peak_self_baseline`):** the account's highest daily deviation from its own causal baseline; deterministic tie-break by account ID.
- **Campaign score & stages:** a rolling window around the peak day that organizes evidence and retrospective departure context. It does **not** change the ranking score.
- **Model percentile:** Isolation Forest agreement is reported alongside the case; an MLP autoencoder is benchmarked separately.

---

## API Security & Authorization Sidecar

The API security module (`backend/api_sec/`) analyzes supplied API traffic or structured events, stores findings in an isolated `.data/api-sec.sqlite` database, and exposes a workbench at `/?view=api` (or the **API security** tab).

| Detector family | Signals |
| --- | --- |
| **BOLA (OWASP API1:2023)** | Token owner differs from object owner, cross-tenant access, rapid enumeration of distinct object IDs, sequential ID probing, and `401/403/404` denials followed by a `200`. |
| **Device fingerprint** | New fingerprint for an actor, fingerprint change inside a session window, and one fingerprint shared by different actors. |
| **Sensitive file hash** | SHA-256 match against the registered sensitive-file registry, including renamed-file evasion. |
| **Static HTTP checks** | Sensitive/admin/export/debug paths, traversal and suspicious query patterns, scanner user agents, and unsafe HTTP methods. |

- **Inputs:** raw HTTP/1.1 text or structured `ApiEvent` JSON, plus six simulation scenarios (`benign_browsing`, `bola_enumeration`, `bola_403_bypass`, `fingerprint_hijack`, `sensitive_file_exfil`, `full_attack_chain`).
- **Scoring:** reason weights are summed into `raw_score`; the displayed score is capped at 100 with default verdict thresholds `medium: 35` and `high: 65`. Reasons carry plain-English titles/summaries and evidence.
- **Workbench:** alert queue with filters, alert detail with raw HTTP and hash evidence, per-user live IDOR stream simulator (5 normal requests followed by an attack, with toast notification), static HTTP and file-hash checkers, and separate simulated-record cleanup.
- **Pre-flight authorization:** `POST /v1/authorize` runs the same analyzer against recent history and returns `allowed`, `decision` (`allow`, `allow_monitored`, or `deny`), verdict, score, reasons, and `alert_id`. A high verdict or a BOLA/file-hash violation is denied in `enforce` mode and logged as `allow_monitored` in `monitor` mode. Quarantined actors are always denied.
- **Host-app SDK:** `backend/sentinel_sdk.py` provides a zero-dependency `SentinelClient` with `authorize(...)`, a `protect(...)` decorator, and `SentinelError`. Try the vault example:

```sh
uv run python examples/host_app_demo.py http://127.0.0.1:8080
```

- **Quarantine controls:** `GET /v1/api-sec/quarantine` lists quarantined actors; `POST/DELETE /v1/api-sec/quarantine/{actor}` cuts or restores access. The UI exposes **Cut access (Quarantine)** / **Release quarantine** from alert detail. Quarantine only affects callers that honor `/v1/authorize`.

Detailed endpoints and payloads: [docs/API_SEC.md](docs/API_SEC.md).

---

## Project Structure

```text
ThreatSeal/
├─ backend/
│  ├─ main.py            FastAPI app and /v1 routes
│  ├─ importer.py        CERT CSV → SQLite snapshot, hashes, cohort
│  ├─ metadata.py        LDAP + derived event metadata
│  ├─ context.py         Cross-account minimal snapshot
│  ├─ presentation.py    Display names, event summaries, plain-English reasons
│  ├─ features.py        24 daily features, sessions, ownership
│  ├─ baseline.py        Causal self + peer robust baselines
│  ├─ rules.py           Stage reasons and explanations
│  ├─ scoring.py         Daily scores, campaigns, Isolation Forest
│  ├─ cases.py           Ranking, series, graph, narrative
│  ├─ exports.py         Checksums, locking, chain verification
│  ├─ benchmark.py       Chronological evaluation and ablations
│  ├─ policy.py          Policy schema/loader
│  ├─ sentinel_sdk.py    Zero-dependency authorize client + protect decorator
│  ├─ phishing/          Email parser, lookalikes, scoring, router, samples
│  └─ api_sec/           BOLA, fingerprint, file-hash, HTTP analyzer, store, router, generator
├─ frontend/             Static single-page desk (Cases, Email threats, API security)
├─ examples/
│  └─ host_app_demo.py   Host-app vault demo using SentinelClient
├─ tests/                unittest suite
├─ docs/
│  ├─ diagrams/          Editable .drawio diagrams + PNG/SVG previews
│  └─ *.md               PRD, design, API, API security, results, demo script
├─ policy.yaml           Tunable detection, phishing, and API security policy
├─ pyproject.toml        Python 3.12–3.13 dependencies
├─ CHECKPOINTS.md        Walkthroughs and checkpoint notes
└─ README.md
```

Runtime artifacts are git-ignored under `.data/`: `cert-v2.sqlite`, `context.sqlite`, `v2-results.json`, `exports.log`, and `api-sec.sqlite`.

---

## Quick Start

### Prerequisites

- Python **3.12** (`>=3.12,<3.14`) and [uv](https://docs.astral.sh/uv/)
- CERT r4.2 archives placed together, for example in `~/Downloads/ThreatSeal-CERT`:
  - [`r4.2.tar.bz2`](https://ndownloader.figshare.com/files/24856766)
  - [`answers.tar.bz2`](https://ndownloader.figshare.com/files/24857828)
  - [CMU CERT release and license](https://doi.org/10.1184/R1/12841247.v1)

```sh
uv sync --locked --python 3.12

CERT_DIR="$HOME/Downloads/ThreatSeal-CERT"
tar -xjf "$CERT_DIR/r4.2.tar.bz2" -C "$CERT_DIR"

# One-time offline pipeline (run with the server stopped)
uv run python -m backend.importer "$CERT_DIR/r4.2"
uv run python -m backend.context "$CERT_DIR/r4.2"
uv run python -m backend.features
uv run python -m backend.scoring
uv run python -m backend.benchmark "$CERT_DIR/answers.tar.bz2"

# Start the local desk
uv run uvicorn backend.main:app --host 127.0.0.1 --port 8080
```

Open:

- Desk: <http://127.0.0.1:8080>
- Email threats: <http://127.0.0.1:8080/?view=email>
- API security: <http://127.0.0.1:8080/?view=api>
- API docs: <http://127.0.0.1:8080/docs>
- Export verification: <http://127.0.0.1:8080/v1/exports/verify>

The API security view can run without a CERT snapshot using its built-in fallback directory and simulation scenarios.

Optional maintenance:

```sh
# Add LDAP display names to an existing snapshot (validates source hashes)
uv run python -m backend.presentation "$CERT_DIR/r4.2"

# Add the supporting index to an existing snapshot (optional for demo)
sqlite3 .data/cert-v2.sqlite 'create index if not exists idx_events_source_actor on events(source, actor, ts);'
```

---

## Using the Desk

1. **Start from the queue** — search by name or account ID; accounts are ranked by peak self-baseline score.
2. **Pick a day** — open the peak day or any recorded activity day with the date picker.
3. **Read the evidence** — reasons use plain-English titles and summaries with resolved employee names. Selecting a reason highlights its supporting source records; each record carries a `Ref:` source ID.
4. **Show all activity** — add surrounding workstation, device, email, file, and web context.
5. **Use range view** — inspect up to 60 inclusive days of an account's activity.
6. **Export a case** — download deterministic JSON and save the displayed SHA-256 separately.

Case detail also shows linked email and API security alerts. API alert links open the matching case and fall back to the account's peak day when the alert date is outside the snapshot.

Verify exported files and the log chain:

```sh
uv run python -m backend.exports --expected-head YOUR_SAVED_LATEST_SHA256 path/to/first.json path/to/second.json
```

### Email threats

1. Open <http://127.0.0.1:8080/?view=email>.
2. Select a message from the queue to inspect its evidence, **or** choose **Live email check** to open the paste-and-analyze form.
3. The queue detail and live check are separate views with independent selection states, so analyzing a message does not replace the queue selection.
4. Filter by source or type (suspicious vs impersonation). Details use plain-English reason cards, header metadata chips (SPF/DKIM/DMARC are unverified header claims), and a short body preview.
5. Try loaders: **IT Support spoof**, **CEO fraud**, **Lookalike + SPF fail**, **Credential reset**, **Benign newsletter** — or POST to `/v1/email/analyze`.

```json
{
  "from_addr": "staff@dtaa.com",
  "subject": "Routine check",
  "body": "Meeting notes.",
  "auth_results": {"spf": "pass", "dkim": "pass"},
  "attachments": ["notes.pdf"]
}
```

### API security

- Open <http://127.0.0.1:8080/?view=api> or select the **API security** tab. Deep link to a simulation for an employee with `/?view=api&sim_actor=JLM0364`.
- Filter alerts by verdict or query; inspect reasons, matched files, and raw HTTP. Use **Cut access (Quarantine)** / **Release quarantine** from alert detail.
- **Simulate traffic** runs a built-in scenario or the per-user live IDOR stream (5 normal requests followed by an unauthorized cross-owner request, with an alert toast and **Stop** control). **Clear simulated** removes synthetic records only.
- **Check HTTP / hash** analyzes raw HTTP text, hashes a local file in the browser, or checks a SHA-256 digest or content against the sensitive-file registry.

---

## API Overview

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/v1/summary` | Dataset, counts, coverage, policy version, dates, metrics |
| GET | `/v1/cases` | Ranked campaign summaries (`q`, `stage`, `limit`) |
| GET | `/v1/cases/{actor}` | Timeline, narrative, LDAP, linked email/API alerts |
| GET | `/v1/actors/{actor}/series` | Daily features with own/peer bands (`from`, `to`) |
| GET | `/v1/graph/{actor}` | Evidence graph for reasons in a window |
| GET | `/v1/investigate/{actor}?day=` | Findings and source events for a day |
| GET | `/v1/investigate/{actor}/events` | Inclusive event range (`from`, `to`, ≤60 days) |
| GET | `/v1/investigate/{actor}/export?day=` | Checksummed case download |
| GET | `/v1/suspects` | Compatibility queue for the static frontend |
| GET | `/v1/exports/verify` | Verify export chain (`expected_head` optional) |
| POST | `/v1/exports/verify-file` | Verify an exported file against the chain |
| GET | `/v1/email/flags` | Email queue (`q`, `source`, `category`, `min_score`, `limit`, `dedupe`) |
| GET | `/v1/email/{email_id}` | Full email flag inspection |
| GET | `/v1/email/sender/{address}` | Sender/account profile and lookalikes |
| POST | `/v1/email/analyze` | Analyze raw or structured email |
| GET | `/v1/email/samples` | Synthetic regression fixtures |
| GET | `/v1/api-sec/summary` | API security totals, verdicts, categories, hashes, quarantined count, scenario count |
| GET | `/v1/api-sec/alerts` | Filter API alerts (`q`, `verdict`, `category`, `actor`, `limit`) |
| GET | `/v1/api-sec/alerts/{alert_id}` | Full API alert with reasons, raw HTTP, and matched file |
| POST | `/v1/api-sec/analyze` | Analyze raw HTTP or structured event (optional persist) |
| POST | `/v1/api-sec/ingest` | Analyze and record 1–200 API events |
| GET | `/v1/api-sec/scenarios` | List six built-in simulation scenarios |
| POST | `/v1/api-sec/generate` | Generate and analyze a built-in scenario |
| DELETE | `/v1/api-sec/simulated` | Delete simulated events and alerts |
| GET | `/v1/api-sec/hashes` | List registered sensitive-file hashes |
| POST | `/v1/api-sec/hashes` | Register a sensitive-file SHA-256 entry |
| POST | `/v1/api-sec/hashes/check` | Check a digest or text against the registry |
| GET | `/v1/api-sec/quarantine` | List quarantined actors |
| POST | `/v1/api-sec/quarantine/{actor}` | Quarantine an actor |
| DELETE | `/v1/api-sec/quarantine/{actor}` | Release an actor from quarantine |
| POST | `/v1/authorize` | Pre-flight allow/deny decision for host apps (alias: `/v1/api-sec/authorize`) |

Case timeline and investigation reasons include `plain_title` and `plain_summary` alongside the original `title` and `explanation` fields. `/v1/email/*` is mounted when `phishing.enabled` is true; `/v1/api-sec/*` and `/v1/authorize` are mounted when `api_sec.enabled` is true. See [docs/API.md](docs/API.md) and [docs/API_SEC.md](docs/API_SEC.md) for payloads and error semantics.

---

## Detection Approach

### Leak detection (CP1)

- **24 daily features** covering after-hours activity, USB, file copies, external mail, browsing, unfamiliar workstations, watchlists, executables/archives, and credential-misuse sequences.
- **Causal baselines:** prior 60-day median and scaled MAD per account and role; no future data crosses backward.
- **Cold starts:** role reference bands when personal history is below the minimum.
- **Plain-English presentation:** server-side mapping translates signal keys into reviewer-friendly titles and summaries, resolves account IDs to employee names when known, and keeps raw fields unchanged for auditability.
- **Transparency:** each reason includes contribution, explanation, and `[source, id]` references; missing evidence and inferences are explicitly stated.

### Phishing detection (CP2)

![ThreatSeal phishing detection flow](docs/diagrams/phishing-detection-flow.png)

*Editable source: [docs/diagrams/phishing-detection-flow.drawio](docs/diagrams/phishing-detection-flow.drawio)*

- **CERT metadata signals:** cross-account session linking, off-hours first-seen external attachments, broad recipient lists, self-send external attachments, recipient lookalikes.
- **Auth claims are unverified:** CERT records use `not_present_in_source`; supplied SPF/DKIM/DMARC values are treated as claims.
- **Confirmed separation:** 12 synthetic malicious fixtures and 6 benign controls guard against regressions.

### API security detection

- **BOLA (OWASP API1:2023):** owner mismatch (`token_owner` vs `object_owner`), cross-tenant access, enumeration across distinct object IDs in a window, sequential ID probing, and repeated denials followed by success.
- **Device fingerprints:** new device for an actor, change within a session window, and shared fingerprint across different actors.
- **Sensitive files:** SHA-256 lookup against the registry, including renamed-file evasion.
- **Static HTTP checks:** sensitive paths, suspicious query patterns, scanner user agents, and unsafe HTTP methods.
- **Verdicts:** weighted reasons are summed into `raw_score`; the displayed score is capped at 100 with default thresholds 35 (medium) and 65 (high). Each reason includes a category, evidence, plain-English title/summary, and explanation.
- **Authorization decision:** `/v1/authorize` treats a high verdict or a BOLA/file-hash violation as a policy violation; `enforce` mode denies, `monitor` mode logs as `allow_monitored`, and an active quarantine always denies.

---

## Configuration

Everything tunable lives in `policy.yaml`:

- Internal/competitor/category domains and keywords
- Working hours, baseline window, minimum history, campaign window, clipping/floor
- Stage weights (S0–S4)
- Phishing policy: protected domains, brand keywords, VIP roles, free webmail, shorteners, risky extensions, lookalike distance, keyword lists, weights, verdict thresholds
- API security policy: `enabled`, `enforcement_mode` (`enforce` or `monitor`), enumeration/sequential/denial windows and thresholds, session/shared-device windows, verdict thresholds, signal weights, and the sensitive-file registry (defaults are used when keys are omitted from `policy.yaml`)

Restart the server after policy changes. Re-run offline features/scoring if CP1 scoring inputs change. Set `phishing.enabled: false` to gate `/v1/email/*`; set `api_sec.enabled: false` to gate `/v1/api-sec/*` and `/v1/authorize`.

---

## Testing

```sh
uv run python -m unittest discover -s tests
uv run ruff check backend tests
```

The suite covers imports and metadata, causal baselines, campaign scoring, case/ranking APIs, export chain integrity, custom dates/ranges, phishing parsing/scoring/fixtures, policy gating, dedupe, CERT linking, API security detectors/ingest/scenarios/hashes, and `POST /v1/authorize`, quarantine, and the `SentinelClient` SDK.

---

## Benchmark Snapshot

Held-out test period: 6 Feb – 17 May 2011 (13 active scenario accounts). CERT r4.2 is synthetic and deliberately enriched, so these figures do not estimate deployment prevalence.

| Method | Day ROC-AUC | Account P@10 | Scenario 1 / 2 / 3 recall at 20 |
| --- | ---: | ---: | --- |
| Original three rules | 0.525 | 0% | 0% / 0% / 0% |
| **Self baseline** | **0.913** | **60%** | **75% / 50% / 100%** |
| Campaign + model (selected hybrid) | 0.812 | 20% | 25% / 12.5% / 0% |

- App ranking uses `peak_self_baseline`; campaign stages organize evidence.
- A fresh holdout is needed to validate the ranking choice.
- Reproduce with `uv run python -m backend.benchmark "$CERT_DIR/answers.tar.bz2"`.
- Full tables and false-positive review: [docs/RESULTS.md](docs/RESULTS.md).

---

## Security & Limitations

- **Local and unauthenticated:** keep the server on loopback. Anyone who can reach the port can read/write alerts and call `/v1/authorize`.
- **CERT snapshots stay read-only:** imports and serving never modify CERT source data; runtime writes go only to `exports.log` and the isolated `api-sec.sqlite`.
- **Static analysis only:** no DNS lookups, no link fetching, no attachment execution.
- **Minimized CERT persistence:** message bodies, full URL queries, raw logs, and credentials are excluded from shared CERT artifacts. API security events (including optional raw HTTP) are stored in the isolated API security database when recorded.
- **Human review required:** stages and scores prioritize review; they do not establish who used an account or why.
- **Authorization depends on the caller:** `/v1/authorize` is a pre-flight decision, not an inline proxy or gateway. Quarantine and `enforce` mode only stop requests that the host app routes through the endpoint/SDK; `monitor` mode logs without blocking, and `fail_open` deliberately allows on connection failure.
- **Not a custody guarantee:** save the latest export digest separately to detect chain truncation or replacement.
- **Dataset:** CERT r4.2 must be downloaded separately; review its license before sharing derived artifacts.

---

## Documentation

| Document | Contents |
| --- | --- |
| [docs/PRD.md](docs/PRD.md) | Product requirements and acceptance criteria |
| [docs/DESIGN.md](docs/DESIGN.md) | Data model, ranking, stages, exports, phishing integrity |
| [docs/API.md](docs/API.md) | Full API contract, examples, error behavior |
| [docs/API_SEC.md](docs/API_SEC.md) | API security endpoints, scenarios, hashes, authorization sidecar, and SDK |
| [docs/RESULTS.md](docs/RESULTS.md) | Benchmark tables, ablations, false positives |
| [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) | Demo notes |
| [CHECKPOINTS.md](CHECKPOINTS.md) | Checkpoint walkthroughs and revisions |
| [docs/diagrams/](docs/diagrams) | Editable draw.io diagrams with PNG/SVG previews |
