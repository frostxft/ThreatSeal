# ThreatSeal

**A local, offline investigation desk for reviewing possible data leaks and suspicious email.**

ThreatSeal turns the CMU CERT r4.2 synthetic insider-threat dataset into a ranked review queue, links every finding back to its exact source records, and supports checksummed case exports. Everything runs on `127.0.0.1` with no external network calls.

[Product requirements](docs/PRD.md) · [Design](docs/DESIGN.md) · [API contract](docs/API.md) · [Benchmark results](docs/RESULTS.md) · [Checkpoints](CHECKPOINTS.md)

> **Diagrams:** all diagrams are native draw.io files in [`docs/diagrams/`](docs/diagrams) (`.drawio` sources + `.png` previews in the README, with `.svg` vector exports also included). Open the `.drawio` files in draw.io / diagrams.net or the VS Code draw.io extension to edit them.

---

## Table of Contents

- [Highlights](#highlights)
- [System Architecture](#system-architecture)
- [Data Pipeline](#data-pipeline)
- [Investigation Workflow](#investigation-workflow)
- [Campaign Stages](#campaign-stages)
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
| **Policy-driven** | Behavior is configured in `policy.yaml` and validated with Pydantic. |
| **Zero build frontend** | Vanilla HTML, CSS, and ES modules served directly by FastAPI. |

---

## System Architecture

![ThreatSeal system architecture](docs/diagrams/system-architecture.png)

*Editable source: [docs/diagrams/system-architecture.drawio](docs/diagrams/system-architecture.drawio)*

**Design principles**

- **Offline compute, read-only serving.** Expensive feature extraction, scoring, and benchmarking run once; the API reads precomputed snapshots only.
- **Single process, minimal dependencies.** FastAPI + SQLite + NumPy/scikit-learn; no external services.
- **Evidence over verdicts.** Every score maps to source references and explanations for human review.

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
│  └─ phishing/          Email parser, lookalikes, scoring, router, samples
├─ frontend/             Static single-page desk (HTML/CSS/ES modules)
├─ tests/                unittest suite
├─ docs/
│  ├─ diagrams/          Editable .drawio diagrams + PNG/SVG previews
│  └─ *.md               PRD, design, API, results, demo script
├─ policy.yaml           Tunable detection and phishing rules
├─ pyproject.toml        Python 3.12–3.13 dependencies
├─ CHECKPOINTS.md        Walkthroughs and checkpoint notes
└─ README.md
```

Runtime artifacts are git-ignored under `.data/`: `cert-v2.sqlite`, `context.sqlite`, `v2-results.json`, and `exports.log`.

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
- API docs: <http://127.0.0.1:8080/docs>
- Export verification: <http://127.0.0.1:8080/v1/exports/verify>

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

Verify exported files and the log chain:

```sh
uv run python -m backend.exports --expected-head YOUR_SAVED_LATEST_SHA256 path/to/first.json path/to/second.json
```

### Email threats

1. Open <http://127.0.0.1:8080/?view=email>.
2. Select a message from the queue to inspect its evidence, **or** choose **Live email check** to open the paste-and-analyze form.
3. The queue detail and live check are separate views with independent selection states, so analyzing a message does not replace the queue selection.
4. Try loaders: **CEO fraud**, **Lookalike + SPF fail**, **Benign newsletter** — or POST to `/v1/email/analyze`.

```json
{
  "from_addr": "staff@dtaa.com",
  "subject": "Routine check",
  "body": "Meeting notes.",
  "auth_results": {"spf": "pass", "dkim": "pass"},
  "attachments": ["notes.pdf"]
}
```

---

## API Overview

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/v1/summary` | Dataset, counts, coverage, policy version, dates, metrics |
| GET | `/v1/cases` | Ranked campaign summaries (`q`, `stage`, `limit`) |
| GET | `/v1/cases/{actor}` | Timeline, narrative, LDAP, email alerts |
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

Case timeline and investigation reasons include `plain_title` and `plain_summary` alongside the original `title` and `explanation` fields. See [docs/API.md](docs/API.md) for payloads and error semantics.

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

---

## Configuration

Everything tunable lives in `policy.yaml`:

- Internal/competitor/category domains and keywords
- Working hours, baseline window, minimum history, campaign window, clipping/floor
- Stage weights (S0–S4)
- Phishing policy: protected domains, brand keywords, VIP roles, free webmail, shorteners, risky extensions, lookalike distance, keyword lists, weights, verdict thresholds

Restart the server after policy changes. Re-run offline features/scoring if CP1 scoring inputs change. Set `phishing.enabled: false` to gate the `/v1/email/*` routes.

---

## Testing

```sh
uv run python -m unittest discover -s tests
uv run ruff check backend tests
```

The suite covers imports and metadata, causal baselines, campaign scoring, case/ranking APIs, export chain integrity, custom dates/ranges, phishing parsing/scoring/fixtures, policy gating, dedupe, and CERT linking.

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

- **Local and unauthenticated:** keep the server on loopback.
- **Read-only with respect to sources:** no DNS lookups, no link fetching, no attachment execution.
- **Minimized persistence:** message bodies, full URL queries, raw logs, and credentials are excluded from shared artifacts.
- **Human review required:** stages and scores prioritize review; they do not establish who used an account or why.
- **Not a custody guarantee:** save the latest export digest separately to detect chain truncation or replacement.
- **Dataset:** CERT r4.2 must be downloaded separately; review its license before sharing derived artifacts.

---

## Documentation

| Document | Contents |
| --- | --- |
| [docs/PRD.md](docs/PRD.md) | Product requirements and acceptance criteria |
| [docs/DESIGN.md](docs/DESIGN.md) | Data model, ranking, stages, exports, phishing integrity |
| [docs/API.md](docs/API.md) | Full API contract, examples, error behavior |
| [docs/RESULTS.md](docs/RESULTS.md) | Benchmark tables, ablations, false positives |
| [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) | Demo notes |
| [CHECKPOINTS.md](CHECKPOINTS.md) | Checkpoint walkthroughs and revisions |
| [docs/diagrams/](docs/diagrams) | Editable draw.io diagrams with PNG/SVG previews |
