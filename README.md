# ThreatSeal

An offline investigation desk for tracing suspected insider data leaks, inspecting suspicious email, and reviewing API security alerts. Built for **EXCEPTIONS 2026 · Path 01 · Corporate Espionage**.

![ThreatSeal landing page with links to Cases, Email threats, API security, and Audit chain](docs/threatseal-home.png)

[Run locally](#quick-start) · [Security model](#security-model) · [Benchmark results](#benchmark) · [Checkpoint walkthroughs](CHECKPOINTS.md)

| Workspace | What you can do |
| --- | --- |
| **Cases** | Search by employee name or account ID. Review the campaign timeline, compare activity against its historical baseline, and follow findings to the original event IDs. |
| **Email threats** | Review CERT metadata and clearly marked synthetic samples, or paste a raw email to check sender, header, link, and attachment signals. |
| **API security** | Review authorization and anomaly alerts, inspect request metadata, and check SHA-256 fingerprints against a sensitive-file registry. |
| **Audit chain** | Download a case, save its checksum, check the chain against a saved head, and verify a previously exported file. |

The dashboard uses vanilla HTML, CSS, and JavaScript served by FastAPI. SQLite holds the evidence and operational state. NumPy and scikit-learn run the offline scoring and evaluation. The design is based on Krishna's [investigation desk redesign](https://github.com/frostxft/ThreatSeal/commit/937cf30).

## Quick start

Use Python 3.12 and [uv](https://docs.astral.sh/uv/) on macOS or Linux. With an existing snapshot, start here:

```sh
uv sync --locked --python 3.12
uv run --locked uvicorn backend.main:app --host 127.0.0.1 --port 8080
```

Open [ThreatSeal](http://127.0.0.1:8080/). [Email threats](http://127.0.0.1:8080/?view=email) and [API security](http://127.0.0.1:8080/?view=api) support built-in demo data without a CERT snapshot. Use the dataset preparation below for the ranked case queue and CERT email records. [Interactive API docs](http://127.0.0.1:8080/docs)

### Prepare the CERT snapshot

Download [r4.2.tar.bz2](https://ndownloader.figshare.com/files/24856766) and [answers.tar.bz2](https://ndownloader.figshare.com/files/24857828) into the same directory. The importer uses the answer archive to select the evaluation cohort. Features come from the activity records and LDAP; the benchmark uses the answers to evaluate exact labeled events. [Dataset release and license](https://doi.org/10.1184/R1/12841247.v1)

With the server stopped, run:

```sh
CERT_DIR="$HOME/Downloads/ThreatSeal-CERT"
tar -xjf "$CERT_DIR/r4.2.tar.bz2" -C "$CERT_DIR"

uv run --locked python -m backend.importer "$CERT_DIR/r4.2"
uv run --locked python -m backend.context "$CERT_DIR/r4.2"
uv run --locked python -m backend.features
uv run --locked python -m backend.scoring

# Optional. Reproduce the benchmark and generate the dashboard metrics snapshot.
uv run --locked python -m backend.benchmark "$CERT_DIR/answers.tar.bz2"
```

The pipeline builds `.data/cert-v2.sqlite` and `.data/context.sqlite`. The optional benchmark writes `.data/v2-results.json`. The API security store and export log also live under `.data/`, which Git ignores.

## Walk through an investigation

1. Open [Rebecca Kelsie Daugherty's July 13 case](http://127.0.0.1:8080/?actor=RKD0604&day=2010-07-13) and read the campaign timeline.
2. Select a flagged signal to find its supporting events. Compare timestamps, workstation, and the employee's usual activity. Use the custom date or an inclusive range of up to 60 days to look for surrounding activity.
3. Export the case and save the SHA-256 receipt separately. Open **Audit chain** and verify the downloaded JSON. Supply a previously saved latest digest to check that the log still ends at the expected export.

The five stages help analysts organize evidence: **S0** precursor, **S1** preparation and access, **S2** collection, **S3** possible transfer, and **S4** possible account misuse. A visit to a watchlisted domain establishes a visit. A session attributed to an account establishes what the log recorded. Both require corroboration before attributing a leak to a person. [Verified demo walkthroughs](CHECKPOINTS.md)

## Security model

ThreatSeal runs as a **loopback-only analyst desk** with a local trust boundary. The launch command binds it to `127.0.0.1`. The desk and its administrative routes have no built-in login or TLS, and other processes on the same machine may reach them. Keep this demo on a trusted machine. A shared deployment requires authenticated access, authorization for administrative actions, encrypted transport, and separate protection for the evidence store.

| Control | Scope and limits |
| --- | --- |
| **Read-only CERT snapshots** | SQLite opens the ranked and context snapshots in read-only mode when serving requests. API alerts, hash registrations, quarantine, and export receipts use separate writable state. |
| **Offline email inspection** | The parser examines supplied data without following links, opening attachments, or sending messages. The UI renders URLs and body previews as text. SPF, DKIM, and DMARC are unverified header claims when supplied. CERT lacks those headers. Analysis requests have a size limit. |
| **API authorization sidecar** | The host calls `POST /v1/authorize` with authenticated identity and object ownership or tenant context resolved by the host. The shipped `enforce` policy can deny flagged requests, and quarantined accounts are denied in both policy modes. Protection applies where the host calls the sidecar and enforces the returned `allowed` value. The SDK fails closed by default when the service is unreachable. |
| **Sensitive-file fingerprints** | SHA-256 matches identify exact registered content even when a file is renamed. Changes to the bytes, including re-encoding, produce a different digest. The browser hashes selected files locally. |
| **Verifiable case exports** | An exclusive file lock protects chain append. `X-Checksum-SHA256` covers the downloaded bytes. `X-Prev-Checksum-SHA256` and the JSON predecessor point to the previous export. A separately retained head helps detect truncation or replacement. The log provides integrity checks and carries no digital signatures. |
| **Data minimization** | CERT snapshots retain investigation metadata and derived tags. API telemetry can retain request details when recording is enabled, so use synthetic or redacted input and keep local data and case downloads private. |

The host application owns authentication and object-level authorization. ThreatSeal can check policy against the context it receives. Integration code should derive that context from the authenticated session and trusted application data. [OWASP API1:2023](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) · [Sidecar client](backend/sentinel_sdk.py) · [Example host](examples/host_app_demo.py)

For command-line custody checks, replace the placeholder with the last digest you saved:

```sh
uv run --locked python -m backend.exports \
  --expected-head YOUR_SAVED_LATEST_SHA256 path/to/export.json
```

## Benchmark

The scored snapshot contains **300 complete synthetic account histories** and **9,396,169 activity events**. Each day uses prior history to compute its baseline. The application ranks accounts by peak self-baseline deviation, then uses the campaign view to organize evidence. Isolation Forest supplies a separate anomaly percentile.

| Held-out method | Day ROC-AUC | Account precision@10 | Scenario recall@20 (1 / 2 / 3) |
| --- | ---: | ---: | --- |
| Original three rules | 0.525 | 0% | 0% / 0% / 0% |
| Self baseline | **0.913** | **60%** | **75% / 50% / 100%** |
| Selected campaign + model blend | 0.812 | 20% | 25% / 12.5% / 0% |

The held-out period was February 6 to May 17, 2011. The cohort deliberately overrepresents scenario accounts. The team chose the final ranking method after seeing the benchmark readout, so a fresh holdout is needed to validate that product choice. The figures report CP1 performance on synthetic CERT data. Email and API security use separate regression fixtures. [Evaluation and false-positive review](docs/RESULTS.md)

## API and verification

| Area | Entry points |
| --- | --- |
| Investigation | `GET /v1/summary`, `/v1/cases`, `/v1/investigate/{actor}`, `/v1/graph/{actor}`, `/v1/actors/{actor}/series` |
| Evidence custody | `GET /v1/investigate/{actor}/export`, `GET /v1/exports/verify`, `POST /v1/exports/verify-file` |
| Email | `GET /v1/email/flags`, `GET /v1/email/samples`, `POST /v1/email/analyze` |
| API security | `GET /v1/api-sec/summary`, `GET /v1/api-sec/alerts`, `POST /v1/authorize`, `GET /v1/api-sec/quarantine` |

Detection policy lives in [policy.yaml](policy.yaml). Restart after edits. Rebuild the relevant features and scores if you change baseline or scoring inputs.

```sh
uv run --locked python -m unittest discover -s tests
uv run --locked ruff check backend tests examples
for file in frontend/*.js; do node --check "$file" || exit; done
```

[Product requirements](docs/PRD.md) · [System design](docs/DESIGN.md) · [Investigation and email API](docs/API.md) · [API security contracts](docs/API_SEC.md)
