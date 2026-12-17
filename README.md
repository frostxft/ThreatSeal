# ThreatSeal

A local investigation desk for possible corporate data leaks. Start with the account queue, choose a day, and select a signal to see the exact records behind it. **Show all activity** adds surrounding workstation, device, email, file and web metadata. The records identify an account. Human review is needed to establish who used it and why.

[Product requirements](docs/PRD.md) · [Design and tradeoffs](docs/DESIGN.md) · [Checkpoint results](CHECKPOINTS.md)

## Run locally

Use Python 3.12 and uv. Download [CMU's synthetic CERT release](https://doi.org/10.1184/R1/12841247.v1) outside this repository. Place [r4.2.tar.bz2](https://ndownloader.figshare.com/files/24856766) and [answers.tar.bz2](https://ndownloader.figshare.com/files/24857828) together. Allow space for the 4.82 GB archive, expanded CSVs and SQLite snapshot. Review the included license before sharing any source data.

From the repository root, adjust CERT_DIR for your machine. Run extraction and import once, with the server stopped.

```sh
uv sync --locked --python 3.12
CERT_DIR="$HOME/Downloads/ThreatSeal-CERT"
tar -xjf "$CERT_DIR/r4.2.tar.bz2" -C "$CERT_DIR"
uv run python -m backend.importer "$CERT_DIR/r4.2"
uv run python -m backend.context "$CERT_DIR/r4.2"
uv run python -m backend.features
uv run python -m backend.scoring
uv run python -m backend.benchmark "$CERT_DIR/answers.tar.bz2"
uv run uvicorn backend.main:app --host 127.0.0.1 --port 8080
```

The importer writes .data/cert-v2.sqlite. The context command writes .data/context.sqlite for records linked to other accounts. For an existing v2 snapshot, run the following command to add LDAP names. It validates the LDAP source hashes before updating the database.

```sh
uv run python -m backend.presentation "$CERT_DIR/r4.2"
```

Reopen [the desk](http://127.0.0.1:8080) after import with `uv run uvicorn backend.main:app --host 127.0.0.1 --port 8080`. [Interactive API docs](http://127.0.0.1:8080/docs) describe the local routes. The app has no user authentication. Keep it on loopback.

## Review a finding

1. Search by name or account ID. Pick a day and select a reason to highlight the underlying evidence.
2. Read the event summaries, then compare the timestamps, account and workstation. Show all activity adds surrounding rows.
3. Export a case. Save the latest digest separately. Each export contains the previous digest, and the local chain lives in ignored .data/exports.log.

```sh
uv run python -m backend.exports --expected-head YOUR_SAVED_LATEST_SHA256 path/to/first.json path/to/second.json
```

The verifier checks the saved file bytes and log links. Supplying the separately saved latest digest also detects log truncation or replacement.

## Reproduce the comparison

```sh
uv run python -m unittest discover -s tests
uv run ruff check backend tests
uv run python -m backend.benchmark "$CERT_DIR/answers.tar.bz2"
```

The cohort contains all 70 scenario accounts and 230 background accounts in seeded hash order. Full histories feed the causal baselines. Answers determine cohort membership and evaluation. The strongest daily self-baseline score ranks accounts, and campaign stages organize evidence. See the [benchmark](docs/RESULTS.md) and [API contract](docs/API.md).

## Frontend handoff

Edit frontend/index.html, style.css and app.js directly. No Node build is required. The read API lives in backend/main.py. The client groups evidence by source and record ID. Keep that pair together when replacing the timeline.


## Phishing and export verification

Open [Email threats](http://127.0.0.1:8080/?view=email) for the local CERT queue and an opt-in synthetic demo. Send raw email or structured JSON to `POST /v1/email/analyze` for an offline check. Open [export verification](http://127.0.0.1:8080/v1/exports/verify) to inspect the local chain. The optional expected_head parameter compares with a checksum saved separately.

New snapshot imports create an index on (source, actor, ts). To add it to an existing snapshot, run the following with the server stopped. This takes extra disk space and can be skipped for the demo.

```sh
sqlite3 .data/cert-v2.sqlite 'create index if not exists idx_events_source_actor on events(source, actor, ts);'
```
