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
uv run uvicorn backend.main:app --host 127.0.0.1 --port 8080
```

Reopen [the desk](http://127.0.0.1:8080) with just the last command after the first import. [Interactive API docs](http://127.0.0.1:8080/docs) describe the local routes. The app has no user authentication. Keep it on loopback.

## Review a finding

1. Search an account ID or start with the highest ranked day. The date chooser lists other days with signals.
2. Check the points and supporting records. An external attachment adds 45, a removable media copy within ten minutes of a USB connection on the same PC adds 40, and both channels within an hour add 15. Recurring events add evidence without repeating the points. Points are a priority score, not a probability.
3. Inspect the destination domain, times and workstation. A matching time does not establish that the same document left by both channels. Web history provides context only.
4. Choose **Export case**. Save the displayed checksum separately. Run `shasum -a 256 path/to/case.json` and compare the full value. This checks for changes since export. It cannot authenticate the original logs.

## Reproduce the comparison

```sh
uv run python -m unittest discover -s tests
uv run ruff check backend tests
uv run python -m backend.benchmark "$CERT_DIR/answers.tar.bz2"
```

The importer orders account IDs by SHA-256 of the seed `cp1` followed by the ID. It selects the first ten scenario accounts and ninety background accounts separately and keeps their complete histories. Labels determine cohort membership and evaluation only. Test fixtures never populate the demo.

The dashboard uses explainable rules. The separate benchmark compares rules, Isolation Forest, a neural autoencoder and two blends over a chronological 60/20/20 split. A hit means a top-five account had a labeled interval overlapping the period. This measures account retrieval, not exact event attribution. The small enriched cohort cannot estimate performance in a real organization.

## Frontend handoff

Edit frontend/index.html, style.css and app.js directly. No Node build is required. The read API lives in backend/main.py. The client groups evidence by source and record ID. Keep that pair together when replacing the timeline.
