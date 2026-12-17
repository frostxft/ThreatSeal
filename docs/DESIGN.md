# ThreatSeal | Technical design for Checkpoint 1

## Decisions

Use a local Python process with two entry points. A batch importer prepares a reproducible snapshot. A FastAPI server on loopback serves that snapshot and a static frontend. A reviewer can restart the server without retraining or reloading CSVs.

| Proposed technology | Decision and reason |
| --- | --- |
| FastAPI, Pydantic v2, Uvicorn | Keep. Typed JSON and generated OpenAPI give the frontend owner a stable contract. [StaticFiles](https://fastapi.tiangolo.com/tutorial/static-files/) serves the first UI without a second runtime. |
| SQLite and DuckDB | Start with SQLite and indexed queries. Build a new database offline and publish after validation with the server stopped. [WAL](https://www.sqlite.org/wal.html) supports concurrent readers but still serializes writers. No concurrent import is required. Add DuckDB only if profiling identifies an analytical bottleneck. |
| Next.js or Streamlit | Start with HTML, CSS and browser modules in frontend/. Keep requests in api.js and styles in variables. A replacement client can reuse the same endpoints. |
| Isolation Forest, autoencoder and calibration | Compare both models with the rules on CPU. Use scikit-learn for both to keep installation small. No fixed 60/40 blend or false positive guarantee without validation. |
| NetworkX and causal graphs | Start with ordered evidence and explicit shared attributes. A shared PC or timestamp does not establish causality. Add graph traversal only for multi-hop queries. |
| SDK, streaming, blocking, signatures and threshold vault | Defer. Historical logs cannot validate live containment. A detached digest is enough for the file comparison demo. |

## Data flow

1. Download [CMU CERT synthetic data](https://www.sei.cmu.edu/library/insider-threat-test-dataset/) from the [release](https://doi.org/10.1184/R1/12841247.v1) outside Git. Compare the archive to the publisher's MD5 for download errors. Record release, input hashes, selection seed, account IDs, parser version and counts in a local manifest.
2. Read release notes and headers before mapping fields. Stream selected CSV members and retain all days for 100 accounts. Fix the cohort before scoring. For the enriched demo include scenario accounts and comparable background accounts. Keep answers outside the detector. Use scenario identities from the answer index, since individual answer files can also mention other accounts.
3. Normalize logon, device, file, email and HTTP metadata. Use monthly directory data for role context where available. Preserve source wall time without inventing a timezone. Parse destination hostnames and recipient domains, discard bodies and URL paths. Reject missing IDs, actors and invalid timestamps with per-source counts. Stop on unknown required headers or conflicting duplicate IDs.
4. Store events keyed by (release, source, record_id) with actor, timestamp, workstation, action, resource and typed metadata. Index (actor, timestamp, source, record_id). Store findings by account, day and rule with points and ordered event references. Keep daily model scores separate. Publish only after checking every reference and reconciling input counts.
5. Sort chronologically before correlating. Keep sequences across day boundaries and assign the finding to the last event's day. Break display ties by source and ID. Never infer sequence order from a display tie.

## Initial ranking policy

These weights are testable starting assumptions. Store thresholds, internal domains and a version in one validated policy file. Count each rule once per account day, retain all matching evidence and cap the sum at 100.

| Points | Evidence required | Interpretation |
| --- | --- | --- |
| 45 | Outbound mail with a positive attachment count and at least one recipient outside the configured organization | Possible external sharing. Match exact domains or dot-delimited subdomains. Include cc and bcc. |
| 40 | Device connect followed by a documented removable file transfer on the same account and PC within ten minutes, before disconnect | Possible removable media transfer. If the release lacks transfer semantics, show context only. |
| 15 | Both preceding signals within an hour for the same account | Corroborating channels. No claim that the files match. |

Show logons and HTTP domains as context. Rank by peak daily points, then latest matching day, then account ID. Do not silently treat unavailable sources as observed inactivity. Show coverage beside the score.

## Model experiment

Split global calendar days 60/20/20 for training, validation and final evaluation. Compute daily counts of external attachments, distinct destinations, device connections, file events, PCs and after-hours events. Fit scaling only on training data. Omit unsupported columns across the run. Exclude identifiers, answers and future aggregates.

Compare rules with [Isolation Forest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html) using negated score_samples and a small multilayer reconstruction model (standardized input → 8 → 2 → 8 → original dimensions, mean squared reconstruction error). Fix seeds and record convergence. Convert errors to training percentiles. Test a blend of 80% rule points and 20% model percentile on a 0–100 scale. Choose on validation precision at five, breaking ties in favor of rules. Freeze before testing. If history is insufficient or fitting fails, show rules only and the reason.

Rank distinct accounts within each evaluation period. A positive requires a labeled scenario active in that period. Precision divides true positives retrieved by accounts returned, recall by eligible positives. Report denominators, mark zero denominators unavailable and inspect the highest ranked benign account. Report all variants, including losses.

## API and frontend handoff

- GET /v1/summary returns release, dates, coverage, account and row counts, rejects and policy version.
- GET /v1/suspects?q= returns ranked account summaries with actor, day, score, reasons and signal count. Search filters the existing ranking.
- GET /v1/investigate/{actor}?day=YYYY-MM-DD returns findings, linked events and surrounding context. Include earlier linked rows across midnight. Unknown accounts return 404, malformed dates return 422.
- GET /v1/investigate/{actor}/export?day=YYYY-MM-DD downloads deterministic UTF-8 JSON for the same case. Display SHA-256 over the exact bytes separately. Compare against a previously saved digest. Replacing both defeats this check.

Use a searchable list beside a detail pane. Selecting a reason highlights linked rows. Stack panes on narrow screens. Render source values as text. Keep the selected account and day in the URL for reproducible navigation. No external assets or network services at demo time.

## Release checks

Use temporary databases for parser, ordering, duplicate, missing-source and threshold tests. Exercise API responses and checksum verification against the same snapshot. Inspect desktop and narrow layouts, keyboard navigation and empty states. Run the labeled benchmark separately and record the actual timings, cohort and limitations in the checkpoint notes.
