# ThreatSeal | Checkpoint 1 product requirements

**Who leaked the data?** An investigator reviewing corporate activity needs to find possible outbound leaks, identify the account involved and explain what the records actually establish. The person operating that account may be unknown.

## Demo and acceptance

Starting with an empty local installation, the presenter imports a documented data slice and opens the dashboard offline. Within two minutes of opening it, a reviewer should be able to answer these questions without using a terminal.

| Question | Acceptance condition |
| --- | --- |
| What was reviewed? | Show source, date range, accounts, accepted events and rejected rows. Distinguish test fixtures from CERT. |
| Where should I start? | Rank accounts by their highest scoring day. Show date, points, strongest reason and number of distinct signals. Resolve ties consistently. |
| What happened? | Selecting a lead opens its ordered records, including relevant activity across midnight. Show account, time, workstation, destination or file where available, and source record IDs. |
| Why was it flagged? | Each reason links to the supporting rows and explains the threshold. Mark inferences and missing evidence. A website visit alone cannot establish an upload. |
| Can someone else check it? | Download a case containing the selected account, period, evidence, reasons, source references, scoring version and checksum. Verify it independently and detect a changed file. |

## Required behavior

- Support a documented CERT r4.2 subset. Prioritize outbound attachment metadata and removable media activity. Include logon and web context when available. Show which inputs were absent.
- Preserve original timestamps and provenance. Reimporting identical records must leave counts and rankings unchanged. Report malformed input without displaying raw message content.
- Let reviewers search an account, inspect a lower ranked case and return to the queue without losing their place. Provide keyboard access, readable labels, and distinct loading, empty, no matches and error states.
- Keep the app local and read only with respect to source systems. Exclude message bodies, credentials, full URL queries, raw logs and local databases from shared artifacts.

## How we judge the result

Run one positive and one benign control per supported signal. Include a large internal email, an external email without attachments, a disconnected device, unrelated activity on another PC and an ordinary web visit. Check that repeated imports and shuffled rows give identical results. Demonstrate a case against its source rows, then show where the evidence stops.

For a labeled run report accounts, days, positives, coverage and top five precision and recall alongside the selected cohort and date boundaries. A deliberately enriched demo cannot estimate deployment prevalence. Publish no metric without a run.

## Delivery

1. Agree on scope and design.
2. Identify leads from imported records and show the queue with a basic timeline.
3. Investigate individual findings, export and verify cases, and record the reproducible demo in CHECKPOINTS.md.

Each increment requires individual commit approval. The checkpoint calls for a working GitHub version. Confirm publication scope before pushing. Later memos determine any new functionality. Automated enforcement, employee verdicts, live interception, production deployment and cryptographic custody guarantees are outside this checkpoint.

## Judging domains

Demonstrate cybersecurity through evidence review, networks through destination and workstation correlation, data science through a chronological ranking benchmark, and deep learning through a small autoencoder comparison. Show the model result separately even if rules win. Use the official synthetic CERT release for the demo. Handcrafted examples belong in tests only.
