# ThreatSeal

**EXCEPTIONS 2026 · Path 01 · Corporate Espionage**

ThreatSeal is a local investigation desk for suspected insider data leaks. Analysts can trace an email back to a workstation, compare activity with an employee’s history, and record who took custody of the case. The same evidence informs document access checks. A Python SDK lets a host application check requests before releasing data.

**[Run locally](#quick-start)** · [Explore the seven tabs](#key-features) · [Follow a case](#investigation-walkthrough) · [See the results](#benchmark) · [Integrate the SDK](#python-sdk) · [Review security boundaries](#security-model)

![ThreatSeal investigation desk landing page](docs/threatseal-home.png)

> **Research prototype.** The investigation dataset is synthetic. A high score prioritizes review. An account ID identifies the account recorded by the source. Determining who operated it requires corroboration.

## Overview

A six-recipient email leaves Francis Brian Armstrong’s account at 20:01. His workstation log shows another employee signed out 14 minutes earlier. The previous evening, that employee visited a monitoring-tool site and copied an executable to removable media.

**Who sent the email?** The email record alone cannot answer that question. ThreatSeal lets an analyst reconstruct the sequence, compare it with normal activity and inspect the exact records behind each finding. A connected application can also ask ThreatSeal for an access decision before returning a document.

| Investigation snapshot | Scope |
| --- | --- |
| **9,396,169 events** | Logon, removable device, file, email and web records |
| **1,000 directory profiles** | 300 complete histories selected for evaluation, 253 accounts with positive ranking scores |
| **93,026 scored account-days** | 966 days with labeled malicious activity across the full timeline |
| **6 of the top 10 accounts** | Labeled scenario accounts in the held-out self-baseline comparison |

## Key features

The desk has seven tabs. The separate **Audit chain** action checks evidence files. The **Vault & Audit** tab tracks document access and investigation custody.

| Workspace | What an analyst can do |
| --- | --- |
| **[Cases](http://127.0.0.1:8080/?desk=1)** | Search employees, compare daily activity with personal and role baselines, inspect up to 60 days at a time and expand the evidence graph. |
| **[Email threats](http://127.0.0.1:8080/?view=email)** | Open an exact email from a case, inspect sender identity and recipient context, or analyze supplied email text locally. |
| **[API security](http://127.0.0.1:8080/?view=api)** | Review access decisions, run 11 simulated scenarios, compare file digests and filter internal activity by workstation handoff, offboarding or sustained transfers. |
| **[AD Directory](http://127.0.0.1:8080/?view=ad)** | Find an employee, follow the supervisor relationship, inspect the usual workstation and open a linked case when available. |
| **[Check status](http://127.0.0.1:8080/?view=check)** | Compare directory lifecycle with local quarantine, build a request and inspect its simulated HTTP response, reasons and latency. |
| **[Secure comms](http://127.0.0.1:8080/?view=comms)** | Send encrypted branch messages, verify signatures and investigate rejected deliveries. |
| **[Vault & Audit](http://127.0.0.1:8080/?view=vault)** | Encrypt documents, test access decisions, identify the current investigator and verify the signed forensic ledger. |

## System workflow

The investigation and access workflows share directory context. Investigations begin with recorded activity. Access decisions begin with a request from a host application.

```mermaid
flowchart TD
    A["CERT activity and monthly LDAP"] --> B["Import and derive daily features"]
    B --> C["Prior history and role baselines"]
    C --> D["Rank accounts and assemble campaign evidence"]
    D --> E["Analyst reviews timeline, graph and email"]
    F["Supplied email or built-in fixture"] --> G["Offline email inspection"]
    G --> E
    E --> H["Case JSON and SHA-256 receipt"]
    E --> I["Analyst can quarantine or release an account"]
    I --> J["Local access policy"]
    K["Host application and Python SDK"] --> J
    J --> L["Allow or deny before the protected handler"]
    J --> M["Recorded API alerts"]
    M --> E
    D -->|Peak score| N["Vault access checks"]
    J -->|Quarantine status| N
    N -->|Denied request| M
    O["Encrypted vault document"] -->|Signed reference| P["Secure branch messaging"]
    O -->|File digest| Q["API sensitive file registry"]
    E --> R["Case assignment and handover"]
    R --> S["Signed forensic ledger"]
    N --> S
    S --> T["Sealed custody packet"]
```

The investigation score does **not** automatically quarantine an employee. An analyst can apply a local restriction. The access gate also evaluates each request independently against configured policy.

## Investigation walkthrough

With the [CERT snapshot](#prepare-the-cert-snapshot) loaded, open [Jacqueline Latifah Miles’s case](http://127.0.0.1:8080/?actor=JLM0364&day=2011-04-28). All times below use the source clock.

| Date and time | Recorded evidence | What to check |
| --- | --- | --- |
| Apr 28, 2011 · 15:10:02 | Miles’s account visited a monitoring-tool site. | Seven related visits that day, against a prior median of zero. |
| Apr 28 · 16:06:52 | The file log records a removable-media copy of `7ESLQOMY.exe`. | The copy is observable. Installation remains unverified. |
| Apr 29 · 19:37:08–19:47:48 | Miles’s account used `PC-8486`. | [Open April 29](http://127.0.0.1:8080/?actor=JLM0364&day=2011-04-29) and expand the workstation graph. |
| Apr 29 · 19:56:47 | Armstrong’s account logged onto the same PC. | Compare both sessions with the [directory profile](http://127.0.0.1:8080/?view=ad&actor=FBA0348). |
| Apr 29 · 20:01:45 | A six-recipient message was recorded under Armstrong’s account. | [Inspect the email](http://127.0.0.1:8080/?view=email&id=%7BU8N6-A0EI13OP-0818CGPA%7D) and follow its source ID. |

**Finding:** The sequence supports investigating possible credential misuse. The logs leave the sender’s physical identity unresolved. An analyst would need independent endpoint or identity evidence to confirm the hypothesis.

Two more cases illustrate why context matters. [Rebecca Daugherty’s July 13 timeline](http://127.0.0.1:8080/?actor=RKD0604&day=2010-07-13) shows after-hours USB activity and a watchlisted visit without proof of upload. [Troy Molina’s December 9 timeline](http://127.0.0.1:8080/?actor=TNM0961&day=2010-12-09) shows seven USB connections against a median of two, while file copies stayed at the median.

## Detection and explanation

### How accounts reach the queue

A technician who routinely connects storage devices should have a different reference point from an employee who has never used one. ThreatSeal calculates **24 daily features** and compares activity with the preceding 60 calendar days. It updates history only after scoring the current day.

```text
robust deviation = (today − prior median) / max(1.4826 × median absolute deviation, 1)
```

The scale floor handles histories with little variation. The default policy clips deviations at ±12 and requires ten active days for a personal baseline. Role peers provide context during cold starts. The desk ranks accounts by peak self-baseline score. Isolation Forest supplies a separate anomaly percentile for comparison.

### How analysts follow the evidence

Campaigns group observations into five stages within a window of up to 60 days. Each reason links back to source events. Stages can overlap or be absent.

| Stage | Question | Example signals |
| --- | --- | --- |
| S0 · Precursor | What changed before the activity? | Job-site browsing, contact with configured competitors |
| S1 · Preparation or access | Was the access pattern unusual? | After-hours logon, unfamiliar workstation, executable copy |
| S2 · Collection | Did copying behavior change? | Removable-media copy bursts, archives, new file types |
| S3 · Possible transfer | Which channels were involved? | External attachments, unusual USB activity, watchlisted destinations |
| S4 · Possible misuse | Could another account be involved? | Workstation session sequence followed by email under another account |

Monthly LDAP observations give approximate employment context. The scanner treats the month after the last snapshot as an offboarding window when supported by scored activity. It reserves the historical ghost-account label for activity at least two months later.

## Dataset and evaluation

The [CMU CERT Insider Threat Test Dataset, release 4.2](https://doi.org/10.1184/R1/12841247.v1) provides synthetic activity and scenario answers. The importer selects all 70 scenario accounts and 230 seeded background accounts. Separate logon and email context preserves cross-account evidence outside those 300 histories.

Answer files guide cohort selection and evaluation. The detector derives features from activity and directory records. The 23.3% scenario-account prevalence is deliberately high, so precision will differ in an ordinary workforce.

### Benchmark

Training ends October 28, 2010. Validation runs through February 5, 2011. The test period runs from February 6 through May 17, 2011.

| Method | Day ROC-AUC | Day PR-AUC | Account precision@10 | Scenario 1 / 2 / 3 recall@20 |
| --- | ---: | ---: | ---: | --- |
| Original three rules | 0.525 | 0.047 | 0% | 0% / 0% / 0% |
| **Self baseline** | **0.913** | **0.111** | **60%** | **75% / 50% / 100%** |
| Neural autoencoder | 0.913 | 0.079 | 30% | 50% / 12.5% / 100% |
| Isolation Forest | 0.883 | 0.050 | 30% | 0% / 12.5% / 100% |
| Validation-selected campaign hybrid | 0.812 | 0.056 | 20% | 25% / 12.5% / 0% |

**Why use the simpler ranking?** The self baseline and autoencoder tied on rounded ROC-AUC. The self baseline placed twice as many labeled accounts in the first ten reviews and achieved higher precision–recall area. Its PR-AUC of 0.11057 was about 11 times the positive-day rate of 154/15,297.

**What still goes wrong?** Only three of the top 20 individual days were labeled positive. The test period contained 13 scenario accounts, including just one in scenario 3. The team chose the dashboard ranking after inspecting the results. A fresh holdout is needed to validate that choice. These metrics apply only to insider activity detection.

[Full ablations, false positives and evaluation methodology](docs/RESULTS.md)

## Architecture and technology choices

| Component | Technology | Why it fits |
| --- | --- | --- |
| Import and evidence storage | Python, SQLite | Stream source tables, preserve event IDs and serve precomputed evidence locally. |
| Behavioral analysis | NumPy, scikit-learn | Compute robust statistics and compare CPU-based anomaly models on chronological splits. |
| Service and policy | FastAPI, Pydantic, PyYAML | Share typed request contracts and validate configurable thresholds and watchlists. |
| Investigation desk | HTML, CSS, JavaScript modules, SVG | Render interactive evidence graphs and timelines without a frontend build step. |
| Host integration | Python standard library | Copy a single SDK file into an independent application without installing the server stack. |
| Branch messaging and vault | X25519, ML-KEM-768, HKDF-SHA256, AES-256-GCM | Combine classical and post-quantum key exchange, then authenticate encrypted content. Separate key derivation contexts prevent vault envelopes from being opened through the messaging relay. |
| Evidence integrity | SHA-256, file locking, ML-DSA-65 | Link case exports by checksum and sign forensic ledger entries and custody packets. |

```text
backend/
├── importer.py, context.py, metadata.py   Source ingestion and cross-account context
├── features.py, baseline.py, rules.py     Daily observations and explanations
├── scoring.py, benchmark.py               Campaign scoring and evaluation
├── cases.py, directory.py, exports.py     Investigation, identity and custody
├── phishing/                              Message parsing and inspection
├── api_sec/                               Authorization, signals and alert storage
├── audit/                                 Signed events and case custody
├── vault/                                 Encrypted documents and access checks
├── comms/                                 Branch certificates and encrypted envelopes
├── sentinel_sdk.py                        Standalone Python client
└── main.py                                FastAPI application
frontend/                                  Analyst desk and local assets
examples/host_app_demo.py                  Runnable SDK integration
policy.yaml                                Detection and enforcement settings
tests/                                     Regression and integration tests
docs/                                      Design, results and API contracts
```

## Quick start

From the repository root, use Python 3.12 and [uv](https://docs.astral.sh/uv/) on macOS or Linux.

```sh
uv sync --locked --python 3.12
uv run --locked uvicorn backend.main:app --host 127.0.0.1 --port 8080
```

Open [ThreatSeal](http://127.0.0.1:8080/) or [interactive API documentation](http://127.0.0.1:8080/docs).

- **Without a dataset**, open [Email threats](http://127.0.0.1:8080/?view=email) and load a sample, or open [API security](http://127.0.0.1:8080/?view=api) and simulate a renamed file. Compare its digest with the edited-file control.
- **With the dataset**, follow the [investigation walkthrough](#investigation-walkthrough) or open [Check status](http://127.0.0.1:8080/?view=check&actor=APG0307). Compare an own-profile read with an admin export.

### Opening the dashboard

Use the [landing page](http://127.0.0.1:8080/) to choose a workspace or [go straight to Cases](http://127.0.0.1:8080/?desk=1). On a phone, open the menu to see all seven tabs. Serve the dashboard through Uvicorn so the browser can load both the JavaScript modules and the API.

**If tabs stop responding after an update**, restart Uvicorn from the updated checkout and reload the page. If an older tab is still open, use **Cmd + Shift + R** on macOS or **Ctrl + Shift + R** on Windows and Linux. The dashboard loads scripts and styles under `/desk-assets/` and asks the browser to revalidate them on each visit. If the problem persists, check that [the shared JavaScript module](http://127.0.0.1:8080/desk-assets/api.js) returns JavaScript and [the posture endpoint](http://127.0.0.1:8080/v1/overview/posture) returns JSON.

### Checkpoint 3 · Secure the Branches

Open the sixth tab, **Secure comms**, and start the live stream. Four office messages arrive. Two more fail signature verification and appear in API security. Try recipient decryption and replay rejection in the [walkthrough](CHECKPOINTS.md#checkpoint-3--secure-the-branches).

The local service combines X25519 and ML-KEM-768, encrypts with AES-256-GCM and signs with ML-DSA-65. It stores envelopes in `.data/comms.sqlite` and all private keys in `.data/comms-keys.json`. Keep both private. This single-host demo sees plaintext at the endpoints and simulates branch identity. In production each office would hold its own keys on a separate server or HSM.

### Checkpoint 4 · The Insider Threat & Corporate Vault

Open **Vault & Audit** and select **Q4 Executive Compensation**. Try opening as FBA0348, then check MFA and enter AMM0014 as the second approver. Compare the decision with **Simulate 1-byte tamper**. Follow the denial into API security and the signed ledger. From **Cases**, claim an investigation and download its sealed custody packet.

[Follow the four-checkpoint walkthrough](CHECKPOINTS.md#checkpoint-4--the-insider-threat--corporate-vault) · [Review the API and verification procedure](docs/API.md#vault-and-forensic-audit)

The local demo uses selected identities and simulated approval inputs. Keep it on loopback. Document content is encrypted at rest. Filenames, titles, hashes, access rules and audit details remain visible. Never enter real secrets in demo records.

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

## Python SDK

The [SDK](backend/sentinel_sdk.py) asks ThreatSeal for a decision before a protected function runs. A denied request raises `SentinelError`. The application decides how to present that denial to the caller.

With the full snapshot loaded, the default policy enabled and the server running, try the bundled example in a second terminal.

```sh
uv run --locked python -m examples.host_app_demo http://127.0.0.1:8080
```

| Request | Expected decision |
| --- | --- |
| Owner reads the executive document | Allow |
| Another employee requests the same document | Deny for object ownership mismatch |
| That employee reads their own document | Allow |
| 48 MB export without verified MFA | Deny |
| Treasury transfer without a second approver | Deny |
| Same transfer with eligible approver `AMM0014` | Allow |

### Minimal integration

Copy `backend/sentinel_sdk.py` beside the host application. This example uses a single synthetic record. In a real integration, derive the employee ID from the authenticated session and resolve ownership from the application database.

```python
import os
from sentinel_sdk import SentinelClient, SentinelError

client = SentinelClient(api_key=os.getenv("THREATSEAL_API_KEY"))
owners = {"DOC-EXEC-2026": "FBA0348"}

@client.protect(owner_resolver=lambda doc_id: owners[doc_id])
def read_document(user_id, doc_id):
    return f"Serving {doc_id}"

try:
    print(read_document("ARD0509", "DOC-EXEC-2026"))
except SentinelError as blocked:
    print("Access denied", blocked.alert_id)
```

An independent Python employee portal also demonstrates this flow. A standard employee receives HTTP 403 when opening `/admin/audit` directly, while an eligible manager receives HTTP 200. The portal emits JSON Lines for server-side review. The portal lives outside this repository. The [bundled example](examples/host_app_demo.py) runs without it.

## Human review and audit

**Evidence custody.** Export a case, save its SHA-256 receipt separately, then export a second case. In **Audit chain**, verify a downloaded file and check the chain against the latest saved head. The checksum covers the exact file bytes, including whitespace. The predecessor digest links successive exports.

```sh
uv run --locked python -m backend.exports \
  --expected-head YOUR_SAVED_LATEST_SHA256 path/to/export.json
```

**Access history.** In AD Directory, select an account and choose **Cut access**. Select a privileged identity when prompted. Check status shows the reason, timestamp and attributed administrator. Release quarantine to restore normal policy evaluation. These actions affect the local gate only. Their SQLite history is separate from the export chain.

## Selected API endpoints

| Purpose | Method and path |
| --- | --- |
| Dataset coverage and ranked cases | `GET /v1/summary` · `GET /v1/cases` · `GET /v1/cases/{actor}` |
| Daily records, graph and baselines | `GET /v1/investigate/{actor}` · `GET /v1/graph/{actor}` · `GET /v1/actors/{actor}/series` |
| Export and verification | `GET /v1/investigate/{actor}/export` · `GET /v1/exports/verify` · `POST /v1/exports/verify-file` |
| Email review | `GET /v1/email/flags` · `GET /v1/email/{id}` · `POST /v1/email/analyze` |
| Directory and internal activity | `GET /v1/directory` · `GET /v1/directory/{actor}` · `GET /v1/api-sec/internal-threats` |
| Host decisions and alerts | `POST /v1/authorize` · `GET /v1/api-sec/alerts` · `POST /v1/api-sec/hashes/check` |
| Quarantine history, apply and release | `GET`, `POST` and `DELETE /v1/api-sec/quarantine/{actor}` |
| Branch messaging | `GET /v1/comms/branches` · `POST /v1/comms/send` · `GET /v1/comms/messages` |
| Vault and posture | `GET /v1/overview/posture` · `GET /v1/vault/docs` · `POST /v1/vault/docs/{id}/open` |
| Forensic ledger and custody | `GET /v1/audit/verify` · `GET /v1/audit/custody` · `GET /v1/audit/custody/{actor}/export` |

The authorization API can return HTTP 200 with `allowed: false`. The host must enforce that decision. The raw HTTP exchange in Check status illustrates the response the protected application would send.

## Security model

Run the desk on a trusted machine bound to `127.0.0.1`. The following controls have specific boundaries.

| Control | What it covers | Remaining limitation |
| --- | --- | --- |
| Browser boundary | Trusted Host checks and rejection of explicit cross-site requests and non-loopback origins | Local processes can still reach the service. Additional hosts configured via `THREATSEAL_ALLOWED_HOSTS` do not expand allowed browser origins. |
| Optional service key | Setting `THREATSEAL_API_KEY` requires `X-Sentinel-Key` on authorization, quarantine and protected messaging, vault and audit routes. | The bundled browser and example host do not supply this key automatically. Use a configured SDK client in keyed mode. |
| Access enforcement | Ownership, tenant, role, workstation, MFA, volume, payload digest and second-approver checks | The host must supply trustworthy context. An approver ID alone cannot establish consent. The SDK fails closed by default on connectivity errors. |
| Admin attribution | The browser remembers a selected privileged directory identity for the tab. | Selection is self-reported. Production use requires authenticated administrators and independently authorized actions. |
| Evidence storage | The server reads CERT snapshots in read-only mode. Writable alerts, quarantine and receipts are separate. | Recorded HTTP details may contain sensitive information. Use redacted inputs and protect local files and exports. |
| Email analysis | Local inspection without following links or executing attachments | CERT lacks authentication headers. Supplied SPF, DKIM and DMARC values are unverified claims. |
| File and export integrity | Exact SHA-256 matches survive renaming. An independently retained chain head helps detect replacement or truncation. | Changed content produces a different digest. The original case export chain provides checksums only. |
| Forensic custody | The local root signs ledger entries and custody packets with ML-DSA-65. | Keep the root fingerprint and ledger head independently. A valid local chain alone cannot detect removal of its latest entries or prove the selected analyst’s identity. |
| Document access | A peak score of 15 or higher triggers MFA and a second approver for confidential and restricted files. Restricted files always require both. | The threshold is a demo policy. Approval inputs are simulated. All private keys reside on the same laptop. |

Review [policy.yaml](policy.yaml) before changing thresholds or domain lists. Restart after edits and rebuild affected features and scores when changing offline inputs.

## Testing

```sh
uv run --locked python -m unittest discover -s tests
uv run --locked ruff check backend tests examples/host_app_demo.py
for file in frontend/*.js; do node --check "$file" || exit 1; done
```

Node.js is needed only for the JavaScript syntax check. The Python suite covers baseline timing, source links, phishing fixtures, API decisions, quarantine attribution, export verification, input bounds, concurrent writes, encrypted storage, signature verification, tamper detection and dashboard asset revalidation.

## Limitations and next steps

1. **Validate generalization.** Freeze the ranking choice and repeat the evaluation on a new, lower-prevalence cohort. Measure the workload from false positives alongside recall.
2. **Strengthen identity.** Replace simulated sign-in and self-selected administrator names with authenticated identities, verified approvals and role-based administration before shared deployment.
3. **Extend evidence custody.** Store signed receipts independently of the investigation machine and define retention rules for request and employee metadata.

## Documentation and credits

[Checkpoint walkthroughs](CHECKPOINTS.md) · [Product requirements](docs/PRD.md) · [System design](docs/DESIGN.md) · [Evaluation](docs/RESULTS.md) · [Investigation and email API](docs/API.md) · [API security](docs/API_SEC.md) · [Python SDK](docs/SDK.md)

The investigation desk builds on [Krishna’s interface redesign](https://github.com/frostxft/ThreatSeal/commit/937cf30). The synthetic activity data comes from the [CERT Insider Threat Test Dataset](https://doi.org/10.1184/R1/12841247.v1).
