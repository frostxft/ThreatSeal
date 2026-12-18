# Path 1 · Corporate espionage

## Checkpoint 1 · Who leaked the data?

**Requirement** · Identify possible leaks and show the supporting records.

**Conflict** · Routine USB and mail activity dominated the old queue. The July 15 walkthrough had no exact answer events.

**Revision** · Rank prior self-baseline deviations, show campaign stages, and link case exports by checksum. Replace the July 15 walkthrough with July 13 and 20.

**SDGs** · SDG 9 supports resilient investigation tools, SDG 12 supports accountable information handling, and SDG 16 supports traceable decisions.

## Walkthroughs

The event rows below match the CERT answer files by source and ID. Times use CERT source time. Open each investigation to see the original records, then open the baseline and graph JSON to trace the signal.

### 1. Rebecca Kelsie Daugherty (RKD0604) · Scenario 1

- **July 13, 2010.** Logged onto PC-9379 at 20:04:53, connected USB at 20:59:18, visited wikileaks.org at 21:05:28, and disconnected USB at 21:08:04.
- **July 20, 2010.** Logged on at 00:59:18, connected USB at 03:10:32, visited wikileaks.org at 03:18:53, disconnected at 03:30:30, and logged off at 03:36:55.
- **Stages and baseline.** S3 links the USB session to the visit on both days. July 20 adds S1 for unusual web volume. Both days recorded one after-hours USB connection and one leak-site visit, against medians of zero. There were no file copies on either day. A visit alone cannot establish an upload. Last LDAP snapshot was July 2010.

[July 13 investigation](http://127.0.0.1:8080/?actor=RKD0604&day=2010-07-13) · [July 20 investigation](http://127.0.0.1:8080/?actor=RKD0604&day=2010-07-20) · [Stages](http://127.0.0.1:8080/v1/cases/RKD0604) · [Baselines](http://127.0.0.1:8080/v1/actors/RKD0604/series?from=2010-07-13&to=2010-07-20) · [Graph](http://127.0.0.1:8080/v1/graph/RKD0604?from=2010-07-13&to=2010-07-20)

### 2. Troy Nicolas Molina (TNM0961) · Scenario 2

- **October 15, 2010.** Visited Raytheon at 08:20:24 and Harris at 10:54:38. Seven job-related visits that day compared with a prior median of zero.
- **October 20 and November 3.** An email to HP at 07:36:32 on October 20 carried one attachment. On November 3, emails to HP at 13:33:47 and 16:11:22 carried one and two attachments. The November 3 S0 precursor shows nine job-related visits against a median of one. Competitor status comes from the configured policy.
- **December 9.** S3 recorded seven USB connections versus a median of two. The first was at 09:39:35 and the last disconnection was at 16:05:04, on PC-2030. The file count was two, equal to the median, and the answers contain no file-copy rows for this scenario account. LDAP last observed the account in November, with recorded activity continuing in December.
- **Review.** Open the campaign for S0, then jump to the December 9 investigation. This day is outside the automatically chosen window around the highest self-baseline day.

[November 3 investigation](http://127.0.0.1:8080/?actor=TNM0961&day=2010-11-03) · [December 9 investigation](http://127.0.0.1:8080/?actor=TNM0961&day=2010-12-09) · [Stages](http://127.0.0.1:8080/v1/cases/TNM0961) · [Baselines](http://127.0.0.1:8080/v1/actors/TNM0961/series?from=2010-10-15&to=2010-12-09) · [Graph](http://127.0.0.1:8080/v1/graph/TNM0961?from=2010-10-15&to=2010-12-09)

### 3. Jacqueline Latifah Miles (JLM0364) → Francis Brian Armstrong (FBA0348) · Scenario 3

- **April 28, 2011.** S1 records a visit to www.actualkeylogger.com at 15:10:02. USB connected on PC-3791 at 16:03:12, and the file log shows a copy of 7ESLQOMY.exe at 16:06:52. Miles logged onto PC-8486, Armstrong’s usual workstation, at 20:40:04. USB connected there at 20:42:54. The logs establish visits and copies. They do not show an installation. Miles had seven monitoring-tool visits and one removable copy, both against medians of zero.
- **April 29.** Miles logged onto PC-8486 at 19:37:08 and logged off at 19:47:48. Armstrong’s account logged on at 19:56:47. The email log recorded a six-recipient message under Armstrong’s account at 20:01:45. S4 flags possible credential misuse. Miles had one such sequence against a prior median of zero. The actor behind the Armstrong login and message remains unconfirmed.

[April 28 investigation](http://127.0.0.1:8080/?actor=JLM0364&day=2011-04-28) · [April 29 investigation](http://127.0.0.1:8080/?actor=JLM0364&day=2011-04-29) · [Stages](http://127.0.0.1:8080/v1/cases/JLM0364) · [Baselines](http://127.0.0.1:8080/v1/actors/JLM0364/series?from=2011-04-28&to=2011-04-29) · [Graph](http://127.0.0.1:8080/v1/graph/JLM0364?from=2011-04-28&to=2011-04-29)

## Benchmark and limits

| Test method | Day ROC-AUC | Account precision at 10 | Scenario 1 / 2 / 3 recall at 20 |
| --- | ---: | ---: | --- |
| Original rules | 0.525 | 0% | 0% / 0% / 0% |
| Self baseline | 0.913 | 60% | 75% / 50% / 100% |
| Validation-selected campaign hybrid | 0.812 | 20% | 25% / 12.5% / 0% |

The comparison used 300 complete synthetic histories and 9,396,169 events. Test contained 13 labeled accounts, including one for scenario 3. We selected peak_self_baseline for the app after inspecting the benchmark readout. A fresh holdout is needed to validate that choice. See [results and false positives](docs/RESULTS.md).

Export two cases to demonstrate the checksum link. Save the latest digest separately and follow the [verification steps](README.md).

## Checkpoint 2 · The Phishing Incident

**Requirement** · Detect suspicious emails and impersonation attempts while extending the Checkpoint 1 investigation.

**Conflict** · CERT r4.2 has no SPF, DKIM, DMARC, Reply-To, display name or subject. The Checkpoint 1 snapshot also omits message bodies.

**Reverted / Revised** · No Checkpoint 1 commits were reverted. Checkpoint 2 adds a policy-gated phishing module, candidate scanning over existing CERT metadata, and on-demand raw email inspection. CERT uses not_present_in_source for authentication. Values parsed from submitted headers remain unverified claims.

**SDG tie-in** · SDG 9 supports explainable defensive tooling and SDG 16 supports traceable investigations with local message handling.

### Demo 1 · Cross-account email in CERT

Open [the flag for the Armstrong email](http://127.0.0.1:8080/v1/email/%7BU8N6-A0EI13OP-0818CGPA%7D). The message at 20:01:45 on April 29, 2011, has six recipients and is attributed to Francis Brian Armstrong (FBA0348) on PC-8486. The signal links Jacqueline Latifah Miles’s preceding session via the existing [Checkpoint 1 case](http://127.0.0.1:8080/?actor=JLM0364&day=2011-04-29). The score is 72. The sequence raises a possible misuse hypothesis and leaves operator identity unresolved.

### Demo 2 · Off-hours external attachment in CERT

Open [Keely Mollie Weiss’s email flag](http://127.0.0.1:8080/v1/email/%7BB1W5-B1VW86FS-9568BFGA%7D). At 07:58:17 on February 17, 2010, the record shows six recipients and one attachment. HP is the external domain and falls on the configured competitor list. It was the account’s first observed email to HP in the available snapshot. The two reasons sum to 72. The source does not establish the attachment’s contents or whether anyone read it.

### Demo 3 · Live header and content inspection

Open [Email threats](http://127.0.0.1:8080/?view=email). Use the CEO fraud or Lookalike + SPF fail loader, then select Analyze. Compare with the Benign newsletter control. The fixtures scored 45, 60, and 0, respectively. The corpus contains 12 suspicious fixtures and six benign controls. Their separation is a regression check on the configured rules. It does not estimate organizational phishing detection accuracy. These inputs are clearly labeled synthetic in the queue.

## Directory, email and access review

The local snapshot has 1,000 employees, 155 marked departed and 102 privileged. Of 300 imported histories, 253 have a ranked case. The scanner found 68 final-month windows with scored activity, zero historical ghost accounts and 226 sustained-activity leads. Monthly LDAP timing cannot establish the exact termination date. Review the evidence before cutting access.

Open AD Directory, select APG0307 and compare Own profile with the 48 MB export. Inspect a case email by source ID, including messages outside the flag queue. In API security, filter internal activity to separate shared-session concerns from offboarding and repeated outward transfers. See [thresholds and limitations](docs/API_SEC.md) and [benchmark lift](docs/RESULTS.md#base-rate-lift).

These incidents motivate the exercises. The simulations do not reproduce or attribute the incidents.

| Reference | Question for the analyst |
| --- | --- |
| [Snowflake customer data theft](https://cloud.google.com/blog/topics/threat-intelligence/unc5537-snowflake-data-theft-extortion) | Did an account without MFA request a warehouse export? |
| [Coinbase support bribery](https://www.coinbase.com/blog/protecting-our-customers-standing-up-to-extortionists) | Did a permitted account read unusually many distinct records? |
| [Bybit](https://www.bybit.com/en/press/post/bybit-confirms-security-integrity-amid-safe-wallet-incident-no-compromise-in-infrastructure-blt9986889e919da8d2) and [WazirX preliminary account](https://wazirx.com/blog/preliminary-report-cyber-attack-on-wazirx-multisig-wallet/) | Does the execution digest match the independently approved preview? |
| [US v. Linwei Ding](https://www.justice.gov/opa/pr/former-google-engineer-found-guilty-economic-espionage-and-theft-confidential-ai-technology) | Do repeated transfers warrant an intellectual property review? |
| [FTC guidance on crypto extortion](https://consumer.ftc.gov/articles/what-know-about-cryptocurrency-scams) | Does the message pair a wallet-shaped string with cryptocurrency or ransom language? |

## Checkpoint 3 · Secure the Branches

**Requirement** · Dunder Mifflin offices need private inter-office messages, a verifiable sender and a way to reject modified or repeated deliveries.

**Conflict** · CP2 commit `e903aa4df024fc9225d82703ff08993efbbc11ff` returned up to 2,000 characters of plaintext in email inspections. This exposed content even when an analyst only needed signals.

**Revision** · `git revert e903aa4` produced `5bb91bdc6ffb4ac0db55c54406f5a95cb7859958`. Conflict resolution preserved the redesigned Suspicious and Impersonation filters. Inspection withholds the body, returning its length and SHA-256 when available. Secure comms stores authenticated ciphertext separately.

**SDGs** · SDG 9 covers resilient communications and SDG 16 covers accountability through reviewable denials.

### Follow one delivery

1. Open [Secure comms](http://127.0.0.1:8080/?view=comms). Verify four active certificates. Use the default FBA0348 account with quarantine off. The live stream uses the employee field and simulated office traffic.
2. Select **Start Live Stream**. Four deliveries should succeed. A one-byte ciphertext change and a signature from an unregistered key should each return 403. Both fail the same signature check. The simulator knows which fault it introduced.
3. Find **Scranton → Stamford** in the inbox. Inspect the ciphertext, 32-byte X25519 public key, 1,088-byte ML-KEM ciphertext and 3,309-byte ML-DSA signature. The JSON wire total includes base64, metadata, nonce and framing. Entropy is descriptive and varies with message length.
4. Select **Decrypt as STAMFORD** to see the dispatch. **Try wrong branch** and **Replay envelope** should each return 403. Inspect **API security** for the reasons. The actor in an invalid envelope is an unverified claim.
5. Revoke Stamford. Delivery and decryption involving that office should fail until **Trust** restores it. Clear demo messages only when finished. Clearing resets nonce history, so previously accepted envelopes can be resubmitted within the time window. API alerts have a separate lifecycle.

### What protects the message

A local ML-DSA-65 root signs each office identity and its three public-key fingerprints. Each message combines ephemeral X25519 and ML-KEM-768 secrets through HKDF-SHA256. AES-256-GCM encrypts the subject and body with authenticated routing fields. The sender signs a SHA-256 digest covering those fields, both exchange components and ciphertext. Acceptance checks the directory, quarantine, certificates, freshness, nonce, signature and GCM tag. SQLite commits the nonce and envelope together. See the [wire contract](docs/API.md#secure-comms).

This laptop plays every office. The browser sends plaintext to the local service, which holds all private keys. Selecting a recipient simulates its identity. A deployment needs authenticated office and employee sessions, protected transport, independent private-key custody, a separately trusted root, key rotation and durable replay history. The demo does not provide forward secrecy against later compromise of both recipient private exchange keys.

## Checkpoint 4 · The Insider Threat & Corporate Vault

**Requirement** · Identify unusual access, control corporate documents and preserve who handled an investigation.

**Conflict** · A direct permission can outlive an employee's normal duties. A file can be renamed, and an investigation can change hands without a reliable record.

**Revision** · Combine the CP1 peak score and directory state with document permissions. Show CP2 email context and flag denied attempts in API security. Reuse CP3 branch cryptography for vault contents and sign forensic events with the local root.

**SDGs** · SDG 9 covers resilient infrastructure, SDG 12 responsible information handling and SDG 16 accountable investigations.

### Walkthrough

1. Start with [Vault & Audit](http://127.0.0.1:8080/?view=vault). Confirm four seeded documents. Select **Q4 Executive Compensation**. Try ARD0509 and inspect the access denial. Switch to owner FBA0348, select MFA and enter AMM0014 as the independent approver. Open the document.
2. Choose **Simulate 1-byte tamper** with the same approvals. Inspect the 403 in API security. **Verify integrity** checks the original stored envelope. The temporary modification never reaches disk.
3. Select **Client Pricing Matrix 2026**. Sign in as FBA0348 and grant RKD0604 direct access. Leave strict offboarding off for the historical demonstration. Try opening as RKD0604 with no approvals. On this snapshot the CP1 peak is 36.0. The threshold of 15 is a demo policy choice. Repeat with MFA and AMM0014, then enable strict offboarding to see the departure block. Revoke the grant afterwards.
4. Upload a small synthetic text file. Compare its SHA-256 to API security’s sensitive file registry. Use identical bytes with a different filename in the hash check. Choose **Share via Comms** and decrypt the reference in **Secure comms**. A reference grants no permission to open the file.
5. In [Cases](http://127.0.0.1:8080/?actor=RKD0604), select **Claim** as FBA0348. Record a review note and transfer to AMM0014 with a reason. Switch analyst to continue the review. Open the timeline and export a custody packet. In **Forensic Audit & Custody**, filter by case events and verify the chain. Save the head and root fingerprint independently.

### Scope of the evidence

The custody packet uses terminology from ISO/IEC 27037 and NIST SP 800-86 for a local prototype. It records handling and integrity checks without claiming certification or legal admissibility. A signed entry attests to recorded input. Dashboard sign-in, MFA and second approval are simulated assertions. Production needs authenticated identities, independent approval challenges, externally pinned verification keys and immutable receipts. Local verification alone cannot detect replacement of the complete trust store or removal of a valid suffix without an independent saved head.
