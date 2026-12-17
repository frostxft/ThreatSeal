# ThreatSeal · Checkpoints 1 and 2 design

## Data and ranking

The importer streams five CERT event tables to an atomic SQLite snapshot. It records SHA-256 source hashes and stores LDAP context, derived website tags and recipient domains. Raw message bodies stay out of the snapshot. A separate database retains minimal logon and mail records for linked accounts outside the ranked cohort.

The 24 daily features use the prior 60-day median and scaled median absolute deviation to compare each account with its own history. Role bands provide context for cold starts. The API ranks by the strongest self-baseline day and selects an evidence window of up to 60 days that contains that day. Retrospective LDAP departure context can raise the evidence-window score. Isolation Forest is fit on training observations and provides an independent percentile. The app ranking was selected after reviewing the benchmark. [Results and limitations](RESULTS.md)

| Stage | Evidence |
| --- | --- |
| S0 · Precursor | Job-related visits and communication with configured competitors. |
| S1 · Access or preparation | After-hours logons, unfamiliar workstations, monitoring-tool tags and executable copies. |
| S2 · Collection | Copy volume, archives and new file extensions. |
| S3 · Possible transfer | Unusual USB use, external attachments, and leak or cloud-site visits. |
| S4 · Possible misuse | Later owner logon and mail following another account’s visit to the same workstation, or unusually broad email activity. |

The stages organize hypotheses for review. They draw on CERT’s empirical work on insider theft and departure monitoring and ATT&CK’s use of tactics to group observed behavior. [CERT preliminary model](https://www.sei.cmu.edu/library/a-preliminary-model-of-insider-theft-of-intellectual-property/) · [CERT departure monitoring](https://www.sei.cmu.edu/library/a-pattern-for-increased-monitoring-for-intellectual-property-theft-by-departing-insiders/) · [MITRE ATT&CK tactics](https://attack.mitre.org/tactics/enterprise/)

## Evidence and exports

Offline jobs compute scores for SQLite-backed API reads. Investigation responses and graph observations preserve the original source reference and detail next to a display summary. A workstation’s usual account comes from earlier logons. Edges describe source observations and cannot establish that a file reached a domain.

Each export serializes the case and prior export digest as deterministic JSON for those inputs. An exclusive file lock protects log verification and append. The response checksum covers the exact JSON bytes. A saved last digest can detect loss or rewriting of the log. The log cannot authenticate source records. [API contract](API.md)

## References

- Le, Zincir-Heywood and Heywood (2020), [Analyzing Data Granularity Levels for Insider Threat Detection Using Machine Learning](https://doi.org/10.1109/TNSM.2020.2967721).
- Glasser and Lindauer (2013), [Bridging the Gap: A Pragmatic Approach to Generating Insider Threat Data](https://doi.org/10.1109/SPW.2013.37).
- Liu, Ting and Zhou (2008), [Isolation Forest](https://doi.org/10.1109/ICDM.2008.17).


## Phishing and evidence integrity

The policy-gated backend/phishing module reads CERT metadata alongside raw analysis fixtures. It examines all From mailboxes, identifies unsafe link schemes as inert diagnostics, and separates live header claims from missing CERT authentication data. Authentication-Results is a claim whose trust depends on the receiving boundary. [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601)

New export log records include the actor, case day and UTC export time alongside the predecessor digest. Read-only verification checks the chain and retained bytes. The log supports evidence handling and requires a separately saved checksum to detect complete replacement or loss of the tail. [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final)

The seven nullable event columns endpoint, object_id, token_owner, object_owner, status, device_fingerprint and file_hash reserve room for future API, device and file evidence. They currently supply no authorization controls or new detectors. [OWASP API1:2023](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
