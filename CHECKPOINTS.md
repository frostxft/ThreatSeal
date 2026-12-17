# Path 1 · Corporate espionage

## Checkpoint 1 · Who leaked the data?

The memo asks investigators to identify potential leaks and follow the evidence. ThreatSeal ranks account activity and ties every reason to records the reviewer can inspect and export.

**Decision.** Keep review separate from enforcement. An account ID alone cannot identify the operator. A web visit alone does not establish an upload. Preserve the evidence needed for a human decision and avoid collecting message bodies in the snapshot.

**How to review.** Follow the [local setup](README.md), choose an account and switch between evidence and surrounding activity. Export a case and compare the saved checksum before and after editing a copy.

**Scope.** The demo covers historical CERT activity. No production latency, false positive guarantee or chain of custody is claimed. The account review workflow supports SDG 16 through traceable decisions.

## Reproduced on CERT r4.2

The snapshot spans 2 January 2010 through 16 May 2011. All five sources imported with zero rejected rows. The 100 accounts produced 3,230,876 events across 32,350 active account days. The first 20,567 account days covered all 100 accounts and supplied the training observations. The full-history queue contains 81 accounts with at least one signal.

For a walkthrough, search **RKD0604** and open **15 July 2010**. In source time, a USB device connects at 20:57:41, the file log records a ZIP copy at 20:59:31, and the device disconnects at 20:59:43. Use Show all activity to see the disconnect. This example was selected for demonstration from a labeled interval. The account's email evidence does not establish that the ZIP was sent by email.

### Ranking results

The validation period ran from 29 October 2010 through 5 February 2011 with 88 active accounts. The test period ran from 6 February through 16 May 2011 with 85 active accounts. Each contained two labeled accounts. Every variant retrieved zero of the two in validation, so the predefined tie break kept rules for the desk.

| Method | Test hits in first five | Precision at 5 | Recall at 5 |
| --- | ---: | ---: | ---: |
| Rules | 0 | 0% | 0% |
| Isolation Forest | 1 | 20% | 50% |
| Neural autoencoder | 1 | 20% | 50% |
| Rules plus forest | 0 | 0% | 0% |
| Rules plus autoencoder | 0 | 0% | 0% |

Both standalone models retrieved the same labeled account. The autoencoder converged. These are account-level results. They do not establish which individual events belong to a scenario. Both periods are too small for reliable model selection.

The first rules result, ATP0662, had 1,273 removable copies over the full snapshot. High routine use can produce maximum points. An exploratory change that prioritized copies above the account's prior 30-day average by four standard deviations still retrieved zero labeled accounts in the first five. We retained the original scoring. Treat this as an evidence browser with a broad review queue. A new cohort is needed to validate future ranking changes.
