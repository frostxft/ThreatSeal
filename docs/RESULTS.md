# Checkpoint 1 detection benchmark

The self baseline reached **0.913 day ROC-AUC**, **60% account precision at 10**, and retrieved accounts from all three scenarios in its top 20 on the held-out period. The validation-selected hybrid reached **0.812 ROC-AUC** and **20% account precision at 10**. It missed the sole scenario 3 account in its top 20. The selected hybrid missed the acceptance targets. It improved on the original rules in day ROC-AUC, account precision at 10, and evidence recall. Scenario 3 recall remained zero.

## Base-rate lift

The held-out test period contains 154 positive account-days out of 15,297 (1.01%). Dividing the PR-AUC in `.data/v2-results.json` (the `PR` field) by this prevalence gives the following lift over random ranking.

| Method | Test day PR-AUC | Lift |
| --- | ---: | ---: |
| Self baseline | 0.11057 | 11.0× |
| Neural autoencoder | 0.07938 | 7.9× |
| Original three rules | 0.04714 | 4.7× |

Across the full timeline, 966 of 93,026 account-days were positive (1.04%). **Test** account P@10 was 60%, about 2.6× the enriched cohort rate of 70/300 (23.3%). This compares different populations for context. Only 13 scenario accounts were active in test. Full-timeline self-baseline P@10 was 100%. The team selected the dashboard ranking after inspecting the benchmark, so independent validation is still needed.

## Reproduce

Run `uv run python -m backend.benchmark ~/Downloads/ThreatSeal-CERT/answers.tar.bz2` after building v2 features and scores. The command writes `.data/v2-results.json`.

CERT r4.2 is synthetic and deliberately enriched. This cohort includes all 70 scenario accounts and 230 seeded background accounts. The 9,396,169 imported events produced 93,026 scored account-days. The 70 answer files contain 7,323 unique source/event pairs. For day metrics, use the event's attributed account and source date. For account metrics, use the scenario account. Fifty answer events involve two accounts outside the ranked cohort. They remain in the evidence denominator because they may be useful as cross-account evidence. Test contains 154 positive scored days across 15,297 scored days and 13 active scenario accounts (4, 8, 1). These counts make scenario-level recall sensitive to individual cases.

Training uses 2 Jan through 28 Oct 2010. Validation uses 29 Oct 2010 through 5 Feb 2011. Test uses 6 Feb through 17 May 2011. The validation P@10 tie between the two campaign candidates was broken by average precision. Self-only, peer-only and Isolation Forest are reported as comparisons. Day metrics use the daily score. Account metrics use the peak daily score or the peak rolling campaign within the period. Evidence recall measures unique labeled source/event IDs surfaced by recorded reasons in the top 20 account cases. The statistical ablations emit no reason-level evidence. The no-watchlist evidence measure filters stored reasons, so it can omit reasons that would reenter the top six if generated separately.

Time to detect starts at the scenario account's earliest answer event and uses the first labeled day in the scored period above the training 99th-percentile threshold, inclusive. Zero scores never count. Delay is reported among accounts detected, alongside the count. The full timeline table uses causal features and omits the fitted model and retrospective HR ablations. Its delay uses the same fixed retrospective calibration threshold.

## Test results

| Method | Day ROC-AUC | Day PR-AUC | Day P@20 / 50 / 100 | Account P@5 / 10 / 20 | Account R@5 / 10 / 20 | Scenario 1 / 2 / 3 R@20 | Evidence R@20 | Median days (detected) |
| --- | ---: | ---: | --- | --- | --- | --- | ---: | --- |
| Original three rules | 0.525 | 0.047 | 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% | 0.0% | 21 (3) |
| Self baseline | 0.913 | 0.111 | 15.0% / 8.0% / 11.0% | 40.0% / 60.0% / 40.0% | 15.4% / 46.2% / 61.5% | 75.0% / 50.0% / 100.0% | — | 0.0 (6) |
| Self + role baseline | 0.911 | 0.105 | 15.0% / 6.0% / 10.0% | 40.0% / 50.0% / 35.0% | 15.4% / 38.5% / 53.8% | 50.0% / 50.0% / 100.0% | — | 0.5 (6) |
| Daily stages without watchlists | 0.832 | 0.068 | 5.0% / 4.0% / 5.0% | 60.0% / 40.0% / 20.0% | 23.1% / 30.8% / 30.8% | 75.0% / 0.0% / 100.0% | 0.9% | 33.5 (4) |
| Campaign without watchlists | 0.832 | 0.068 | 5.0% / 4.0% / 5.0% | 0.0% / 20.0% / 15.0% | 0.0% / 15.4% / 23.1% | 25.0% / 25.0% / 0.0% | 21.6% | 33.5 (4) |
| Campaign + watchlists | 0.811 | 0.056 | 15.0% / 16.0% / 10.0% | 20.0% / 20.0% / 10.0% | 7.7% / 15.4% / 15.4% | 25.0% / 12.5% / 0.0% | 11.6% | 0.0 (8) |
| Campaign + retrospective HR | 0.821 | 0.076 | 25.0% / 20.0% / 12.0% | 40.0% / 30.0% / 20.0% | 15.4% / 23.1% / 30.8% | 25.0% / 37.5% / 0.0% | 32.6% | 0 (9) |
| Neural autoencoder | 0.913 | 0.079 | 15.0% / 10.0% / 8.0% | 60.0% / 30.0% / 20.0% | 23.1% / 23.1% / 30.8% | 50.0% / 12.5% / 100.0% | — | 7.0 (4) |
| Isolation Forest | 0.883 | 0.050 | 5.0% / 6.0% / 5.0% | 20.0% / 30.0% / 25.0% | 7.7% / 23.1% / 38.5% | 75.0% / 12.5% / 100.0% | — | 6.5 (2) |
| Campaign + model (selected) | 0.812 | 0.056 | 10.0% / 16.0% / 11.0% | 20.0% / 20.0% / 10.0% | 7.7% / 15.4% / 15.4% | 25.0% / 12.5% / 0.0% | 11.6% | 0.0 (8) |

The neural autoencoder uses a 12–4–12 MLP fitted on the training z-feature rows. Mean squared reconstruction error ranks held-out rows. Its comparison was added after the app ranking decision and does not enter model selection.

## Full timeline

| Method | Day ROC-AUC | Day PR-AUC | Day P@20 / 50 / 100 | Account P@5 / 10 / 20 | Account R@5 / 10 / 20 | Scenario 1 / 2 / 3 R@20 | Evidence R@20 | Median days (detected) |
| --- | ---: | ---: | --- | --- | --- | --- | ---: | --- |
| Original three rules | 0.584 | 0.063 | 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% | 0.0% | 5 (21) |
| Self baseline | 0.908 | 0.141 | 20.0% / 14.0% / 22.0% | 100.0% / 100.0% / 100.0% | 7.1% / 14.3% / 28.6% | 66.7% / 0.0% / 0.0% | — | 1.0 (44) |
| Self + role baseline | 0.898 | 0.110 | 20.0% / 10.0% / 10.0% | 100.0% / 100.0% / 100.0% | 7.1% / 14.3% / 28.6% | 63.3% / 0.0% / 10.0% | — | 1 (45) |
| Daily stages without watchlists | 0.849 | 0.073 | 20.0% / 10.0% / 12.0% | 100.0% / 100.0% / 100.0% | 7.1% / 14.3% / 28.6% | 66.7% / 0.0% / 0.0% | 0.1% | 1 (33) |
| Campaign without watchlists | 0.849 | 0.073 | 20.0% / 10.0% / 12.0% | 60.0% / 50.0% / 50.0% | 4.3% / 7.1% / 14.3% | 13.3% / 6.7% / 40.0% | 2.0% | 1 (33) |
| Campaign + watchlists | 0.834 | 0.074 | 20.0% / 24.0% / 13.0% | 40.0% / 50.0% / 55.0% | 2.9% / 7.1% / 15.7% | 20.0% / 3.3% / 40.0% | 0.7% | 0 (53) |


## First five test false positives from the selected hybrid

| Account | Score | Review |
| --- | ---: | --- |
| GNS0178 | 871.14 | A field service engineer visited cloud storage 44 times on a day with an own median of 2. Repeated 27-copy days added to the campaign score. The records establish visits and removable copies, with no destination evidence tying them together. |
| BAJ0654 | 690.23 | A technician had repeated after-hours copy spikes of 27, 25, and 19 with a baseline median of zero. The long window rewards repeated copy bursts. |
| BAL0044 | 566.72 | An IT administrator visited several other accounts’ workstations before those accounts sent five-recipient emails. The repeated pattern is consistent with legitimate support activity. The rule needs stronger corroboration. |
| KMW0545 | 497.61 | An after-hours USB connection, an executable copy, and a nine-copy day landed in the same campaign on different dates. The event dates alone do not establish a single transfer. |
| JDC0030 | 485.60 | Two 11-copy days and an after-hours USB connection dominated the window. The logs do not identify a destination or tie the bursts to a single transfer. |

The self baseline is the stronger candidate for ranking. Campaign stages can still organize the evidence behind a case. Any ranking change based on this readout needs validation on a fresh holdout.
