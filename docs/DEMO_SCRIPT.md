# Three-minute ThreatSeal demo

Use the CERT v2 snapshot and the local server from the [README](../README.md). Sample names are CERT research identities.

**0:00–1:00 · Show the evidence.** Open [Rebecca’s July 13 case](http://127.0.0.1:8080/?actor=RKD0604&day=2010-07-13). Point to the stage score and account peak as separate values. Show the USB connection, web visit and USB disconnect on PC-9379. A visit does not prove an upload. Open the [case narrative](http://127.0.0.1:8080/v1/cases/RKD0604) for the surrounding window.

**1:00–2:00 · Investigate the email.** Open [Email threats](http://127.0.0.1:8080/?view=email) and show grouped CERT alerts. Open [the Armstrong flag](http://127.0.0.1:8080/v1/email/%7BU8N6-A0EI13OP-0818CGPA%7D) and follow the case link. CERT supplies a preceding workstation session and a six-recipient email with no authentication headers. It cannot establish the operator. In Email threats, load the synthetic Lookalike + SPF fail sample and click Analyze. Any authentication claim there is unverified.

**2:00–3:00 · Verify a case export.** In [Rebecca’s case](http://127.0.0.1:8080/?actor=RKD0604&day=2010-07-13), click Export case twice, then open [chain verification](http://127.0.0.1:8080/v1/exports/verify). Show the most recent actor, case date and UTC export time. The second export points to the first checksum. Saving the newest checksum separately helps detect later truncation. Close with the [held-out results](RESULTS.md): self-baseline ROC-AUC 0.913, account precision at 10 of 60%, and the separate neural comparison.
