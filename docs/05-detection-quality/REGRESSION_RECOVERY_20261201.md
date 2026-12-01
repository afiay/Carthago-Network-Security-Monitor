# Regression recovery and evidence governance — 2026-12-01

## Scope and current checkpoint

Branch `feature/carthago-reliability-hardening`. This is a retrospective of the December 1 recovery chain, not a reconstruction of every earlier historical commit. See the [development validation ledger](../DEVELOPMENT_VALIDATION_LEDGER.md) and [machine-readable run receipts](regression-recovery-20261201.json). Latest owner-reported cumulative software pass: `aa075946e27c164f3a869638061e43549311ab96`, 795/795 (M08.3); evidence packaging repaired and verified by owner. Full Windows and CLI execution PASS (14824 + 667); count-level CLI reconciliation completed; exact identity comparison not performed. No authority, confidence floor, rule promotion or exact-ID admission changed by this documentation.

## Implementation and acceptance history

| Stage | Source revision | Execution and result | Evidence directory (relative to external TestResults) |
|---|---|---|---|
| RUNTIME-INITIAL | [af49b46b](https://github.com/afiay/Carthago-Network-Security-Monitor/commit/af49b46b8642054866503428df687bcaab9ded59) | 39/39 tests; 0 failed; owner-reported-pass | `demo-20261201-103821-42b864c2` |
| M01-RUNTIME | [6fa29987](https://github.com/afiay/Carthago-Network-Security-Monitor/commit/6fa29987f9e922d744ceab5aa748940bd0bf6014) | 39/39 tests; 0 failed; owner-reported-pass | `demo-20261201-105134-019bab6e` |
| M02-EXTERNAL-LAYOUT | [e7c22823](https://github.com/afiay/Carthago-Network-Security-Monitor/commit/e7c228232c7a335fd187675ce435892d20254b4f) | 14673/14802 tests; 129 failed; owner-reported-fail | `r536-stage1-20261201-115710` |
| M03-BASELINE | [6fa29987](https://github.com/afiay/Carthago-Network-Security-Monitor/commit/6fa29987f9e922d744ceab5aa748940bd0bf6014) | 14722/14802 tests; 80 failed; owner-reported-fail | `differential-20261201-121400/baseline` |
| M03-CANDIDATE | [e7c22823](https://github.com/afiay/Carthago-Network-Security-Monitor/commit/e7c228232c7a335fd187675ce435892d20254b4f) | 14722/14802 tests; 80 failed; owner-reported-fail | `differential-20261201-121400/candidate` |
| M05 | [b06abb59](https://github.com/afiay/Carthago-Network-Security-Monitor/commit/b06abb5967f42be076cfa1c56696c487bb48822f) | 570/570 tests; 0 failed; owner-reported-pass | `M05-rule-contracts-20261201-135659` |
| M06 | [2587e087](https://github.com/afiay/Carthago-Network-Security-Monitor/commit/2587e0878a224559d09fe80eb695fb3ad0a3e725) | 126/127 tests; 1 failed; owner-reported-fail | `M06-enrichment-20261201-140809` |
| M06.1 | [f16ff06f](https://github.com/afiay/Carthago-Network-Security-Monitor/commit/f16ff06f917126f6abce25b26a14ea338976ba97) | 127/127 tests; 0 failed; owner-reported-pass | `M06.1-enrichment-20261201-142312` |
| M07 | [36663fe2](https://github.com/afiay/Carthago-Network-Security-Monitor/commit/36663fe21f10ba84ec3622b0330476bce3a25316) | 717/717 tests; 0 failed; owner-reported-pass | `M07-cumulative-20261201-142750` |
| M08.1 | [6a67c367](https://github.com/afiay/Carthago-Network-Security-Monitor/commit/6a67c367b982ddcd8417d02c6db1ad559b6d4edf) | 748/748 tests; 0 failed; owner-reported-pass | `M08.1-protocol-intelligence-20261201-143327` |
| M08.2 | [16c728f7](https://github.com/afiay/Carthago-Network-Security-Monitor/commit/16c728f7808a19946451d7dca4760d1acdabefdf) | 757/757 tests; 0 failed; owner-reported-pass | `M08.2-radius-20261201-143958` |

The early 39-test run passed but its GUI launch failed. The original host configuration declared only Microsoft.NETCore.App despite installed Desktop assemblies. Isolated Release output correctly declared Microsoft.WindowsDesktop.App and produced a responding window. The readiness hardening at 6fa29987f9e922d744ceab5aa748940bd0bf6014 then passed host preflight, simulation startup and normal exit (0). Original artifact contamination mechanism not independently established. Diagnostic directories: `runtime-20261201-114102`, `wpf-isolation-20261201-114251`. No manual GUI functionality, restart, live capture or incident-linkage acceptance claimed.

R536 Stage 1 (e7c228232c7a335fd187675ce435892d20254b4f) separates escaped Npcap parser exceptions from post-parse enrichment/publication errors; null/skipped outcomes are not treated as parser errors. It remains fail-closed, with no trusted producer, dedicated fault injection, or field coverage claim. The first isolated external-artifact Windows regression failed 129/14802; CLI was blocked. Some fixture roots were incorrectly inferred from AppContext.BaseDirectory; use standard repository-relative worktrees for regression until fixed. The A/B comparison at exact baseline and candidate yielded 14722/14802 both, identical 80 failed identities, 0 new, 0 recovered. The 49-count difference is layout-associated, not an individually established root cause for each case.

### M05 — Rule contract reconciliation

Implementation commits: `a06a143a43089556d58e3aaf85b049487fca6040`, `392ced0a246af547c784116388fc9494b270f688`, `b06abb5967f42be076cfa1c56696c487bb48822f`. Correct stale R460 (8 distinct names / 60 s / 10 min cooldown), R463 (16 frames / 60 s / 10 min cooldown), R474 (1 request / 10 min / 45 min cooldown) Shadow/Candidate profile expectations and fail-closed negative scenarios. Repeated untrusted records use the same detector; unique IDs exercise burst negatives. No production rule edits. Owner 570/570 PASS. Historical 57 failures addressed in targeted suites; no positive or independently captured detection claim.

### M06 — Enrichment health

Implementation commits `09244a06ea1347fe133e55ee3a5b20e27cd09ebb`, `c8fde04bc85104cbb4d0a0735dc4f647ac9d13a9`, `2587e0878a224559d09fe80eb695fb3ad0a3e725`: invariant percentage formatting, exact invalid worker duration totals, explicit destination/asset fixture arguments, and suppression of misleading rates on invalid accounting. Preserve failed first run (126/127). M06.1 f16ff06f917126f6abce25b26a14ea338976ba97 corrected a remaining legacy P1 expectation to the specific 12.5% reuse share; 127/127 PASS. Warnings reduced 19 to 18. No detection authority change.

### M07 — Diagnosis

36663fe21f10ba84ec3622b0330476bce3a25316: four theory inputs use Int64 literals for nullable evaluation counter binding. Three previously unexecuted failing test bodies can now run; cumulative 717/717 PASS, 18 warnings. No production diagnosis change.

### M08.1 — Protocol inspectors

Implementation commits `547202a6bbf22f25173b0a4d85e4bef3edd59caa`, `fa4388e368a70124335003886c728eed9a194201`, `f63b1adb96e0f58e31e27244d61483e3b4be384b`, `6a67c367b982ddcd8417d02c6db1ad559b6d4edf`. MQTT CONNACK Session Present validation now respects Clean Session and broker outcome; nine added matrix cases. Memcached accepts the structural name/value separator and publishes only fully validated stat count; five added invalid-suffix controls. Owner cumulative 748/748 PASS. Inspector scope only: capture provenance and live rule integration remain separately gated. Memcached parser remains deliberately restrictive.

### M08.2 — RADIUS

16c728f7808a19946451d7dca4760d1acdabefdf: test fixture now varies response endpoints independently rather than moving both sides of a reciprocal tuple; identifier mismatch is isolated from authenticator mutation. Four additional endpoint cases. Production cryptographic verifier unchanged. Owner cumulative 757/757 PASS; 0 failures/skips, exit 0, 18 warnings; test duration 18.5 s, build and test 102.0 s. Evidence: `M08.2-radius-20261201-143958/m08.2-cumulative.trx` and `integrity.csv` (hash value not supplied; raw files not independently reviewed). R289 integration and independently established capture provenance not claimed. One historical failure (R118) is projected to remain; full regression must confirm. Expected Windows population 14820 (14802 + 14 MQTT/Memcached + 4 RADIUS). CLI count not yet established for this SHA.

### M08.3 — R118 authorization contradiction fixture

Implementation source `aa075946e27c164f3a869638061e43549311ab96`. Historical failure `Trusted_Default_Pair_Flag_Cannot_Override_Contradictory_Wire_Authorization` occurred at line 134 (Assert.True on the internal capture flag), before detector execution. The generic `NetworkBatch116120Context.Basic` replay fixture supplies synthetic headers but never sets `HttpBasicDefaultCredentialObserved`. Explicitly seed the flag in this isolated test only; do not broaden the shared fixture. Production `SensitiveTelemetryContracts.HasDefaultCredentialAuthenticationAttempt` already rejects contradictory singleton Authorization values and duplicate fields even with the flag set. Add four negative theory cases: non-Basic scheme, malformed Basic, empty field and duplicate redacted fields. Each asserts flag present, no match and no events. Existing redacted-authorization positive and negative controls preserved. No production source, profiles, thresholds, or exact-ID admission changed.

AUTHORED-UNEXECUTED: R118 suite 38 expected (34 historical + 4 new); cumulative target 795 (757 + 38). Full Windows population projected 14824 (14820 + 4); zero remaining historical failures is conditional on successful qualification and must be confirmed by full regression. Synthetic internal flag seeding tests contradiction policy, not capture provenance or real authentication. No raw TRX inspected or field-validation authority granted.

### M08.3 acceptance and packaging incident — 2026-12-01

Owner execution at `aa075946e27c164f3a869638061e43549311ab96` against documentation HEAD `713c750802e1ab3ebcb2f7cdcda20d8ad757468c`: cumulative **795/795 software PASS**, zero failures/skips, exit 0, 18 warnings, 207.228 s wall clock; documentation-only comparison PASS. External directory `M08.3-r118-20261201-145408`; TRX `m08.3-cumulative.trx`; owner-printed SHA256 `1643B8B9865845850AAB226E8DDCE6DB73B6B0DF9708F1F282346E8E4234B3DC`. Raw artifact not independently reviewed.

**Evidence packaging OPEN:** the streaming enumeration/hash/export pipeline attempted to read its own open integrity.csv and emitted FileReadError. The subsequent PASS line cannot establish packaging success. Preserve original incomplete manifest and execution evidence; compare the current TRX hash and parsed counters with the recorded receipt, materialize a snapshot of input files before writing a new manifest, exclude the new manifest itself, verify coverage and hashes, and explicitly fail on any read/write/mismatch. Do not silently overwrite the original manifest. A repaired manifest is retrospective and does not prove original hashes for other files. No software rerun needed if artifact reconciliation succeeds. Full Windows/CLI regression remains open; zero historical failures is a projection, not a measured result. No production or rule-specific evidence admission change.

### M08.3-E evidence packaging acceptance — 2026-12-01

Owner reran evidence reconciliation only (no software rerun). Source identity, original TRX SHA256 and 795/795 counters reconciled; all 11 inventoried files verified. Original failed integrity.csv preserved. Repaired manifest `M08.3-r118-20261201-145408/integrity-repaired-20261201-150112.csv`, SHA256 `42C285D435CCE7553F6FB0DB4B6670DC638B2C36512C8C92E2CC3C1C3A684B2F`. Original TRX SHA256 `1643B8B9865845850AAB226E8DDCE6DB73B6B0DF9708F1F282346E8E4234B3DC` unchanged. Software and evidence packaging both owner-reported PASS; the historical incident remains recorded above. The repaired manifest excludes itself and records retrospective hashes, not original hashes for every artifact. Raw files have not been independently reviewed; no exact-ID or live authority change.

### M09 — full regression acceptance plan (NOT EXECUTED)

Pin implementation `aa075946e27c164f3a869638061e43549311ab96`; verify documentation-only HEAD difference and clean detached worktree. Retain standard repository-relative build layout to avoid the known external-artifact fixture issue. Execute both unfiltered Windows and CLI test projects, preserve each attempt independently including failures, exact SHA, command, environment, stdout/stderr, TRX, exit code and counters. Windows expected 14824, no failed/skipped; CLI exact current population not established, require nonempty run and zero failures/skips, record actual population and reconcile against a reviewed inventory before claiming exact-population acceptance. Do not equate aggregate green tests with independent detection accuracy. Materialize input list and hashes before creating new manifest; verify complete inventory, SHA256 and sizes; no packaging PASS after read/write errors. No new implementation changes before this baseline gate. Warning backlog 18 remains separate.

### M09 full regression acceptance — 2026-12-01

Owner execution at `aa075946e27c164f3a869638061e43549311ab96` with documentation HEAD `923c37daac122eeef929b1ceaa866f763107b6ed`: Windows **14824/14824**, CLI **667/667**, zero failed/skipped, both exit 0. Standard bin/obj layout. Combined 15491 executed cases across suites, not unique detection rules. Windows wall 444.536 s, CLI wall 37.647 s. Evidence `M09-full-regression-20261201-150646`: Windows/regression.trx SHA256 `D311EE620FE9DB5F5BFC08EF3DF5E82DEE17D3E23AD5A620E2207CFE194F98E3`; CLI/regression.trx SHA256 `87D410AD2892D419185C622E3602842D473021606966345BCFB93842521E0454`. Manifest `integrity.csv` SHA256 `135F9412AA27BFE9D6183497A1EFD9CDF3CDDC3A09B87955859BDC6AD68C5F80`, 18 files verified by owner. Original 80 differential failures absent from the full run at the expected Windows population. Historical CLI 667/667 at 3b54c742b5b1d2bfafc2d25840a7dfa34ee46f65 is documented in ledger; GitHub compare reported 178 changed paths with no CLI test or linked industrial fixture changes. Count reconciled, exact test identities not compared. No independent raw TRX review, Linux rerun, field accuracy or rule promotion. Windows incremental compile does not prove zero warnings; 18 Windows previously reported plus 7 CLI warnings in this run remain. Next: warning and fixture-path cleanup as one bounded batch; retain baseline evidence.

## Evidence policy (effective now)

- Repository: implementation design/decisions, milestone acceptance ledger, machine-readable metadata and source references; original captures, TRX, logs, sensitive local paths and credentials remain outside version control.
- Operator external root: `G:\EngineeringEvidence\Carthago\TestResults`. Configure roots rather than hardcoding them into committed application code. Verify intended external volume and fail closed when unavailable; no silent C: evidence fallback. Directory junction preserves legacy paths. Source, active builds and dependencies stay local; temporary worktrees may be reused after source/clean checks.
- Owner migration: 94 Carthago files, 0.245 GiB, SHA256 verification and junction PASS; original backup retained. Post-migration six differential files accessible and hashed by owner, recorded in JSON. No automatic deletion, overwrite or promotion; keep unsuccessful attempts alongside passing retries.
- Each attempt gets unique timestamped run directory, full source SHA, exact test selector and command, exit code, TRX and test totals (including failures/skips), worktree path, summary JSON, SHA256 manifest, runtime/tool versions and warning/duration evidence where available. Save build/console logs where feasible. Preserve missing fields as missing, not inferred.
- Each implementation commit/batch records rationale, files, test additions and limitations (AUTHORED-UNEXECUTED); after owner execution update acceptance at the tested SHA, not at a later documentation SHA. Historical passes are not reruns. Keep projections distinct from measured full regressions.
- Owner transcript review is not independent raw TRX inspection, cryptographic source attestation, exact-ID admission or field validation. Existing exact-id-qualification.json and reviewed-execution-evidence.json are intentionally unchanged; only their established validator can admit appropriate rule-specific evidence. No synthetic aggregate test count establishes precision/recall.
- For future acceptance, include SHA256 values from external integrity.csv or an explicit manifest output. Do not copy raw files to GitHub. Verify receipts against actual artifacts before elevating provenance.

## Next authorized gates

1. M08.2 cumulative 757/757 PASS recorded; obtain the actual SHA256 from the external integrity manifest for artifact reconciliation.
2. M08.3 795/795 software and retrospective evidence packaging PASS recorded; proceed to M09.
3. Full Windows and CLI execution PASS; next warning cleanup (25 known diagnostics) and fixture resolution, followed by clean regression.
4. Dedicated R536 attribution fault injection, typed outcomes, trusted telemetry and bounded rate evidence; then controlled live capture. Manual GUI, clean restart, incident correlation and independent precision/recall still pending.

Documentation-only publication does not re-execute any source or test, certify runtime, or authorize production changes.
