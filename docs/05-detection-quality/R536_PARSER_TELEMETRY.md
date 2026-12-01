# R536 — Parser telemetry engineering and qualification

## Status and source traceability

M09.3-4 is the accepted software baseline at `c1da921cd38b9f4b1b913c7103f6db94fda67c12`: 14830 Windows, 667 CLI, 67 repeated external-layout cases, zero warnings/errors and zero failed/skipped. Local evidence package `M09.3-4-cleanup-20261201-200145-93969d41` verified 50 files; see the recovery receipts for reported digests. M10.1 implementation `74f318ee890257b47971a9643ccfd2376fa31c81` is owner-reported software-qualified. R536 remains fail-closed with `PARSER_FAILURE_RATE_TRUSTED_WINDOW_UNAVAILABLE`. No rule promotion, exact-ID admission or field-accuracy claim.

## Problem definition

A capture adapter may fail to acquire raw frame data, a shared packet processor may return no record, a processing exception may escape, or a later enrichment/publication step may throw. A single aggregate error counter does not distinguish these conditions. A null record is not proof of malformed input, unsupported protocol or a decoder failure; an escaped processor exception may originate in non-decoder processing. ETW is a record producer rather than this raw-packet adapter. A count of completed adapter observations is not yet a protocol-specific eligibility denominator or a calibrated time-window baseline.

## M10.1 — implemented scope

`PacketHandler.ObservePacket` separates raw extraction from core processing without changing its existing public ParsePacket/ParseFrame contracts. The cached frame delegate avoids capturing the PacketCapture callback parameter in a closure. Each completed Npcap adapter observation has one of five coarse outcomes:

| Outcome | Meaning | Eligible as verified protocol parser failure? |
| --- | --- | --- |
| Parsed | Processor returned a TrafficRecord | No |
| MissingFrameData | Extraction returned no data | No |
| ProcessorReturnedNoRecord | Processor returned null; cause unknown | No |
| AcquisitionException | Exception escaped raw extraction | No |
| ProcessorException | Exception escaped shared processing; origin not established | No |

PostParseExceptions is a separate secondary diagnostic, incremented after a successful parse if downstream work throws. It is not added to the completed-observation population. Empty arrays retain their original processor handling. Existing service-lifetime PacketsParseErrors counts acquisition plus processor exceptions; NpcapPostParseErrors remains separate. These legacy counters retain their existing reset behavior.

Each Npcap start creates a diagnostic owner bound to the existing registry session GUID. A callback captures that owner under the lifecycle lock, then records its outcome on the original instance. A completion already in progress on the old instance cannot mutate the replacement instance's counters. Stop detaches the owner from the service. StatsSnapshot.NpcapParserSession is null without an attached Npcap owner (idle/stopped/ETW); owner presence does not prove native delivery, successful start, or capture availability. Session diagnostics are independent of ResetStats. This is not a guarantee against callbacks that first arrive after a native-device reuse, and that lifecycle case needs live qualification.

The owner stores only six counters and a session identifier, protected by a lock for coherent snapshots. The snapshot is immutable data; CompletedObservations uses a widened decimal sum of the five mutually exclusive counts. No frame, address, payload, record or exception message is retained by the diagnostic owner. The transient adapter result carries the original exception only for existing logging behavior, which is not changed. No trusted evidence object is emitted, and the public snapshot is not an authentication boundary.

## Software acceptance

Twelve new Facts in NpcapParserDiagnosticsTests exercise missing frame data, parsed frame/record preservation, ambiguous null, empty array, escaped processing fault, acquisition classification, outcome reconciliation, immutable snapshots, separate owners, concurrency, invalid outcome rejection and idle/headless behavior. Fault injection is at the helper/adapter boundary; the acquisition case constructs an outcome from a synthetic exception, not an actual failing native GetPacket call. The owner isolation test is a model-level test, not a real restart/capture-device test. The idle headless test exercises the service's public diagnostic snapshot path. No protocol-decoder malformed-input classification, real capture or calibrated alert behavior is proven by these tests.

The NpcapDiagnostics profile in scripts/verify-regression-cleanup.ps1 verifies the accepted M09 manifest and source, uses nonincremental Release warning-as-error builds and full unfiltered Windows/CLI runs, and compares TRX case identity and multiplicity. Required Windows 14842/14842 (14830 + 12), CLI 667/667, no missing historical identities, exactly 12 additional cases from the new suite, no CLI changes, zero failures/skips/warnings, evidence package verification. The existing external-layout cleanup result remains historical at its own SHA; that subset is not rerun by this profile because no fixture layout changes are introduced. Record this as a standard-layout regression, not a new layout qualification. Preserve all failed attempts. No local Windows compilation or PowerShell execution at the new SHA has occurred.

## Subsequent engineering gates (not implemented)

1. M10.2 — Audit the shared processor and protocol decoders. Identify explicit successful, unsupported/ineligible, skipped, malformed/truncated and internal-failure outcomes only at the responsible parsing boundary; document each denominator. Verify exception attribution and preservation of existing parser semantics using independent positive, negative and fault fixtures. Do not equate null with any of those subcategories.
2. M10.3 — Design bounded session-scoped windows. Use a monotonic processing-time clock, fixed maximum storage, explicit observation identity, duplicate handling, restart isolation and completeness/overflow reporting. Test boundary, out-of-order, duplicate, stale and concurrent observations. No anomaly decision from incomplete or ambiguous populations.
3. M10.4 — Calibrate rates and baseline selection. Define eligible attempt count, unique attributable failures, minimum exposure, baseline age and sample count, expected maintenance/replay exclusions, missing-data behavior, and measured false-positive/recall controls. Thresholds require evidence rather than arbitrary numerical promotion.
4. M10.5 — Introduce immutable producer-owned evidence and validate provenance against the active capture session; no authority from packet text, synthetic DTOs, cumulative stats or generic exception strings.
5. M10.6 — Integrate the trusted producer with R536 and RuleEngine only after prior gates. Preserve fail-closed behavior on missing, stale or invalid evidence; test cooldown and suppression, detection journal linkage, structured evidence redaction and rule configuration compatibility.
6. M10.7 — Controlled live lab validation: demonstrate native acquisition, parser outcomes, known injected failures versus benign/unsupported input, actual session restart, independent rate reconstruction, incident correlation, and measurable precision/recall. Keep synthetic software acceptance separate from field evidence and release admission.

The registered rule ID and existing precision profile remain unchanged throughout M10.1. No further detector should consume the coarse diagnostic snapshot as trusted rate evidence.

### M10.1 — accepted standard-layout regression

Owner execution at `74f318ee890257b47971a9643ccfd2376fa31c81`, documentation HEAD `d1438fdaa08dd6c8d0a217f04d2d00b5dfc2c1dc`: **14842/14842 Windows, 667/667 CLI**, 15509 total executions, zero warnings/errors and zero failed/skipped. Both clean warning-as-error build and test exits 0. Windows identities missing 0/new 12/unexpected 0; CLI identities missing/new/unexpected 0; zero indistinguishable rows. Evidence `M10.1-npcap-diagnostics-20261201-215215-ac68ac6e`, 37 files verified; manifest SHA256 `9874068EE59A41D2C30A2C784AB9CC868222BB785349A1D5CCC07E413C7E9331`.

- Windows: TRX SHA256 `8356F2C825DC4D27B836253EF97478344CCE2E54C57B246E83010F1F0C4CE2A2`; build 109.25 s, test 311.815 s.
- CLI: TRX SHA256 `5A1571E4333DA854CB3FA5C28087B1D64D58A5A561D4C24799F31FA3BEFF5C3F`; build 6.417 s, test 7.348 s.

External layout not rerun. Raw artifacts not independently inspected. Synthetic adapter diagnostics acceptance only; native capture, actual restart, protocol-decoder attribution, bounded rates and R536 remain separate. R536 remains fail-closed. Prior M09 baseline preserved.

