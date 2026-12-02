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


### M10.2 — Core frame disposition attribution (AUTHORED-UNEXECUTED)

Implementation `8e42400d0668855afd39cd83a6814d4667ad1c9a`, parent acceptance checkpoint `637fca597e5d9ce7c3b263cb7d1d6d2060df0206`, prior qualified source `74f318ee890257b47971a9643ccfd2376fa31c81`. Nine changed source/test/runner files. No detector, profile, frozen test input, or existing test identity changes.

The shared processor previously returned null for empty, unsupported, rejected, policy-excluded and internally faulted input, and retained a record after application inspection exceptions. The new PortableFrameOutcome attaches one of 16 dispositions at the existing control-flow branches: `RecordProduced`, `RecordProducedWithApplicationFault`, `EmptyFrame`, `UnsupportedLinkType`, `LinkHeaderRejected`, `LinkInspectionLimit`, `UnsupportedNetworkProtocol`, `NetworkHeaderRejected`, `FragmentExcluded`, `NetworkInspectionLimit`, `ArpHeaderRejected`, `UnsupportedArpFormat`, `UnsupportedArpOperation`, `UnsupportedTransportProtocol`, `TransportHeaderRejected`, `InternalProcessingException`. Link/IP/transport helpers retain their original nullable-return overloads, with an additional out rejection reason at actual rejection sites. IPv4/IPv6 fragment exclusions and inspection depth limits remain explicit non-fault dispositions. ARP header length, unsupported format and unsupported operation remain distinct. Header rejection may mean malformed, truncated or otherwise unaccepted input, not a proven decoder defect. No new byte acceptance/rejection predicates.

PortablePacketProcessor.ParseFrame delegates to ObserveFrame and returns the same record/null value; no duplicate decode. Outer caught exceptions become InternalProcessingException, and caught application inspection exceptions (including existing SSH and certificate catches) set RecordProducedWithApplicationFault if a record survives. Logging and record preservation remain unchanged. The incomplete-IP flag describes a returned IP record with incomplete captured IP bytes, not a protocol-wide completeness certificate. Nested inspector false returns and internal catches remain outside this attribution scope; no claim of full application protocol attribution. A caught application exception can reflect invalid input, processing code or an injected dependency; it is not automatically an eligible R536 failure.

PacketHandler uses the typed core API for live Npcap observation. The adapter validates record/disposition consistency; actual core result is attached to the original coarse observation, not counted as another packet. Legacy Parsed includes both record dispositions; ProcessorReturnedNoRecord includes caught core faults and rejections; escaped exceptions still follow the old legacy error path. NpcapParserDiagnostics retains a bounded dictionary of known enum counts and incomplete-IP count under its existing lock, snapshot copies are read-only, no payload/message/record retained. Missing raw data and escaped exceptions have no core disposition. Core count sum must be interpreted as a secondary breakdown, not added to CompletedObservations. Diagnostics are not trusted evidence and R536 remains fail-closed.

25 new Facts cover empty/unsupported/rejected headers, VLAN and IPv6 limits, IPv4/IPv6 fragments, ARP format/operation, UDP length, record compatibility, incomplete IP, injected outer display fault and inner UDP clock fault, adapter consistency, coherent snapshots and concurrent accounting. TLS/SSH catch annotation is source-reviewed, not independently fault-injected. The injected inner fault exercises application control flow, not a particular protocol decoder failure. No performance or live-driver qualification. The existing parser API and CLI consumers are protected by full regression; no fresh Linux test.

Acceptance: CoreParserAttribution profile requires verified M10.1 baseline manifest, clean detached source, full nonincremental Release warning-as-error Windows 14867 (14842 + 25) and CLI 667, zero failed/skipped, no removed identities, exactly 25 new identities from PortableFrameOutcomeTests, no CLI changes, verified external evidence manifest. No external-layout rerun because fixture resolution is unchanged. Current source inspection only; local build and PowerShell execution pending. Next: specify genuinely eligible per-protocol attempts and fault semantics, then bounded monotonic windows. Do not feed core diagnostics to R536 or promote the rule.


### M10.2 — accepted standard-layout regression

Owner execution at `8e42400d0668855afd39cd83a6814d4667ad1c9a`, documentation HEAD `627427c7a21d33704ae22e1462159fad78ce053d`: **14867/14867 Windows, 667/667 CLI**, 15534 total cases, zero warnings/errors and zero failed/skipped. Both build/test exits 0. Windows identities missing 0/new 25/unexpected 0; CLI identities missing/new/unexpected 0; zero indistinguishable rows. Evidence `M10.2-core-parser-attribution-20261201-221756-c8b184f9`, 37 files verified; manifest SHA256 `93FB76136A8A8753D217F5F7405D31E67BAF4816DCFDAB52F83E657A9FB47E9E`.

- Windows: TRX SHA256 `CCE1E5CDD2C3F37C7DAA5ED1AB6C5DEADDF0EDD999EE3CDBE9A0BB0225E357A0`; build 101.235 s, test 270.416 s.
- CLI: TRX SHA256 `B6463FEA08CA552DC1A4AF180B6900EEDED372FAE9400BF915FE520C14B89D4A`; build 5.488 s, test 6.962 s.

External layout not rerun. Raw evidence not independently inspected. Core attribution software acceptance does not qualify individual protocol inspectors, live capture, performance or trusted R536 rate evidence. R536 remains fail-closed. Prior baseline preserved.


### M10.3 — bounded monotonic observation windows (AUTHORED-UNEXECUTED)

Implementation `ebd7825d5ffcd829a8ba8c792b90b4c071daf88f`, parent acceptance checkpoint `bfbff44c8b776fccb9a2362ba491c86128ea37d5`, prior qualified source `8e42400d0668855afd39cd83a6814d4667ad1c9a`. Four changed source/test/runner files. No detector, profile authority, frozen fixture or existing test identity changes.

The Npcap diagnostic owner now assigns a strictly increasing completion-admission sequence under its existing lock and updates a bounded ParserObservationWindows accumulator. Fixed half-open five-minute intervals align to owner creation, measured with TimeProvider.GetTimestamp rather than packet timestamps or wall-clock time. An observation at the boundary belongs to the next interval. Snapshot reads also advance interval closure. Retain the active counts and at most one immutable latest closed interval; no packet history, payloads, exception details, background timer or persistence. Long gaps report skipped intervals rather than inventing zero populations; older closed intervals are replaced. Empty current interval means no admitted observations, not proof of no network traffic. Closed means elapsed interval, not native capture completeness.

Each admission increments exactly one adapter outcome; optional core disposition and incomplete-IP record count are secondary, not additional observations. WithoutCoreDisposition explicitly counts missing attribution. Downstream post-parse exceptions remain separate cumulative diagnostics. Validate session identity, next sequence, known enum values, compatible adapter/core disposition, incomplete-record consistency, timestamp monotonicity and counter limits. A rejected admission or reversed clock permanently invalidates that window stream for the owner, freezes further window admissions, increments rejection count on rejected observations, and does not stop legacy cumulative counting or publication. New owner starts with independent origin and sequence. Widen timestamp subtraction and use decimal interval arithmetic. The production duration is a diagnostic configuration choice, not a calibrated alert threshold.

The admission sequence identifies completed calls to this owner, not native packet sequence numbers. Synthetic repeated or missing sequence tests exercise the accumulator API; repeated physical frame deliveries entering the owner with newly assigned sequences cannot be recognized as duplicates. No capture-loss detection, delivery completeness, deduplication of wire retransmissions, per-protocol eligible denominator, rate calibration, or source-attested detector evidence. SequenceAndClockConsistent indicates the accumulator's internal admission checks have not failed, not independent evidence authenticity. Clock regression invalidates snapshots even without new traffic. Native lifecycle and overhead under load remain unmeasured.

Twenty new Facts cover initial state, half-open boundary, snapshot-driven closure, long gaps, immutable closed snapshots, repeated sequence, missing sequence, wrong session, reversed clock at admission and snapshot, extreme timestamps, invalid enum, inconsistent adapter/core, invalid completeness flag, secondary population reconciliation, separate owners, concurrent owner admissions, legacy count continuity after invalidation, constructor validation and five-minute integration. No physical-driver restart or clock anomaly reproduced in live capture. Existing M10.2 protocol-inspector attribution follow-on is still open; M10.3 is diagnostic infrastructure only. R536 remains fail-closed.

Acceptance profile ParserObservationWindows requires verified accepted M10.2 manifest and clean detached source, full nonincremental Release warning-as-error Windows 14887 (14867 + 20) and CLI 667, zero failed/skipped, no removed identities, exactly 20 new identities from ParserObservationWindowsTests, no CLI changes, verified external evidence manifest. No external-layout rerun because fixture resolution is unchanged. Current source inspection only; Windows compilation and qualification pending.


### M10.3 — accepted standard-layout regression

Owner execution at `ebd7825d5ffcd829a8ba8c792b90b4c071daf88f`, documentation HEAD `4a4fab49efc7d1a8241a62b559e8c17af83d6a8f`: **14887/14887 Windows, 667/667 CLI**, 15554 total cases, zero warnings/errors and zero failed/skipped. Both build/test exits 0. Windows identities missing 0/new 20/unexpected 0; CLI identities missing/new/unexpected 0; zero indistinguishable rows. Evidence `M10.3-parser-observation-windows-20261201-223959-831eefdc`, 37 files verified; manifest SHA256 `51AC6A2DEF1141DD9A3ED3FF132C4FC70B580B45AD852882CA0FF9806A9CFA45`.

- Windows: TRX SHA256 `45959A0532ED8CBA764BA82FE6BEE98591728DD39214D1DD3977E1DA9D62FE0C`; build 99.395 s, test 292.969 s.
- CLI: TRX SHA256 `990E8C2E4356FA4C9CDE7C75133E9209F80325E663BF3A717B15EE9791627842`; build 7.327 s, test 7.438 s.

External layout not rerun. Raw evidence not independently inspected. Completion-window software acceptance only; no physical deduplication, capture completeness, decoder eligibility, calibration, field accuracy or R536 authority. Prior baseline preserved.


### M10.4 — experimental diagnostic rate comparison (AUTHORED-UNEXECUTED)

Implementation `de2b985c0d4d11074e2bcf5724eb559466621693`, parent acceptance checkpoint `95370b1f9bf0141218a6a33e29603ea461f66e49`, prior qualified source `ebd7825d5ffcd829a8ba8c792b90b4c071daf88f`. Four changed source/test/runner files. No detector, profile authority, frozen fixture or existing test identity changes.

The new ParserRateDiagnostics computes the descriptive share of caught core-processing fault dispositions (InternalProcessingException plus RecordProducedWithApplicationFault) among all completed core-attributed observations. This broad population includes unsupported traffic, intentional exclusions and rejected headers in the denominator, not numerator. It is not a protocol-specific decoder failure probability, and exceptions can reflect invalid input or other processing dependencies. Incomplete-IP counts are reconciled but do not assert complete decode. Reject incomplete attribution, open intervals, unknown or numeric enum aliases, negative or inconsistent populations, incompatible adapter/core accounting, impossible incomplete-record counts, and fewer than 100 observations per closed window.

Compare each valid closed interval to the pooled counts of six preceding contiguous valid intervals (not the candidate itself). Retain six aggregate count pairs and the latest comparison only. Use widened decimal population sums and share-difference arithmetic; compute Wilson score bounds with z=1.959963984540054. Experimental elevation requires at least four caught faults, an increase of at least two percentage points, and current lower bound strictly greater than pooled baseline upper bound. These are engineering-selected demonstration parameters, not statistically calibrated detection thresholds. Packet observations are correlated and composition-dependent; Wilson bounds are descriptive here, not a coverage or significance guarantee. A non-elevated interval rotates into the baseline; an elevated interval clears it without immediate training on that candidate. This is not a guarantee against contamination, particularly during sustained anomalies. Reset after missing attribution, inadequate exposure, invalid accounting or interval gaps. Sticky stream invalidation cannot be cleared by a gap. Do not compare across sessions.

Integrate on existing window rotation (not a per-packet statistical calculation). Repeated snapshots do not reconsume a closed interval. Multi-interval jumps reset baseline; gap status identifies the last skipped index. Invalid sequence/clock state suppresses the diagnostic comparison. No raw packets or exception text retained, no timer or persistent history, no trusted evidence creation. All legacy counters and record delivery preserved. R536 remains fail-closed. No evidence of actual capture completeness or per-protocol eligibility.

31 new Facts cover warm-up, exclusion of candidate from training, stable/zero shares, minimum fault count and absolute difference, exact two-percentage-point boundary and just below it, overlapping Wilson bounds, weighted and bounded baseline, elevated candidate reset, low/empty exposure, missing attribution, outcome taxonomy and invalid accounting, gap/duplicate interval reset, sticky invalidation including after gap, widened extreme counts, and actual observation-window integration. No field calibration, representative trace independence, throughput benchmark or native capture claim.

Acceptance profile ParserRateDiagnostics requires verified accepted M10.3 manifest and clean detached source, full nonincremental Release warning-as-error Windows 14918 (14887 + 31) and CLI 667, zero failed/skipped, no removed identities, exactly 31 new identities from ParserRateDiagnosticsTests, no CLI changes, verified external evidence manifest. No external-layout rerun because fixture resolution is unchanged. Current source inspection only; Windows compilation and qualification pending. Follow-on before producer activation: qualify individual decoder eligibility/fault semantics, use independent benign and fault-injected representative traces with correlated-observation safeguards, assess false-positive/recall and calibration, and establish producer/session provenance.


### M10.4 — accepted standard-layout regression — 2026-12-02

Owner execution at `de2b985c0d4d11074e2bcf5724eb559466621693`, documentation HEAD `d4b0883ca96712275b278e23be8cace6c4f3b349`: **14918/14918 Windows, 667/667 CLI**, 15585 total cases, zero warnings/errors and zero failed/skipped. Both build/test exits 0. Windows identities missing 0/new 31/unexpected 0; CLI identities missing/new/unexpected 0; zero indistinguishable rows. Evidence `M10.4-parser-rate-diagnostics-20261202-104653-79874fde`, 37 files verified; manifest SHA256 `27C62AB4ED01B9897F47F1DC43F21B312C9B2BA4CE81BCFFA02C8B1F07D44140`.

- Windows: TRX SHA256 `CFD4EDB9196935D1A3C0C6DF5DCD9BCDD8AB3439D36524DC1709991950BDF761`; build 97.952 s, test 254.932 s.
- CLI: TRX SHA256 `A2470F1D4C2C01A7EF2EE550B12ACD7592795439EA6D8DC1CD616906C9EC1722`; build 4.955 s, test 9.719 s.

External layout not rerun. Raw evidence not independently inspected. Experimental diagnostic software acceptance only; per-protocol eligibility, representative independent calibration, capture completeness, producer provenance and R536 remain open. Prior baseline preserved.

