# M10.4d.4-F — physical-host operational readiness (preflight)

Status: AUTHORED; operational campaign BLOCKED pending actual originals, independent review and outstanding NQ2. No native launch, capture, evaluator execution, guest operation, G: access or product modification authorized by this package.

## Baseline and rationale
E documentation commit `0904573269d5ec9541f8f6ca3c4afbc09d8e74d6`, tree `878567a8d8996510c330fa3b0ac1c67e577990b0`. R2 source commit `925defe677055be422c0e7d538b89ce3c7b8819c`, tree `1194bfc7cceca753c00b51b6ec3a25ef0eb78369`. Remote comparison returned eight descendant commits, only added documentation and six CLI production/test paths. No modification to native application files. The original C4 and E qualifications are not repeated. Historical Windows 15,092 plus CLI 796 = 15,888; zero new product test identities or source bytes.

Original B admission design section 10 requires real admitted originals and independent review before F. D2 consolidation explicitly leaves evaluator consumption and genuine review open. E preservation is bounded, not full raw C4 reconciliation. No assumption of available operational data, capture scope or independent human reviewer. Existing R2 native raw archive pin `0F9BA577901271C8EB358BDAC7EC4BE98F2C274A0B07E15CF9684EF18D478017`, original manifest 15/15, nested witness 11/11 (overlapping), 11 ordered observations. Idle stop 33.9834 ms; peak working set 86,007,808 bytes (historical run, not laptop measurement); zero packets; SourceTermination Unverified. E archive `6607500A31ED447B35ED45F2ED048742860603D9434FE3866A036841B7CC6317` matches original; three members. These records are preserved, not re-executed.

## Physical host preflight controls

| ID | Control | Evidence / restriction |
|---|---|---|
| F-P01 | Exact historical input pins | Native manifest, nested witness, ordered event sequence and E archive digest |
| F-P02 | Source continuity | Exact R2 and E Git object trees; R2 ancestor; only six expected CLI additions and added docs allowed |
| F-P03 | Internal storage | C: NTFS healthy, non-USB, >=2 GiB free for metadata preflight only; not a native execution budget |
| F-P04 | Resource and dependency metadata | Windows build/architecture, free/total RAM, physical adapter counts, Npcap service states and disk file hashes, installed .NET versions |
| F-P05 | Redacted receipt | Fresh C: workspace and hash-linked archive manifest; no adapter addresses, names, MACs, GUIDs or captured traffic |
| F-P06 | Authority | All flags false; no launch, configuration changes or network transmission; no new tests |

A disconnected adapter count is not evidence of isolation or authorization to capture. Disk hashes do not prove loaded module identity. Driver status is observational, no installation/start/stop. The prior 2 GiB storage threshold here is for metadata output only. Host identity is owner reported, not cryptographic physical-host attestation. Failure leaves a distinct local receipt when possible. No Git mutation or remote publication performed by preflight.

## Remaining mandatory gates

NQ2-01..03 scoped PASS only; 04,05,06,07,09 partial; 08,10 open. Preserve the prior accepted narrow observation, do not transfer a prior guest/lab scope to this physical laptop. If no approved isolated fixture is available, live cases remain blocked. Prior successful idle stop does not establish active callback/source termination, transition races, desktop cleanup order, separate consumer ownership or independent post-exit recovery.

ADM-09/18: concrete next development gap is exact evaluator consumption. Reuse existing canonical `ParserRateCorpus.ReadAndEvaluate(Stream, expectedSha256)` and synthetic governance without duplicating metrics. Plan a synthetic-only same-byte receipt boundary: immutable private bounded corpus bytes, independently pinned digest, explicit verified ledger/review binding, deterministic report digest, cancellation and no-clobber publication. Keep failed commit/evaluation attempts distinct; no operational authority. Exact API and frozen tests require a subsequent source review before coding. No new evaluator is proposed.

ADM-08/10/12/13/14/15/20: authentic source completion stream/lineage, rights, independent label evidence/trust, pre-evaluation freeze and actual originals remain open. No operational F run before their admission. Original C4 raw-report gap, V2 external approval 0/4 and G: storage recovery remain separate. No capture, active injection, external network use or guest testing is part of this package.

## Evidence and documentation

- `docs/02-architecture/M10.4d.4-OperationalCorpusAdmission.md` sections 5–10
- `docs/08-operations/M10.4d.4-D1C5-R2-NativeIdleAcceptance.md`
- `docs/02-architecture/M10.4d.4-D2-ConsolidatedReconciliation.md`
- `docs/02-architecture/M10.4d.4-E-PreservationAcceptance.md`
- `docs/08-operations/EngineeringClosurePolicy.md`
- Standalone pre-host PDF and cumulative Revision 08 draft accompany the runner; final host receipt and PDFs must be independently reviewed and published together before closure of the readiness scope. F operational remains blocked.
