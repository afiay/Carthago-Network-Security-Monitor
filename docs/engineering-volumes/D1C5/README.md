# Carthago — D1C5 engineering volume register

Status: historical documentation archive, prepared 2026-12-11. Not a release or native acceptance certificate.

The six owner-uploaded files contain 50 pages in total, including overlapping revisions. Two earlier retained variants are included separately; no PDF bytes were edited.

## Reading order

| Document | Pages | Scope |
|---|---:|---|
| [01-Recovery-Engineering-Volume.pdf](01-Recovery-Engineering-Volume.pdf) | 4 | Recovery proposal; candidate target 15,796, not executed at that revision. |
| [02-Recovery-Qualification-Volume.pdf](02-Recovery-Qualification-Volume.pdf) | 5 | Recovery qualification addendum; 15,796 passed, local seal pending at that revision. |
| [03-Recovery-Acceptance-Volume.pdf](03-Recovery-Acceptance-Volume.pdf) | 7 | Recovery-only local acceptance seal; native termination and D1 closure blocked at that revision. |
| [04-NQ1-Engineering-Record-uploaded.pdf](04-NQ1-Engineering-Record-uploaded.pdf) | 6 | Historical native ownership and shared correction; 15,821 managed; uploaded byte variant. |
| [05-R2-Engineering-Volume.pdf](05-R2-Engineering-Volume.pdf) | 5 | R2 managed qualification; 15,092 Windows plus 743 retained R1 CLI. |
| [06-Cumulative-Engineering-Volume-uploaded.pdf](06-Cumulative-Engineering-Volume-uploaded.pdf) | 23 | Cumulative engineering history; full NQ2 open at document cutoff. |
| [originals/04-NQ1-Engineering-Record.pdf](originals/04-NQ1-Engineering-Record.pdf) | 6 | Earlier retained NQ1 copy; exact digest matches E32 in cumulative report. |
| [originals/06-Cumulative-Engineering-Volume.pdf](originals/06-Cumulative-Engineering-Volume.pdf) | 23 | Earlier retained cumulative copy; extracted text matches uploaded variant, bytes differ. |

## Revision and byte identity

The four recovery proposal pages have identical extracted text to the first four qualification pages. The five qualification pages have identical extracted text to the first five acceptance pages. These are historical revisions, not independent test campaigns. The uploaded R2 copy matches the previously retained copy byte-for-byte. The uploaded NQ1 and cumulative copies have identical extracted text to their respective earlier retained versions, but different SHA-256 digests; preserve both variants. No visual equivalence or origin authentication is inferred from text equality.

See [manifest.json](manifest.json) for exact lengths and SHA-256 values. The earlier NQ1 variant is the one cited by the cumulative report as E32.

## Current scope beyond the PDF cutoff

Owner reported 207/207 guest deployment verification, and observed the desktop interface in VMW. The reported process terminated; the exit code and explicit CleanupCompletion outcome were not recorded. No full R2 native lifecycle acceptance or publication is established. The 15,835 combined managed inventory consists of 15,092 R2 Windows and 743 historical R1 CLI executions.

## Repository integration

Proposed path: `docs/engineering-volumes/D1C5/`. Include the index and manifest in the next authorized documentation commit; retain the raw engineering evidence on G:. The archive does not modify any local or remote branch. Check the target paths and current Git ancestry before committing. Do not mark the milestone fully accepted merely because these documents exist.

Future engineering documentation must be maintained alongside implementation, with cumulative updates, exact source identities, measurements, qualification results, incidents and unresolved gates.

## Revision 02 - 11 December 2026

[Native lifecycle addendum](07-R2-NativeLifecycle-Addendum.pdf) and [26-page cumulative revision 02](08-Cumulative-Engineering-Volume-Revision02.pdf) extend the historical volumes. The [independent acceptance receipt](D1C5-R2-FinalNative-IndependentAcceptance.json) records the successful disconnected idle-service observation; full NQ2 remains open. See [current native acceptance](../../08-operations/M10.4d.4-D1C5-R2-NativeIdleAcceptance.md). Original PDF bytes and original historical manifest remain unchanged. The package manifest covers the expanded documentation set.
