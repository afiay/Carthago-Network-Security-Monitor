# Carthago engineering closure policy — physical host and documentation

Effective owner direction: 11 December 2026. Applies to subsequent engineering milestones and the D2C closure. This is a documentation and qualification policy, not production release authorization.

## Required milestone deliverables

1. Record the exact predecessor commit/tree, scope, architectural decisions, implementation rationale, measured source delta and explicit exclusions.
2. Freeze named requirement/test identities; preserve original failed and successful evidence; distinguish reported execution from independent acceptance. Do not equate aggregate counts with identity reconciliation.
3. Qualify new or affected behavior on the physical Windows laptop using authorized controlled local fixtures and admitted dependencies. Retain unchanged earlier qualifications at their original scope rather than rerunning them solely for counts. Guest/VM provisioning, testing and transfers are suspended until the owner explicitly authorizes them again. Do not waive unmet native requirements.
4. Produce a standalone milestone engineering PDF and append measured results to the cumulative engineering volume. Use numbered vector figures, architecture and execution flows, logical memory/storage layouts, security boundaries, measured source-growth and regression statistics, and evidence references. Label estimates, logical diagrams, pending targets and unavailable measurements. Preserve older revisions; do not imply a new benchmark from a design ceiling.
5. Maintain Markdown architecture and operations records, frozen test inventory, redacted independent acceptance receipt, standalone PDF and cumulative PDF in the relevant development branch. Deliver the PDFs to the owner as downloadable files. Keep private raw captures, keys and sensitive host data out of Git.
6. Reconcile source and documentation identities, verify local seal, and independently verify the intended remote branch after authorized fast-forward publication. Record publication receipt. Do not update main without a separate integration/release decision. A milestone cannot close without both documentation forms and the applicable acceptance gates; blocked gates remain recorded.

## Physical host and storage boundary

- Physical Windows laptop is the primary qualification environment; do not start guest-machine work.
- Build, execute and stage new evidence on admitted internal C: NTFS. Verify identity, capacity and availability before execution. Use isolated worktrees and local fixtures. No broad live capture or external network activity is authorized by this policy.
- G: SanDisk USB suffered NTFS transaction-log/MFT write failures during D2C. Suspend new writes, build workloads and permanent transfers until separately admitted after backup and storage assessment. C: is interim evidence, not an approved replacement archive destination. Preserve the interrupted G: workspace; do not automatically repair or delete it.
- No installation, repair, guest work, native network test or regression rerun is authorized by the documentation update itself.

## Closure statuses

Use `AUTHORED`, `OWNER_EXECUTED`, `INDEPENDENT_ACCEPTED`, `LOCALLY_SEALED`, `PUBLISHED` and `BLOCKED` with the precise scope and evidence. Synthetic qualification does not confer operational provenance, calibration, reviewer authority or detection authority. Full NQ2 remains open. See [D2C acceptance](../02-architecture/M10.4d.4-D2C-Acceptance.md) and [consolidated D2 crosswalk](../02-architecture/M10.4d.4-D2-ConsolidatedReconciliation.md).
