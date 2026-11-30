# Subject erasure and Branchpoint

How a subject erasure (seam `docs/design/subject-erasure.md`, the deletion contract) meets what this repo defines: the
`branchpoint.v1` contract, the attested SDKs and the lifecycle projection (spec §11). It states what Branchpoint holds,
and the one alignment the deletion contract asks of it (§9, *seam-branchpoint and seam-learning*, item 1).

## The rule

**A subject erasure is never deferred by the experiment-evidence wait.** The wait that keeps an experiment's rows
until its evidence hold releases (plan 49 OD-10), and the downstream `unit_tag` purge that waits for an experiment's
final evidence (BP-17, `docs/history/seam-experiments/plans/branchpoint.md:1152-1156`; seam-runtime
`docs/runbooks/gdpr-erasure.md`, Step 5), is a **retention rule for experiment evidence, not a legal ground**. Under the
deletion contract it never holds a subject's data beyond the response window (subject-erasure.md §7, *Experiment
evidence holds*). Only a legal hold defers an erasure, and only a recorded, legally justified exception narrows it
(§7 table). Certification convenience is never an exception (§7).

What changes from BP-17's text (which is about the runtime's sealed rows and their Iceberg copies): "for a Live experiment, the purge waits for its final evidence" no longer holds past
the response window. If an experiment's final evidence is not out in time, the purge runs anyway; the experiment's
evidence stays reproducible from the counts recorded on its evidence document (BP-17 *Approach*), and an analysis that
meets a purged tag on an allocated row refuses `unit_tag_purged` rather than degrading. An erasure inside an attempt's
window is counted, never refused (subject-erasure.md §7, §9 decision-cert).

## What Branchpoint holds

| Where | What | How long | Erasure |
|---|---|---|---|
| SDK `evaluate()` (both ports) | the raw unit string | the call only: hashed into the bucket and `unit_tag`, never stored | nothing to erase |
| SDK upload buffer | signed receipts carrying `unit_tag` (an HMAC of the unit, spec §3), never the unit | until the next accepted upload, bounded (10 000: `receipt_buffer` in Python, `maxReceipts` in TS) | nothing durable; a process restart drops it |
| Collector → `bp_*` tables | attested receipts and outcomes (`unit_tag`, `receipt_id`) | seam-connectors' own retention (history `plans/attested-sdk.md:255`, D-109) | not this repo's leg. BP-17's purge recomputes the runtime's **bp2** tags; attested `bpa1` tags are keyed by the tenant-held `salt_e` and are not covered by that recompute. Whatever leg erases them follows the rule above |
| Lifecycle projection (spec §11.1) | experiment, attempt and point ids, rate, state, revision | the CP's record | no subject data: nothing to erase |
| Golden vectors, references | synthetic units only | permanent | not personal data |

The SDKs therefore hold nothing a purge must wait on, and the projection is not personal data. Both SDK test suites
pin the first two rows: after evaluations and an accepted flush, no raw unit is reachable from the client and the
upload buffer is empty (`sdk/python/tests/test_erasure.py`, `sdk/ts/test/erasure.test.ts`). Their limits: the Python
walk does not enter functions, closures, classes, modules or thread frames, and does not look inside `bytes`; the TS
heap snapshot truncates strings at 1024 characters and does not include Buffer contents. A unit kept in one of those
places would go undetected.

## Lifecycle exploration

The decision lifecycle's draw is keyed by `decision` units (decision ids or business-event digests), never by
subject (spec §11.1, §11.5). Its salt is revealed only after the close barrier and only to the issuer; a reveal does
not make joined evidence anonymous, so the deletion contract assesses what survives erasure (ids, digests,
small-group certificate counts; subject-erasure.md §5). None of it is held in this repo.
