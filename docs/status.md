# Status

The live status of Branchpoint work items. It supersedes the `Status:` lines in the frozen design history
(`docs/history/seam-experiments/`, byte-identical and never edited), which recorded the state when that repo moved.

| Item | Status | Evidence |
|---|---|---|
| **BP-9** — runtime Allocation writer, `experiments[]` admission, erasure `unit_tags` | **SHIPPED** (history `plans/branchpoint.md:868` still says TODO) | seam-runtime #1654 (`d707744`, release 0.77.0, merged 2026-11-09); #1663 (`3bcd9aa`, `bp2-tag` domain prefix on the sealed `unit_tag`, release 0.78.0, merged 2026-11-10); #1664 (`3466720`, experiments `v:2` reader, release 0.79.0, merged 2026-11-10) |
| **L1-bp** — `ASSIGNER_DECISION_API`, lifecycle projection, reserved Gate point id, 0.3.0 reader rule (spec §11) | this repo, unreleased (SDK 0.3.0) | `plans/l1-bp-decision-api-assigner.md` |
| **BP-13 / L5-holdout** — standing holdout + challenger split + thinning as an actuator-neutral primitive (spec §12); no Changeset (owner 2026-12-04); decision-api is the actuator | contract here; vectors pending the hub L5 train; decision-api side is L5-config-da | `plans/archive/l5-holdout-standing-allocation.md`, DECISIONS D-L5H-1..7 |
| **BP-17** — downstream erasure purge by `unit_tag` | amended by the deletion contract: the evidence wait never defers a subject erasure | [`docs/erasure.md`](erasure.md) |
