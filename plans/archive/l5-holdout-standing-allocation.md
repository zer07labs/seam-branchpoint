# L5-holdout: the standing allocation (spec §12)

Wave L5-holdout of plan decision-lifecycle-2026-12. Brief: `.waves/decision-lifecycle-2026-12/briefs/l5-holdout.md`
and `REPHASE-ADDENDUM.md` (outside this repo). One-way door (format): green CI and one Fable format review.

## Goal
BP-13's standing holdout, the challenger split and thinning as an actuator-neutral primitive with no Changeset (owner
2026-12-04). decision-api is the actuator, and it builds its side (L5-config-da) from spec §12 and the golden alone.

## Sources read (not restated)
- seam-control-plane `docs/specs/decision-api-config.v3.md` § Flow domain, § Serving (#1020, merged): slots, ranges,
  precedence, unit choice.
- decision-cert `spec/decision-certificate.v1.6.md` §1.7 (bp2 draw, integer comparison); v1.7 §1.1–§1.2 (challenger).
- hub `branchpoint_bp2_bucket` golden (decision-api's vendored copy, sha256 ffefd0ef…): bp2 recomputed, matches.
- history D1, D6, D7, D8, D10 (`docs/history/seam-experiments/DECISIONS.md`).

## Phases
1. Python reference: `bp2_bucket`, `standing_check`, `standing_draws`, `standing_attestation`, `parse_attestation`,
   `standing_propensity`, the vectors builder and `verify`. Done.
2. TS reference, byte-identical output, and its `verify`. Done.
3. Tests in both references, with `PENDING_HUB_PIN` for the new file. Done.
4. Spec §12, §2 domain rows, the §11.8 note, DECISIONS D-L5H-1..7, and status. Done.
5. Full local gate, Fable format review, PR, CI, merge. Done when merged.

## Progress
- Phases 1–4 are on branch `l5-holdout-standing-allocation`.
