# L1-bp — `ASSIGNER_DECISION_API`, the lifecycle projection, reserved Gate point ids, reveal rule

Wave unit **L1-bp** of `/waves decision-lifecycle-2026-12`. Brief:
`<workspace>/.waves/decision-lifecycle-2026-12/briefs/l1-seam-branchpoint.md`. Sources read: integration
plan r10.1 (`INTEGRATION-PLAN.md`) §4.4 (lines 1219–1314), §5.1 (1749–1812), §4.6 contract matrix (1625–1643), §8 L1
seam-branchpoint row (2109); seam `docs/design/subject-erasure.md` §7 (354–378) and §9 "seam-branchpoint and
seam-learning" item 1 (466). **One PR.** Merge gate (K0 lifted): CI green, then ONE fresh Fable format review of the
contract commit (P2) given the diff and the cited sources, blocking findings fixed, the rest noted in the PR body.

## Context

The decision lifecycle's exploration split is drawn by **decision-api** (bp2 over the assignment unit, salt derived
from a per-(tenant, env) key `K_x` it never stores, committed at READY, revealed after the close barrier). Branchpoint
does not assign it; it holds a **read-only projection** so the CP and console can show it as an experiment-shaped
evidence view. Today `branchpoint.v1` has only `ASSIGNER_RUNTIME = 1` and `ASSIGNER_SDK = 2`
(`proto/branchpoint/v1/branchpoint.proto:36-42`; spec `docs/spec/branchpoint-v1.md` §3 *runtime-assigned* and §8
member list `assigner (sdk|runtime)`). The plan's claim that "the TS SDK has a no-assignment path only for `runtime`
(`sdk/ts/src/evaluate.ts:181`)" is true (`evaluate.ts:182`), but it does **not** mean an old SDK would assign an
unknown assigner: both SDKs read an unknown enum string as `unspecified` (spec R8.10; `sdk/ts/src/document.ts:160`
`pick(...)`; `sdk/python/src/seam_branchpoint/document.py:112` `_ENUMS`), and `unspecified` is fail-soft row 7
`config_invalid` (`evaluate.ts:80`, `evaluate.py:99`). So released SDKs (0.2.0) already refuse — this plan pins that
with tests first (the L1-D barrier), then adds the contract.

Facts that shaped the plan, verified this session:
- **No SDK codegen.** Both SDKs hand-parse the §8 JSON document; nothing is generated from the proto. The brief's
  "regenerated SDKs" means: the SDK readers and their tests change; there is no generated code to regenerate.
- **No reserved point-id vectors exist anywhere** (`git grep seam.gate.point` over decision-api, seam-control-plane,
  seam-runtime, seam, decision-cert: no hit). This repo is the neutral contract, so it produces them (both references,
  byte-identical); CP P1 and the runtime vendor them through a later hub pin.
- **Golden pins.** `contract/golden-manifest.json` pins 8 groups, incl. `sdk_document_golden.json`. Editing a pinned
  file needs a hub re-vendor (a cross-repo write). So this plan **adds new, unpinned golden files** (checked by
  `SHA256SUMS` and both references, not by `golden_gate.py`) and never edits a pinned one. The hub pin of the new
  files is the L0.5-hub unit's job (reported, not done here).
- **`branchpoint_bp2_bucket` is not vendored here** (manifest groups at `contract/golden-manifest.json:13-119`: only
  bpa1, unit_tag, sdk_*, workload_cert, receipt_*). This repo's part of that §4.6 row is the spec statement that the
  lifecycle draw is bp2 (runtime-owned, decision-api lifecycle additions), never `bpa1`, and that no SDK computes it.
- **BP-9 shipped**: seam-runtime #1654 (0.77.0, BP-9 Allocation writer), #1663 (0.78.0, `bp2-tag`), #1664 (0.79.0,
  experiments v:2 reader). The stale `Status: TODO` is at
  `docs/history/seam-experiments/plans/branchpoint.md:868`, which is byte-identical history and must **never** be
  edited (`CLAUDE.md`). The refresh therefore lands as a live status file that supersedes it.
- **ID collision to avoid:** in decision-api's v2 Gate spec `attempt_id` is the Seam decision id per Gate call
  (`decision-api@l05a-gate-response-v2 docs/specs/decision-api-gate-response.v2.md:97`). The plan's projection
  "attempt id" is the **lifecycle (certification) attempt**. The projection names it `lifecycle_attempt_id`.
- decision-api names the exploration arms `explore` / `control` (`v2.md:214-215`, closed set); the plan's storage
  shape says "arms `model` vs `interim`". One name per arm across the system: the projection uses `explore`/`control`
  with the plan's meaning documented (explore = the model's option executed; control = the interim rule). DECISIONS.
- Input grammars for the point-id mapping, so `"\n"` framing is unambiguous: flow `^[A-Za-z0-9_-]{1,128}$` (seamd
  `valid_flow_id`, `seam-control-plane/src/core/flows-registry.ts:64`), env `^[a-z][a-z0-9-]{0,31}$` (spec §3), domain
  `^[A-Za-z0-9._:-]{1,128}$` (decision-api id grammar, DECISIONS G12). None admits `\n`.

## Phases

### P1 — Old-reader refusal tests (L1-D barrier)
- **Risk:** simple
- **Status:** DONE (2 verify rounds; null-assigner case and full OF row coverage added in round 2)
- **Delivers:** tests, against the **unchanged** SDK code, proving each SDK port (Python core, TS core, both
  OpenFeature providers) refuses an experiment with `assigner: "decision_api"` fail-closed and never assigns.
- **Depends on:** —
- **Files:** `sdk/python/tests/test_lifecycle_projection.py` (new), `sdk/ts/test/lifecycle_projection.test.ts` (new);
  no fake change: TS `FakeExperiment.extra` overrides any member (`sdk/ts/src/fake.ts:52-53,74`); Python
  `experiment_json` takes `assigner: str` (`_fake.py:149`) and always writes `salt_hex` (`:157`), so case (b) deletes it.
- **Approach:** build a signed document through the existing fake (so the full verify → parse → evaluate path runs)
  holding a sibling ordinary `sdk` experiment plus `decision_api` experiments: (a) live, valid salt and arms →
  `config_invalid`; (b) no `salt_hex` (the projection carries none) → `salt_absent`; (c) paused → `paused`. Each:
  default value, propensity 1.0, no receipt, no `seq` consumed, `stats()` counts the reason; the sibling still assigns
  and receipts. OpenFeature: `bp_reason` = the reason, no `variant_id`/`receipt_id`/`evidence_grade` in
  `flag_metadata` (a default carries `bp_reason` and `experiment_id` only, never `propensity`,
  `openfeature/__init__.py:80-88`). Tests only — no SDK source change in this phase; that is the point (it proves 0.2.0 behaviour).
- **Edge cases:** an `assigner` that is a non-string (number/null) → also `unspecified`; lookup by `decision_point`
  as well as `key`.
- **Acceptance:** both new test files pass with `git diff --stat` showing no change under `sdk/*/src/`; each of (a)(b)(c) asserts reason, `receipt == false`/no receipt uploaded, unchanged chain `seq`,
  and a still-assigning sibling.
- **Tests:** as above, in both ports, plus the OF provider resolve in both.

### P2 — Contract: additive enum + read-only projection shape (ONE-WAY DOOR; Fable format review)
- **Risk:** complex
- **Status:** DONE (Fable format review at the merge gate changed: `rate_bp` 0..=9999 (blocking: decision-api signs 1..=9999), `ExplorationArm` removed, `ProjectionState` → `LifecycleExplorationState`. Earlier: 1 round PASS; added: JSON numbers for rate_bp/decisions_rev, refusal line in §11.1, spec says runtime sections have no assigner member so exclusion there is producer-only)
- **Delivers:** `ASSIGNER_DECISION_API = 3`; enums `ExperimentOwner` and `ExplorationArm`, `ProjectionState`; message
  `LifecycleExplorationProjection`; spec §11 (projection, SDK exclusion, old-reader refusal); §3/§8/§7 cross-refs; a
  proto shape test that enforces salt nondisclosure structurally.
- **Depends on:** P1 (the barrier tests land first).
- **Files:** `proto/branchpoint/v1/branchpoint.proto`, `docs/spec/branchpoint-v1.md`, `docs/mapping.md` (`:86` lists
  assigners), `tests/contract/test_proto_shape.py` (new, `uv run --script`, inline deps `protobuf`),
  `.github/workflows/ci.yml` (contract job, after buf setup at `:67`) + `CLAUDE.md` gate list (one line each).
- **Approach:**
  - `enum Assigner { … ASSIGNER_DECISION_API = 3; }` — comment: drawn by decision-api (bp2 over the assignment unit,
    salt from `K_x`), sealed grade via decision-api's signed answer sealed by the runtime, no Branchpoint receipt;
    **never valid in an SDK document or a runtime `experiments` section**.
  - `enum ExperimentOwner { EXPERIMENT_OWNER_UNSPECIFIED = 0; EXPERIMENT_OWNER_DECISIONS_LIFECYCLE = 1; }`.
  - `enum ExplorationArm { EXPLORATION_ARM_UNSPECIFIED = 0; EXPLORATION_ARM_EXPLORE = 1; EXPLORATION_ARM_CONTROL = 2; }`
    (JSON forms `explore`/`control`, = decision-api `explore.arm`).
  - `enum ProjectionState { …_UNSPECIFIED = 0; _LIVE = 1; _PAUSED = 2; _CONCLUDED = 3; }` — displayed state follows the
    decisions revision; `CONCLUDED` = enrollment closed, aborted or offboarded (single-use id, never reopens).
  - `message LifecycleExplorationProjection { string experiment_id = 1 /* ULID, minted by domain.ready */;
    ExperimentOwner owner = 2 /* must be DECISIONS_LIFECYCLE */; Assigner assigner = 3 /* must be DECISION_API */;
    string lifecycle_attempt_id = 4; string point_id = 5 /* reserved gate- id, §11.2 */; uint32 rate_bp = 6
    /* 0..10000, explore propensity; control = 10000 − rate_bp */; ProjectionState state = 7; uint64
    decisions_rev = 8 /* the decisions-document revision projected; generation for the guardrail bridge */; }`.
    **No salt, salt_kid, commitment, key id or bytes field — by design**; the commitment lives in the CP
    pre-registration, the salt only in decision-api memory and, after the barrier, the certificate.
  - Spec §11 *Lifecycle-owned exploration (decision-api assigner)*: §11.1 the projection (field table, grammars,
    invariants owner⇔assigner; the allocation unit is always `decision` (the unit's first decision id, or the
    business-event digest standing in for it, IP §4.4) — never `subject`/`required` — so it is a stated constant, not a
    field (adding one later is additive); `lifecycle_attempt_id` is the lifecycle attempt that §5.1's
    `POST /v1/lifecycle/reveal{experiment_id, attempt_id}` calls `attempt_id`, and is NOT decision-api's Gate
    `attempt_id` (the Seam decision id), CP refuses `decision_api` with any other owner and ordinary
    pause/stop/extend/promote/adopt on it); §11.3 SDK exclusion + reader rule ("`decision_api` is never a member value
    of an SDK document; a reader reads it as `unspecified`, so the fail-soft rows apply in order — `paused`,
    `unsupported_bucket_version`, `salt_absent` or `config_invalid` — and it is never assigned; released readers
    already behave so"); runtime
    `experiments` exclusion; §11.4 salt nondisclosure (no `bk_`-readable field derives from `K_x`). §3 *runtime-assigned*
    and §8 member list get one cross-reference sentence each; §7 adds "a new assigner value is additive; readers treat
    an unknown assigner as `unspecified`".
  - `test_proto_shape.py`: `buf build -o -` → `FileDescriptorSet`, assert `ASSIGNER_DECISION_API == 3`, field numbers
    and types of the projection as above, and that the projection has **no `bytes` field and no field name matching
    `salt|kid|key|commit|seed`**, and that `ExperimentDef` was not changed (field set == today's 12).
- **Rejected:** reusing `ASSIGNER_RUNTIME` (misstates who drew, §4.4); a distinct SDK reason
  `ASSIGNED_BY_DECISION_API` (would make `decision_api` a legal SDK-document value, change the shared reason set in
  both SDKs, and diverge new from old readers; the value must never appear there, so `config_invalid` is correct);
  putting the guardrail fact in the proto (both ends live in the CP; spec prose suffices, P5); carrying `arms[]`
  (fixed pair, derivable from `rate_bp`).
- **Edge cases:** `buf breaking` WIRE_JSON must pass (additive only); `rate_bp = 0` is legal (budget 0 after a
  guardrail transition) and means nothing explores; a projection for a not-yet-READY domain never exists.
- **Acceptance:** `buf lint`, `buf format --diff --exit-code`, `buf breaking --against .git#branch=origin/main` pass;
  `test_proto_shape.py` passes and fails if a `bytes salt` field is added (demonstrated once locally); spec §11 states
  each rule above with no reference to a field that is not in the proto.
- **Tests:** `test_proto_shape.py`.
- **Docs:** spec. seam `docs/design/decision-lifecycle.md:228` already says "read-only projection;
  `ASSIGNER_DECISION_API`; never in an SDK document" — consistent, no seam edit.

### P3 — Reserved Gate point-id mapping + parity vectors
- **Risk:** complex
- **Status:** DONE (1 round PASS + gaps closed: multi-bad-field and non-ASCII flow/env negatives, Python RFC 4648 test. Golden array is `vectors[]` not `cases[]`; the new golden is unpinned until the hub pins it, so both "every golden is hub-pinned" tests carry a PENDING_HUB_PIN set that must really be unpinned. Cross-repo, for the report: IP §4.4 says 128 bits, the id carries 130; decision-api's flow-id grammar `[A-Za-z0-9._:-]` is broader than the runtime's, so it must pass the runtime flow id)
- **Delivers:** `gate_point_id(flow, env, domain)` in both references; `contract/golden/branchpoint/gate_point_golden.json`
  (new, unpinned) emitted byte-identically by both; spec §11.2.
- **Depends on:** P2 (spec §11 exists).
- **Files:** `reference/python/branchpoint_ref.py`, `reference/python/test_branchpoint_ref.py`,
  `reference/ts/branchpoint_ref.ts`, `reference/ts/branchpoint_ref.test.ts`, `contract/golden/branchpoint/SHA256SUMS`,
  the new golden, spec §11.2 and the §2 domain table (`seam.gate.point.v1\n`, spec `:23-37`). Wiring: register the
  builder in `BUILDERS` (`branchpoint_ref.py:775`) and the TS map (`branchpoint_ref.ts:862`) — `render()` rebuilds
  `SHA256SUMS` from it and `--check` compares only mapped files; add a recompute in `verify_committed`/
  `verifyCommitted`; `test_sha256sums_cover_every_file` (`test_branchpoint_ref.py:89-95`) then holds.
- **Approach:** `point_id = "gate-" + lower(base32_rfc4648_nopad(SHA-256("seam.gate.point.v1\n" ‖ flow ‖ "\n" ‖ env ‖
  "\n" ‖ domain)))[0..26]` (31 chars; 26 base32 chars = 130 bits of the digest prefix — IP §4.4 says "128 bits", spec states 130), inputs UTF-8 and grammar-checked first (refuse
  `gate_point_input_invalid` naming the field). Golden: `prefix`, `grammars`, `cases[]` `{flow, env, domain, preimage_hex,
  sha256_hex, point_id}` covering minimal, max-length (128/32/128), domain with `.`, `:`, `_`, `-`, two envs of one
  flow (distinct ids), same domain in two flows; `negatives[]` `{flow, env, domain, field}` (empty, `\n`, uppercase
  env, 129-char flow, non-ASCII); and `reserved_prefix` cases (`gate-x` reserved, `gatex` and `gat-e` not). Python
  generates; TS `--check` must reproduce identical bytes. Every case's `point_id` also matches CP/runtime point grammar
  `^[a-z][a-z0-9-]{0,62}$`, asserted in both reference tests.
- **Rejected:** the plan's r1 `gate:<domain>` (outside the grammar); editing the pinned `bpa1`/SDK goldens.
- **Edge cases:** base32 of 32 bytes is 52 chars unpadded, so slicing 26 never hits padding; domain grammar broader
  than point grammar is exactly why it is hashed.
- **Acceptance:** `branchpoint_ref.py --check` and `node branchpoint_ref.ts --check` pass with the new file;
  `shasum -c SHA256SUMS` passes; `golden_gate.py local` still 8/8 (no pinned file changed); one case is
  hand-recomputable from `preimage_hex` with `sha256sum` + `base32`.
- **Tests:** reference tests in both languages (vectors, negatives, grammar of every output).

### P4 — SDK readers: lifecycle ownership + salt nondisclosure; version 0.3.0
- **Risk:** complex
- **Status:** DONE (1 round PASS; nits closed: `owner: ""` pinned, conformance comment. Six version strings changed, four checked by release.yml; perf passed alone, failed once under host load avg ~12)
- **Delivers:** new reader rule: an SDK-document experiment carrying an **`owner` member** (any value) is lifecycle-owned
  and never assigned (fail-soft rows in order; `config_invalid` for a live, salted entry) (old readers ignore unknown members; new readers fail closed even if a producer also wrote
  `assigner: sdk`). Salt-nondisclosure tests. Cross-SDK conformance covers both. READMEs + version 0.3.0.
- **Depends on:** P1 (extends its test files), P2.
- **Files:** `sdk/python/src/seam_branchpoint/document.py` (`parse_experiment`), `sdk/ts/src/document.ts`
  (`parseExperiment`), the P1 test files (extended), `tests/conformance/conformance.py` (add the two experiment kinds
  to `build_document()`), `reference/python/branchpoint_ref.py` + `reference/ts/branchpoint_ref.ts` (required: conformance uses the
  reference parser as oracle, `conformance.py:286` → `branchpoint_ref.py:921`), both READMEs (match "This release
  reads… `v` = 2", `sdk/python/README.md:37`), version strings (`sdk/python/pyproject.toml:7`, `__init__.py:70`,
  `sdk/ts/package.json:3`, `sdk/ts/src/index.ts:4`, `sdk/python/uv.lock:385`, `sdk/ts/package-lock.json:3,9`), spec §7
  and §8: `owner` becomes a **reserved experiment member** (an exception to "unknown members are ignored").
- **Approach:** `"owner" in e` → `bad = True` (the existing malformed flag → row 7 order preserved). No new reason,
  no new `stats()` key, no `flag_metadata` key: the shared surface stays identical. Nondisclosure
  framing: the SDK document is readable by any `bk_` holder and the parsed `salt` is public API, so the real guarantee
  is structural — the projection has no salt-shaped field (P2 test) and the CP never emits a lifecycle entry into an
  SDK document (a CP P1 test, named in the report). The SDK-side tests prove the reader's half: for a `decision_api`
  or owner-tagged entry no bucket/`unit_tag` is computed (`bucket`/`unitTag` null), no receipt is written or uploaded,
  and nothing about it reaches `flag_metadata` beyond `bp_reason`/`experiment_id`. The salt is NOT dropped at parse (a
  null salt would hit `salt_absent` first and change the reason).
- **Rejected:** refusing the whole document on such an entry (one producer bug would take every flag down; per-entry
  fail-soft is the spec's pattern, R8.10).
- **Edge cases:** `owner: null`/`""` still counts (presence, not value); perf: one dict-membership check at ingest,
  never on the `evaluate()` hot path — perf tests must stay green unloosened.
- **Acceptance:** full SDK suites incl. perf pass; conformance shows identical reasons for both new kinds in both SDKs;
  READMEs state that 0.3.0 reads document `v` = 2 and never assigns an `owner`-tagged or `decision_api` experiment
  (the fail-soft rows apply in order);
  four version strings agree (`release.yml` check).
- **Tests:** extended P1 files; conformance.

### P5 — Reveal rule, lifecycle ownership, guardrail-fact bridge, erasure alignment, BP-9 status (docs + test)
- **Risk:** simple
- **Status:** DONE (2 rounds; r1 gaps: unsourced spec additions now labelled "this spec adds", guardrail idempotency per generation, bp_* erasure row corrected to seam-connectors/bpa1, test limits stated. TS erasure test reads a V8 heap snapshot (client state is #private) instead of JSON of inspectable state)
- **Delivers:** spec §11.5 reveal rule (CP + decision-api: only `decision`-unit, `CONCLUDED`-or-later, single-use ids,
  never `subject`/`required`, after the §5.1 close barrier; an SDK never receives a `decision_api` salt (it is in no SDK
  document), so it has nothing to reveal; ordinary `sdk` salts are document content by design and a concluded SDK
  experiment drops it, row 6); §11.6 lifecycle ownership (state changes only via `domain.pause|offboard`
  / attempt abort; console evidence view); §11.7 guardrail-fact bridge, Branchpoint side (fact
  `{experiment_id, lifecycle_attempt_id, breach: {metric}, observed_at_ms, decisions_rev}`, idempotent by
  `(experiment_id, metric)`, the sweeper never mutates the projection, retry + alert bound + "guardrail breach not
  applied"); §11.8 bp2 note (§4.6 row); `docs/erasure.md` (new): Branchpoint holds no subject data a purge waits on —
  the SDK keeps raw units only for the evaluate call, `unit_tag`s only in the bounded upload buffer, and the
  BP-17/OD-10 experiment-evidence wait is a retention rule that never defers a subject erasure (subject-erasure.md §7,
  §9); `docs/status.md` (new): live status superseding frozen history Status lines — BP-9 **SHIPPED** with the three
  runtime PRs/releases. README links. Test: `test_erasure_*` in both ports — after evaluations and an accepted flush,
  no raw unit string is reachable from the client (Python: `gc.get_referents` walk; TS: buffer/queue lengths zero and
  JSON of inspectable state free of the unit) and the uploader buffer is empty. The walk starts at the client and
  excludes the fakes; the unit string is built at runtime (no interning false hits).
- **Depends on:** P2 (spec §11), P4 (README edits share files).
- **Files:** spec, `docs/erasure.md`, `docs/status.md`, `README.md`, `docs/sdk/overview.md` (one link), SDK tests.
- **Acceptance:** each statement cites its source (plan §, seam doc §, runtime PR); the erasure test fails if the
  client is made to retain the unit (shown once locally); no file under `docs/history/` changed (`git diff --stat`).
- **Docs:** this phase is the docs.

## Long-term posture
- **One-way doors:** enum value 3; the projection's field numbers, names and types; the three new enums' values; the
  point-id formula and input grammars (frozen once CP/runtime vendor `gate_point_golden.json`). The projection
  deliberately has no salt-shaped field — adding one later would itself be a reviewed contract change.
- Forecloses: an SDK ever assigning a lifecycle split (by design); arms other than explore/control (a new arm set is
  a new enum value + spec).
- Debt priced: new goldens are unpinned until the hub pins them (L0.5-hub). Until then CP/runtime parity relies on
  copying; reported to the leader, not a TODO here.

## Enterprise concerns
- Failure domain: a CP bug that leaks a `decision_api` entry into an SDK document degrades to a fail-soft default on
  that one flag in every reader version — never an assignment, never a receipt. A leak written as `owner` +
  `assigner: sdk` is refused by 0.3.0+ only (0.2.0 ignores `owner`); the durable guard is the CP producer check.
- Debt: the SDK-document golden (pinned) gains `decision_api`/`owner` negative cases only at the next hub re-vendor.
- Observability: the refusal is counted in `stats()` under its fail-soft reason (no new key).
- Perf: the only hot-path-adjacent change is at ingest (P4); perf gates unchanged.

## Open questions (decided, logged in DECISIONS.md at implement time)
1. Arm names `explore`/`control` vs the plan's `model`/`interim` → match decision-api's signed answer. (Fable review.)
2. `lifecycle_attempt_id` naming → avoids the decision-api `attempt_id` collision. (Fable review.)
3. Point-id input grammars as in Context. (Fable review.)
4. SDK reason for `decision_api` stays `config_invalid` (no new reason). Opus, reversible.
5. Version bump to 0.3.0 without dispatching a release. Opus, reversible.
6. Allocation unit stated as a constant (`decision`) rather than a projection field. Opus; additive later. (Fable review.)
7. CP P0 does not list the point-id vectors (brief `l1-seam-control-plane.md` P0); this unit produces them and the
   report tells the leader CP vendors them rather than writing its own.

## Plan review
- Round 1 (fresh Opus, against the code): REVISE, 13 items. Applied: P1 uses the fakes' `extra`/no src change;
  fail-soft row-order wording (not "→ row 7"); failure-domain claim narrowed; references required in P4 and `owner`
  a reserved member in §7/§8; P3 wiring (BUILDERS, verify_committed, SHA256SUMS, §2 domain table, 130 bits);
  allocation unit constant; nondisclosure tests reframed; `lifecycle_attempt_id` ↔ §5.1 `attempt_id` mapped; mapping.md,
  lockfiles, README wording made required; citations fixed; erasure-test robustness; P4 depends on P1; CP P0
  coordination noted.
- Round 2 (same reviewer, changed sections only): REVISE, 4 wording items (P5 reveal sentence vs public salt, P4
  Delivers row order, observability wording, citations). Applied; no open finding — SOUND.
