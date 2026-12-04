# DECISIONS — seam-branchpoint

Settled design calls, newest last. Each says what was decided and why. The normative encodings are in
`docs/spec/branchpoint-v1.md`.

## Contract (`branchpoint.v1`)

### Pinned golden vectors
The contract vectors in `contract/golden/branchpoint/` are pinned by sha256 in `contract/golden-manifest.json` and
checked by `contract/scripts/golden_gate.py`. A change to them is a deliberate contract change.

### Contract settlements
- **Integer propensity in signed bytes.** Receipts carry `propensity_bp` (1..10000), not a float. A float in signed
  JSON would need a cross-language float formatter in every SDK; integers make the JCS domain floats-free.
- **`mode` is a signed key** (13 keys). Without it a verifier cannot tell a held-out `""` from a malformed variant, and
  the propensity's meaning depends on it.
- **`state` (`live`/`paused`) in `ExperimentDef`.** Pause and kill must be expressible without editing weights; paused
  serves the default with no receipt in every mode.
- **SDK holdout `budget_bp = 0` ⇒ paused.** Under the SDK's rule (`bucket < budget_bp` held out) zero would serve the
  treatment to every unit, which is never what an operator setting a zero holdout budget means. It is the runtime's stop
  path too (every unit on the baseline); only the baseline branch is inverted (spec §3, `docs/mapping.md` trap 5).
- **`issuer_kid` on the cert envelope (unsigned).** Lets the collector pick the CP key across rotations; it is a hint,
  the signature is the check.
- **ASCII grammars** for `experiment_id`/`receipt_id` (ULID), `variant_id`, `sdk_key_id`, `tenant`, so JCS stays
  ASCII-only and identifiers never need Unicode normalisation.
- **`config_digest` = sha256(`doc_bytes`)**, the exact octets the CP signs (after its tenant-bound prefix). The golden
  value is illustrative; the SDK document format is §8.
- **Signed forms are JCS JSON (receipt) and a framed binary (cert)**, never protobuf binary or protojson: protobuf
  serialisation is not deterministic across languages.
- **Own minimal JCS** (flat object, ASCII strings, safe integers; everything else refused) rather than a third-party
  library: ~40 lines whose behaviour the goldens pin.
- **Reason codes beyond the minimum.** Added `config_invalid`, `paused`, `no_certificate` (evaluation) and the
  verifier set (`cert_malformed`, `cert_window_invalid`, `cert_issuer_unknown`, `cert_sig_invalid`, `receipt_*`,
  `seq_out_of_order`, `duplicate_*`, `chain_break`), so every refusal has one distinct name that both references and
  the collector agree on (`receipt_negative_golden.json`). `no_certificate` serves the assignment without a receipt:
  an unattested assignment is honest; a receipt under a missing key is not.
- **Fixed check orders** for evaluation (fail-soft table, 1–9) and verification (reason table order; a refused
  receipt changes no state). Without an order, two implementations can name different reasons for one input.
- **`ExperimentDef.assigner`** (field 12). The one-assigner rule (`ASSIGNED_BY_RUNTIME`) cannot be evaluated without
  it; it mirrors the control plane's authored `assigner: runtime | sdk`.

### chain_break links both ways
A predecessor arriving in a later batch must also match the `prev_hash` of the successor the verifier already
holds; otherwise a late fill could splice in a receipt the chain never named.

### Reference tests are stdlib unittest
The tests use `unittest` under `uv run --script` so the PEP 723 header pins the only dependency (`cryptography`) and
CI needs no extra pin.

### CI cost
`ci` is one job on the smallest runner, with no push-to-main trigger and cancel-in-progress on PRs. A `merge_group`
path filter on `merge_group.base_sha` fails closed: any diff error, an empty diff, or a failed `changes` runs the
suite. Details in `docs/ci-cost.md`.

### Encoding choices
- **Holdout semantics.** `bucket < budget_bp` ⇒ held out; held-out propensity is `budget_bp`, the arm's is
  `10000 − budget_bp`.
- **Cert `u64le`, bucket `u64be`.** The cert follows the runtime's intermediate-certificate layout; the bucket reads
  the first 8 HMAC bytes big-endian.
- **`receipt_id` is an uppercase Crockford ULID, compared byte-wise.** ULID matches `experiment_id`, and
  uppercase-only avoids the case-insensitive decode ambiguity.
- **`config_digest` = sha256(`doc_bytes`).** It stays independent of the CP signing domain and tenant prefix. The
  tenant is already bound through the cert.
- **Golden coverage pins the evaluation order.** Layouts L7–L14 each pair their row's fault with later-row faults
  (rows 3–8, both halves of row 8, and row 9 through the empty unit), so only the spec order names the right reason.
  Layouts serialise `assigner`, `bucket_version`, `salt_present` and `variant_kind`. Swapping rows 5 and 6, or moving
  the split all-zero check above row 7, fails the TS check.
- **Integer `propensity_bp` and the `mode` key.** Propensities are always k/10000.
- **Holdout budget 0 ⇒ paused.** The same stop path as the runtime, not a divergence.
- **No `buf breaking` base on the first PR.** A base without `proto/` skips the step with a notice.
- **`issuer_kid` = RFC 7638 thumbprint.** It is an unsigned hint derived from the key.
- **`assigner` enum.** It works whether or not runtime-assigned experiments are shipped to the SDK. The zero value
  fails closed, and the golden pins it (L7, L12, L14).

## SDK wires (§8–§10)
- **Rows 1–2 (spec clarification, no reordering).** A conforming SDK never caches a document that fails verification
  (R8.11). So with no usable verified document it always reports row 1 `config_unavailable` (row 1 precedes row 2),
  whatever the fetch failure was. The failure kind (`unverified`, `transport`, `expired`, `rollback`, …) is in
  `stats()`. Row 2 `config_unverified` is reserved for an SDK that holds a document whose signature does not verify,
  and this SDK never does. A forged document never displaces a usable cache, and a stale cache plus a forged fetch is
  row 1. No vector pins rows 1–2.
- **Separate golden group.** The SDK vectors live in `contract/golden/branchpoint-sdk/`, so the contract vectors and
  their `SHA256SUMS` stay byte-identical.
- **Routes in the token vector.** `sdk_key_token_golden.json` also carries `routes` (base, method, path, auth) and
  `follow_redirects: false`. This means R10.4–R10.6, which are transport rules with no bytes of their own, are pinned
  by a vector that both SDKs read.

### Verifier gaps closed
- **Batch signature `batch_sig_hex`.** Without it, outcomes and `dropped` would be unauthenticated, so anyone could
  post outcomes for any receipt. Every non-empty batch (any receipt, outcome or `dropped` entry) carries `cert` and
  `batch_sig_hex`: Ed25519 by the certified workload key over `"seam.branchpoint.upload-batch.v1\n" ‖ JCS(batch without
  batch_sig_hex)` (R9.2). The collector refuses a bad signature as `400 batch_sig_invalid` and stores nothing, and
  accepts an outcome only for a receipt stored under the same cert digest and experiment (`outcome_receipt_unknown`
  otherwise, R9.5). The receipt, its domain and the reporter_class set are unchanged; the outcome is not a receipt key.
- **Integer-only outcome values.** `reward` and metric values are integers `±(2^53−1)` (R9.4), so the signed batch
  holds no floats; `1.0` and `1e0` are refused. The float vectors are carried as `outcome_json` text, since a parsed
  float cannot round-trip byte-identically through both generators.
  The scale is fixed at **micro-units** (wire = round_half_even(x × 10^6)), never caller-chosen; the proto keeps
  `double` (no breaking change; a comment notes the wire scale) and `docs/mapping.md` maps `wire / 10^6`.
- **Malformed 200 is a whole-batch retry** (R9.6): length, order, id and status checks on `results` and the
  `outcomes` array; a failure counts nothing.
- **The SDK drops invalid outcomes locally** (`sdk_admit_outcomes`, stats `outcomes_invalid_dropped`), so a bad outcome
  never 400s good receipts.
- **`dropped` key form** `[0-9a-f]{64}:<ULID>` (R9.3), vector `dropped_bad_key`.
- **Empty batch short-circuit**: `{"receipts": []}` needs no cert and answers `200 {"outcomes": [], "results": []}`.
- **Outcome duplicates are byte-identical** compact outcomes under the same (cert digest, receipt); a differing outcome
  for the same receipt is accepted (several outcomes per receipt are legitimate).
- **Tenant grammar before the signature** (R8.3 `tenant_invalid`), the CP grammar `[A-Za-z0-9_-]{1,128}`.
- **R8.1 negative vectors** for every envelope clause; the size cases use `pad_to_bytes` so the golden stays small.
- **CP token failures (R10.7)**: one fresh-token retry on `401 token_replayed`, backoff on `429`/`5xx`, fail on other
  `401`/`403`, keep the cache throughout; vector `cp_dispositions` (13 rows).

### Rule → pin
Golden files are under `contract/golden/branchpoint-sdk/`. Test classes are in `reference/python/test_branchpoint_ref.py`, with
mirrors in `reference/ts/branchpoint_ref.test.ts`. "Case" means an entry of `sdk_document_golden.json` → `cases`, and every
case is asserted by `SdkDocument.test_every_case_has_its_named_outcome`.

| Rule | Pinned by |
|---|---|
| R8.1 envelope | cases `non_string_doc`, `malformed_sig_hex`, `short_sig_hex`, `envelope_duplicate_member`, `envelope_extra_member`, `envelope_missing_member`, `envelope_not_object`, `envelope_bom`, `kid_not_base64url`, `kid_short`, `lone_surrogate_doc`, `oversized`, `at_cap`; `SdkDocument.test_size_cap_applies_before_parsing`, `test_size_cap_vectors_are_compact`, `test_envelope_bytes_must_be_utf8` |
| R8.2 kid | cases `unknown_kid`, `valid_previous_key` |
| R8.3 tenant, signature | case `tenant_newline`; `SdkDocument.test_tenant_grammar_before_signature`; cases `forged_sig`, `wrong_tenant`, `wrong_domain`; `SdkDocument.test_positive_document` (message hex, digest) |
| R8.4 strict parse | cases `doc_duplicate_member`, `doc_not_object` |
| R8.5 `v`/`kind` | cases `v2`, `wrong_kind` |
| R8.6 tenant | case `body_tenant_mismatch` |
| R8.7 version | cases `version_too_large`, `version_not_integer`, `rollback`, `version_conflict`, `unchanged_same_bytes`, `valid_newer_than_cache` |
| R8.8 window | case `window_invalid` |
| R8.9 expiry | cases `expired`, `expiry_boundary` |
| R8.10 experiments | cases `experiments_not_array`, `unindexable_missing_key`, `unindexable_experiment_id`, `duplicate_key`, `duplicate_experiment_id`, `duplicate_decision_point`, `key_collides_decision_point`, `unknown_enum`, `bad_salt_hex`, `bad_arm_bundle`; `SdkDocument.test_experiment_level_failures_mark_only_that_experiment`, `test_unknown_enum_keeps_fail_soft_row_order`, `test_document_evaluates_like_the_as0_layouts` |
| R8.11 cache | `SdkDocument.test_refusal_keeps_the_cache` (every refused case); golden `note` |
| R8.12 freshness | `sdk_document_golden.json` → `freshness` (5 rows, both bounds and their edges); `SdkDocument.test_freshness` |
| R9.1 batch shape | collector step `bad_outcome`; `SdkUploadBatch.test_batch_carries_the_golden_chain_and_one_outcome`, `test_non_empty_batch_needs_cert_and_batch_sig` |
| R9.2 cert + `batch_sig_hex` | `batch_signing_input`, `workload_seed_hex`, `other_workload_seed_hex`; collector steps `batch_sig_missing`, `cert_missing`, `receipts_without_cert`, `batch_sig_uppercase`, `empty_batch`; `SdkUploadBatch.test_batch_signature`, `test_jcs_tree`, `test_non_empty_batch_needs_cert_and_batch_sig` |
| R9.3 `dropped` | `batch.dropped`; collector step `dropped_bad_key`; `SdkUploadBatch.test_dropped_key_form` |
| R9.4 outcome | `upload_batch_golden.json` → `outcome_cases` (20: 15 objects + 5 `outcome_json` floats), `max_metrics`, `sdk_admit_outcomes` (10 dropped, 5 admitted); `SdkUploadBatch.test_outcome_cases`, `test_sdk_admits_only_valid_outcomes` |
| R9.5 collector response | `collector.steps` (16: receipt statuses, outcome `accepted`/`duplicate`/`outcome_receipt_unknown` incl. `outcome_other_cert`, `batch_sig_invalid`, `batch_sig_wrong_key`, `cert_sig_invalid`, empty batch); `SdkUploadBatch.test_collector_steps`, `test_refused_batch_stores_nothing`, `test_duplicate_requires_identical_bytes` |
| R9.6 200 disposition | `sdk_dispositions` `ok` and 10 `malformed_*` (retry, nothing counted); `SdkUploadBatch.test_sdk_dispositions` |
| R9.7 4xx rejected | `sdk_dispositions` 400, 404 |
| R9.8 retried | `sdk_dispositions` 401, 403, 408, 429, 500, 503 |
| R9.9 redirects | `sdk_dispositions` 302 |
| R10.1 token form | `sdk_key_token_golden.json` (`header_json`, `claims_json`, `signing_input`, `token`); `SdkKeyToken.test_vector_reproduces_and_verifies` |
| R10.2 lifetime | `exp − iat = 60` in the vector; `SdkKeyToken.test_token_refusals` (audience, `exp + 31 s`, signature, shape) |
| R10.3 fresh `jti` | `SdkKeyToken.test_fresh_jti_per_token` |
| R10.4 CP only | vector `routes` (`receipts.auth = "certificate"`); `SdkKeyToken.test_routes_send_the_token_to_the_cp_only` |
| R10.5 no redirects | vector `follow_redirects: false`; same test |
| R10.6 routes | vector `routes` paths; same test |
| R10.7 CP failures | `sdk_key_token_golden.json` → `cp_dispositions` (13); `SdkKeyToken.test_cp_dispositions` |

The whole group is pinned by `SdkGolden.test_sdk_group_bytes_match_generator` and `test_check_sdk_detects_one_byte_edit`,
and by both `--check`s. `SdkGolden.test_as0_group_untouched` asserts that the contract files still equal their manifest sha256s.

## SDKs
- **Signing at flush, not at evaluate.** Evaluate builds the receipt and links the chain; each receipt's Ed25519
  signature and the batch signature are made at send time. This keeps p99 evaluate under 50 µs; evaluate does only
  HMACs and a SHA-256 chain hash.
- **A batch that cannot be built or signed is dropped into declared gaps, never retried forever.** Retrying an
  unbuildable batch would wedge the queue. Both SDKs turn its receipts into `dropped` spans (the collector sees the
  matching gap), count them in `*_dropped_error`, and back off; a persistent streak logs one static warning.
- **The SDKs are interchangeable by construction.** `stats()` keys, SDK-local reason names, OpenFeature mapping and
  `flag_metadata` keys are identical and pinned in both READMEs; the conformance script checks that both SDKs produce
  identical evaluations and receipt bytes.
- **CI stays one job**: the SDK suites and conformance are steps in the existing job, and the merge-queue filter adds
  `sdk/` and `tests/`, still failing closed (docs/ci-cost.md).

### Wire and SDK choices
- **Document envelope and domain.** Matches §8 and the reference; its domain is distinct from the CP's tenant-document
  domain. The SDK pins the signing key by `kid`.
- **Batch and collector answer.** Matches §9/§9.1. Upload auth is certificate-only.
- **Token profile.** The CP machine-token profile with `kid = bk_…` (distinct from machine-credential ids).
- **Routes.** These are config defaults; the vector pins only the defaults.
- **`expires_at_ms` and the 5-minute skew** are a hard constant. A configurable skew would widen the replay window.
- **`max_staleness_ms` = 600 000 is the default** (SDK config; only freshness edges pin it). If the poll interval
  changes, re-derive it as 10× the poll and regenerate.
- **Refusal reason names** are stable snake_case, disjoint from §6 reasons.
- **Whole-batch `batch_malformed`.** The batch is signed, so a collector cannot drop one outcome. The SDK drops
  invalid outcomes before signing.
- **Unknown members ignored in the document, refused in the batch and envelope.** A consumed document stays
  forward-compatible; a signed, produced batch has no unknown-meaning bytes.
- **Key grammar.** Widening it later is additive.
- **Opaque `content_digest`.**
- **`aud` default `seam-control-plane`** (config).
- **Routes and no redirects pinned in the token vector.** Refusing redirects stops `Authorization` leaking.
- **`batch_sig_hex` over JCS.** The JCS subset has no floats.
- **Integer micro-units.** The only float-free choice for a signed batch; ±(2^53−1) covers realistic metrics.
- **Outcome scoped to the receipt's certificate.** It binds the reward to the attesting workload.
- **Byte-identical duplicates.** Idempotent retries that keep `duplicate_receipt_id`.
- **`tenant_invalid` before the signature.** It closes `\n` smuggling into the domain message.
- **CP failure dispositions** match the CP error codes byte for byte.
- **A malformed 200 is retried.** Safe because duplicates are idempotent; the alternative loses receipts silently.
- **`to_micros` over the shortest decimal form.** These are signed bytes, but the collector never recomputes them.
  R9.4 says how `x` is read. The shared table stays SDK-local (`sdk/python/tests/micros_table.json`).
- **ULID overflow, order and bounds, non-finite clock fails closed.** See ASSUMPTIONS.md.
- **Names and stats keys, TS client, OpenFeature and OTel.** Conformance enforces identical key sets.
- **Bounded state and `cert_not_newer`.** The mechanism is tested. Known gap: only a strictly older `not_before` is
  refused, so a CP that repeats `not_before` could re-admit a certificate after 32 renewals. If the CP can repeat
  `not_before`, refuse `<=` in both SDKs.

## CI

- **Perf runs in its own required jobs, one per SDK, and main requires green (owner /needs-me 2026-11-10).** The
  wall-clock perf tests keep their bounds (p99 < 50 µs, >= 20k attested evals/s). Python runs on Blacksmith 8 vCPU, the
  only host measured with headroom. TS runs on 2 vCPU, because its throughput fell on bigger hosts (an SDK finding,
  filed as an issue). The `main` ruleset requires `contract gate` and `perf gate (python)` with no bypass, so a red PR
  cannot merge, as PR #5 did. The host measurements are in `docs/ci-cost.md`.
- **`perf gate (ts)` is advisory until #7 (owner, option A, 2026-11-10).** The TS 20k attested evals/s bound failed
  on every CI host tried: Blacksmith 2 vCPU on its own, 4 vCPU and 8 vCPU (`docs/ci-cost.md`). The job keeps
  running, unchanged and visible on every PR, but it is not in the `main` ruleset's required checks. No bound was
  changed and there are still no bypass actors. **Re-require `perf gate (ts)` in the ruleset in the same PR that
  closes #7.**

## Keys and goldens (X6, 2026-11-10)

- **The SDK READMEs document where pinned keys come from; they do not copy per-environment values (#8).** This repo is
  public and the control plane's key doc is internal, so the READMEs describe `signing_keys` on
  `GET …/branchpoint/sdk-keys`, how to pin `current` plus `previous`, and name the CP doc for Seam's hosted values.
  Copied values would drift silently on the next rotation. Checked: every published `kid` equals the SDK's own
  `key_id` of its `public_key_hex`, so the list form and the `{kid: key}` form pin the same key.
- **`contract/golden-manifest.json` re-vendored byte-identical from seam f9fa0f7 (hub #173).** The retired
  `experiment_config` / `experiment_assignment` groups had no copies here; the `branchpoint_sdk_*` groups are now pinned.

## Flows W0 (2026-11-20)

### Name placeholders retired
`placeholders/` and `.github/workflows/claim-names.yml` are deleted (Flows target plan `branchpoint.md` SB-R1/B10). The
0.0.0 reservations did their job: PyPI `seam-branchpoint` and npm `@zer07labs/seam-branchpoint` carry real releases
(0.1.0, 0.1.1), and `claim-names` refuses any name that is already taken, so it can never succeed again. Git history
keeps both. `PYPI_API_TOKEN` and `NPM_TOKEN` stay: `release.yml` uses them. The README row for 0.0.0 stays, because
the reservations are still published (PyPI `0.0.0`, npm `0.0.0-stage`) and the table documents what each published
version reads.

## Flows W1 (2026-11-21)

### Flows: env-scoped document v2
Flows target plan `branchpoint.md` SB-A1/A2/A3/A5/A6, C1–C5, C9, C10, R2; §4 B1, B3.
- **The document is signed for one (tenant, env).** The message is `"seam.branchpoint.sdk-doc.v2\n" ‖ tenant ‖ "\n" ‖
  env ‖ "\n" ‖ doc_bytes`, and the body carries `env` (R8.6b `env_mismatch`). An env is a trust boundary: a document
  published for one env, replayed against a client configured for another, must fail closed, so the env is in the
  signed bytes (cross-env replay is `sig_invalid`) and in the body (a CP bug naming the wrong env is caught after the
  signature). `version` is strictly increasing per (tenant, env), since each env has its own document stream.
- **`env` is an opaque label, `[a-z][a-z0-9-]{0,31}`.** It is checked before the signature (R8.3 `env_invalid`,
  after `tenant_invalid`), for the same reason as the tenant: no `\n` can be smuggled into the domain-separated
  message. The spec names no env values; which ones a control plane serves is its decision. The SDKs take `env` as a
  required argument with no default, so a client can never silently trust a document for an env it did not name.
- **The flow id is not signed.** A flow is a reporting and governance grouping above decision points, not a trust
  boundary for what a client may evaluate. Putting `flow_ref` in the document signing input, a receipt, a certificate
  or an HMAC input would tie attested evidence to a grouping that can be re-drawn, and would change receipt bytes for
  no security gain. Attested rows reach a flow by a stamp beside the row or by the join experiment → decision point →
  namespace → flow (`docs/mapping.md`).
- **`decision_point` is required.** The flow join needs it; a missing one makes that entry `config_invalid` (the
  existing per-experiment fail-soft row), never a document refusal, so one bad entry cannot take a tenant's whole
  document down. `config_digest` is unchanged (sha256 of `doc_bytes`).
- **v1 dropped, no compatibility (owner ruling 8).** No SDK verifies `….sdk-doc.v1`; a `v: 1` body is
  `doc_unsupported`. The v1 domain is retired and never reused. The document route moves to `/v2`; the certificate
  and receipt routes, receipts, certificates, the batch and the token are unchanged. No shim: a dual-version SDK would
  keep the env-unbound v1 path alive as a downgrade target.
- **Goldens re-pinned:** only `sdk_document_golden.json` and `sdk_key_token_golden.json` changed (the token golden
  carries the document route). The manifest moves only through the hub's re-vendor PR.

## Flows W5 (2026-11-22)

### Versions: one document per env label; a new experiment id on every promote
Re-plan `flows-w4plus-replan.md` §1.4, owner rulings Q9 and Q10; §9.7 CK3.
- **Q10: one document per running version, by env label.** The label is already opaque (`[a-z][a-z0-9-]{0,31}`) and
  already a signed trust scope with its own `version` stream, so each isolated version gets its own document with no
  wire, proto or golden change. Keys and decision points may repeat across labels, as they may across envs (R8.10 is
  per document). The label values are the CP's rule; this contract names none.
- **Q9: a new experiment id on every promote, rollback included.** The SDK already scopes chains by
  `(cert_digest, experiment_id)`, so a new id starts at its own genesis and evidence never mixes. Reopening an old id
  would continue a closed experiment's chain and pool its evidence, which Q9 rejects. The spec now states the producer
  rule: drop the predecessor's entry in the same document version, since a document carrying both under one key is
  refused whole (`ambiguous_lookup`) and every SDK would keep its stale cache.
- **No SDK code change.** Both are pinned by lifecycle tests in both SDKs (`tests/test_lifecycle.py`,
  `test/lifecycle.test.ts`). The SDKs move to 0.2.0 (the v2 reader from W1 has not been released yet); the release is
  dispatched only once the CP serves `/v2` (CP P8).

## L1-bp: decision-api assigner and the lifecycle projection (2026-11-30)
Plan `plans/l1-bp-decision-api-assigner.md`; integration plan r10.1 §4.4, §5.1. One-way door: Fable format review
before merge (brief).
- **`ASSIGNER_DECISION_API = 3`, additive.** Reusing `ASSIGNER_RUNTIME` would misstate who drew (IP §4.4). No SDK form:
  released readers already read an unknown assigner as `unspecified` (pinned by the L1-D tests), so the SDK keeps the
  existing fail-soft reasons and gets no `ASSIGNED_BY_DECISION_API` — a new reason would make `decision_api` a legal
  SDK-document value and change the shared reason set in both SDKs for a value that must never appear there.
- **The projection is a proto message with no salt-shaped field**, enforced by `tests/contract/test_proto_shape.py`.
  Arms are the closed pair `explore`/`control` (the names decision-api signs in `explore.arm`, v2 spec §2.4), not the
  plan's descriptive "model vs interim": one name per arm across the system. They are implied by `rate_bp`, so no
  `arms[]`. The allocation unit is the constant `decision`, not a field (additive later if ever needed).
  No `ExplorationArm` enum (removed on the Fable format review): no field would use it, decision-api does not import
  this proto, and adding it later is additive while removing it is not. The arm names live in spec prose.
- **`rate_bp` is `0..=9999`** (Fable format review, blocking): decision-api signs `explore.propensity_bp` in `1..=9999`
  (Gate v2 spec, decision-cert v1.6 §1.7/§2.3), so 10000 would be unsignable; widening later is additive, narrowing
  is not. `ProjectionState` became `LifecycleExplorationState` (too generic beside `State`).
- **`lifecycle_attempt_id`, not `attempt_id`**: decision-api's Gate `attempt_id` is a Seam decision id; the
  projection's is the lifecycle attempt (the reveal route's `attempt_id`). The spec maps the two explicitly.
- **`decisions_rev` in the projection** is the generation the guardrail bridge carries (IP §4.4, §8 L0.5a
  "projection generations").
- **Runtime sections have no assigner member**, so exclusion there is a producer-only rule; spec §11.3 says so and
  names the CP's `isSdkExperiment` default-to-runtime (`experiments.ts:683`) as the reason the projection must be
  stored apart from experiment records.
- **Reserved Gate point id** (spec §11.2): inputs are not normalised and are refused as `gate_point_input_invalid`
  naming the first bad field in the order flow, env, domain; the flow grammar is the runtime's `valid_flow_id`. The id
  carries 130 bits (IP §4.4 says 128: a hub-side erratum, reported). Vectors are produced here; the hub pins them.
  Until it does, both "every golden is hub-pinned" tests carry an explicit `PENDING_HUB_PIN` set that fails once the
  file is pinned, so the exemption cannot outlive the pin.
- **`owner` is a reserved SDK-document experiment member** (0.3.0): presence alone marks the entry malformed (row 7),
  so a producer that copies the projection's owner but not its assigner still cannot get an entry assigned. Per-entry
  fail-soft, never a whole-document refusal (one producer bug must not take every flag down, R8.10).
- **0.3.0 is a version bump, not a release.** The release is dispatched when the CP serves the documents that need it.
- **Erasure tests read the reachable state, not a mock**: Python walks `gc.get_referents` from the client (fakes
  excluded); TS reads a V8 heap snapshot because the client's state is in `#private` fields. Both self-test that a
  retained unit is found.
- **Guardrail-fact idempotency is per generation**: (`experiment_id`, `breach.metric`, `decisions_rev`), so a re-breach
  after a resume (a new revision) is not swallowed. The attempt's normal close also concludes the projection, so the
  reveal rule's `concluded` state is reachable after a successful attempt (IP §4.4 lists only offboard and abort).

## L1-R: old readers proven on the published artifacts; the 0.3.0 release follows the merge (2026-11-30)
Plan `plans/l1r-old-readers.md`; integration plan r10.1 §4.4, §8 L1-R. Not a one-way door: tests, docs and one CI job.
- **The barrier's evidence is the registry artifacts, not the tree.** #25 pinned the refusal against the never-released
  0.2.0 tree. `tests/compat/old_readers.py` probes every published reader (PyPI and npm 0.1.0, 0.1.1) and HEAD through
  their shipped code; all refuse every `decision_api` case. Minimum reader for L1-D: any published version.
- **Registry-dependent, so not in the pre-push gate or per-PR CI.** It doesn't depend on a PR's diff (the in-tree tests
  cover HEAD in CI), and a push must not fail because PyPI or npm is slow. It runs by hand and as `release.yml`'s
  post-publish `compat` job, which requires the new version in both registries (`--require`, `--wait 600`).
- **Release precondition (DECISIONS L1-bp: "dispatched when the CP serves the documents that need it").** The CP's v2
  builder and P8 merged 2026-11-23 (seam-control-plane 83e53ea0, 49ede706) and CP main deploys on merge; prd and
  partner answer 401 on `/v2/branchpoint/sdk/document` and 404 on an unknown `/v2/branchpoint/*` route. Taken as met
  without an authenticated fetch: a 0.3.0 reader fails soft on any bad document, and `/v1` is still served for 0.1.x.
- **Owner rows on 0.1.x are pinned expected gaps** (they assign `owner` + `assigner: sdk`): not a barrier gap, since the
  CP's projection always carries `assigner: decision_api`.

## M1: a revoked SDK key is final; a closed client holds no key (security-hardening W0, 2026-12-01)
Plan `plans/m1-revoked-key-final.md`; owner decisions 2026-11-30 (audit "M+ branchpoint"). Reversible SDK behaviour,
not a contract change: the `cp_dispositions` golden and the reason table are unchanged.
- **Trigger is `credential_inactive` only.** The CP returns it after authenticating the key, when the key is not live
  (`machine-auth.ts` check 4). `unauthorized` also covers a CP restart (`iat < bootedAt`) and clock skew, and
  `forbidden` a role or env mismatch; making those final would strand a fleet on a CP deploy, so they keep R10.7's
  poll-schedule retry.
- **Effect:** drop the cached document and the certificate, release the SDK key, stop the poll and renewal; evaluate
  serves row 1 `config_unavailable` (no new reason). New `stats()` key `sdk_key_revoked` in both SDKs.
- **Buffered receipts still upload.** They were attested while the key was live; the collector authenticates batches
  by certificate, not by SDK key. Dropping them would turn real evidence into declared gaps. So the upload signer
  keeps the workload key until close; it signs only receipts made before revocation.
- **Close releases the SDK key** in both SDKs; before this change both kept it after close. A closed or revoked Python
  client makes no workload key in a forked child either.
- **Python lock order:** revocation is detected under a route lock (`_refresh_lock` / `_renew_lock`), so the STALE event
  it causes is emitted only after that lock is released (`_tell_revoked`); emitting under it deadlocks against a STALE
  listener that calls a route. The 304 path re-checks revocation after re-installing, like the 200 path.
- Rollback floor: none (SDK-only; older published SDKs keep the old behaviour until upgraded).

## L5-holdout: the standing holdout without Changeset; decision-api is the actuator (2026-12-04)
Plan `plans/l5-holdout-standing-allocation.md`; spec §12; integration plan r10.1 §5.4, §6.1 (Certified row), §8 L5.
One-way door (format): green CI and one Fable format review before merge.
- **D-L5H-1: BP-13 no longer depends on Changeset; this supersedes D1's verdict, D7 and the D10/D1-amendment
  actuator clause.** Owner ruling, 2026-12-04: "Branchpoint should work without Changeset. In decision-api we should
  experiment using Branchpoint." Changeset is parked (2026-11-12). The history entries stay as written
  (`docs/history/seam-experiments/DECISIONS.md` D1, D7, D10 and the D1 amendment "BP-13 = J4-d with Changeset as
  actuator"; that directory is byte-identical and never edited). Their status changes as follows:
  - D1's verdict B ("holdout waits for an actuator that reads the Allocation from the sealed record") becomes "the
    actuator is whoever applies the served arm and seals it itself". The actuator need not read a runtime trailer.
  - D7's Changeset actuator (terminal `HELD_OUT` route, worker recompute of a single-target unit digest) is withdrawn.
    Of its rules, only "the sealed unit binds the record" carries over (now `unit_digest`, §12.7). "A caller-supplied
    unit only with a verifying actuator" does not: decision-api's unit is caller-supplied, so re-roll is handled by
    detection (D-L5H-8), not prevention.
  - D8 (default unit = the admitted subject; `decision_id` an opt-in) still governs runtime-assigned experiments. §12,
    like §11.1, uses the `decision` unit: a subject-keyed salt is never revealed, so v1.6 certifies only `decision`
    units (v1.6 §1.7), and the standing slots follow the champion's pre-registered unit (v3 § Serving).
  - D10 item 1 (one bucket, `bp2`) stands, and §12 reuses it. Item 6's Changeset `GOV_KINDS` are untouched (they are
    the CP's); nothing here needs them.
- **D-L5H-2: the allocation is a fixed precedence of independent bp2 slots, not one partitioned bucket.** The CP's
  `decision-api-config.v3` § Serving (seam-control-plane #1020, merged) already froze this: each slot draws under its
  own experiment id and salt, first match wins (challenger, holdout, thinning, champion). One shared bucket cut into
  intervals would give integer marginal propensities, but it would contradict the frozen v3 and tie every slot to one
  salt and one reveal. With independent slots each standing slot can be rotated and revealed alone (§12.9), and the
  holdout is a clean randomised split at `budget_bp` among the units outside the challenger slice. Marginal propensities
  are exact integers in units of 10⁻¹² (§12.8), so no float is needed.
- **D-L5H-3: thinning is in the primitive, as a fourth arm `thinned`.** v3 carries it (`automation.rate_bp`, r4
  `automate_rate_bp`), and decision-api draws it after the holdout. Leaving it out would make §12 disagree with v3 on
  what the actuator does. It is kept apart from `holdout`, although both serve the baseline: the holdout measures lift,
  and thinning is an exposure step. Its comparison is inverted (`bucket ≥ automation_rate_bp` is thinned), exactly
  as in v3, so the same units are thinned on both sides.
- **D-L5H-4: the sealed form is a flat ten-key JCS attestation plus a domain-separated digest.** It reuses §5's JCS
  domain (no booleans, no nesting, no floats), so both references and decision-api share one canonicaliser. Absent
  slots take values outside each present range (`""`/`0`, `""`/`0`, `""`/`10000`), so the key set is fixed. Per-slot
  draws, the bucket and the propensity are not sealed: they follow from the arm and the rates, and a derived field
  would be one more thing a verifier must cross-check. `unit_digest` is unkeyed SHA-256 under its own domain. It
  binds, it does not hide; an actuator with sensitive units passes a keyed pseudonym (decision-api already does).
- **D-L5H-5: no SDK change, no proto message.** The brief allowed SDK support "if needed". It is not needed:
  decision-api will not take a Python or TS dependency, and an SDK consumer already has `split` and `holdout`
  experiments with §5 receipts. A proto message that nothing reads would be a second form to keep in step. Adding
  either later is additive. The golden is produced here and pinned by the hub's L5 train (`PENDING_HUB_PIN` until the
  re-vendor), because the re-phase addendum rules out single-vector hub pins.
- **D-L5H-6: one unit per allocation (producer rule; reported to L5-config-cp).** v3 § Serving draws the challenger
  slice over the challenger's own prereg unit, and thinning and the holdout over the champion's. If the two units
  differ, one case can sit in the challenger slice under one unit and in the holdout under another, and "the units
  reaching the holdout" is no longer a random subset of one population. §12.3 requires the triples (`unit`,
  `unit_source`, `unit_key_id`) to be equal, which is a CP write-rule check at challenger READY. The alternative, a
  per-slot `unit_digest`, would be a format change, so L5-config-cp must acknowledge this before the hub pin.
- **D-L5H-7: standing salts are revealed only for a retired id.** A standing holdout has no attempt close. Revealing
  its live salt would make every later draw under it predictable. §12.9 audits it by rotating the `hold:`/`thin:` id and
  revealing the retired salt under §11.5's conditions. v3 leaves these salts unfrozen ("Not frozen here"), so this is
  the Branchpoint side of that open item. It is reported to the L5-config units, not decided for them.
- **D-L5H-8: re-roll is detected by the one-case rule (Fable format review, B2).** decision-api's unit comes with the
  request, and the answer shows the arm, so draw time cannot stop a caller from resubmitting a held-out case under a
  new decision id. §12.3 makes every reader of §12 attestations apply v1.6 §1.1's one-case rule: one case digest is
  one case, the earliest sealed allocation stands, and later units are counted and reported as duplicates. The
  challenger slice already has this through its v1.7 issuer. The standing slots have no issuer, so the rule is stated
  for every reader.
- **D-L5H-9: Fable format review (one, 2026-12-04): REVISE, all blocking findings applied.** B1: `config_digest` is
  the document bytes without the signing prefix, tenant or env, so it equals decision-api's `config.doc_sha256`. B2:
  D-L5H-8 above, plus D7's and D8's status corrected. B3: §12 applies only under a champion in force (v1.7 §1.3), and
  the §11/§12 sentence is narrowed to the champion's own exploration draw. Non-blocking findings applied: the
  `draws`/`buckets` vocabulary; units must have a UTF-8 encoding (Python and TS differed on a lone surrogate); deep
  nesting is refused; the unit triple; the config cross-check; the barrier before a standing reveal and the
  nested-ramp note; bucket 0 and 9999 cases; more attestation negatives; a versioning sentence.
