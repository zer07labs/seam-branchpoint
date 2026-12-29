# `branchpoint.v1` — normative specification

Status: **§1–§7 contract; §8–§10 SDK wires; §11 lifecycle-owned exploration (decision-api assigner); §12 standing
allocation (champion, challenger, holdout, thinning; actuator-neutral); §13 tests: metric, unit, widening steps.** It changes only by a PR to this repo that regenerates the vectors and
updates their pinned sha256s in `contract/golden-manifest.json`.

It is designed to sit alongside Seam's published experiment shape, its sealed Allocation trailer and `bp2` bucket, and
the runtime's holdout propensities. The typed schema is
[`proto/branchpoint/v1/branchpoint.proto`](../../proto/branchpoint/v1/branchpoint.proto); the field map to Seam is
[`docs/mapping.md`](../mapping.md); the golden vectors are in [`contract/golden/branchpoint/`](../../contract/golden/branchpoint/)
(§3–§6) and [`contract/golden/branchpoint-sdk/`](../../contract/golden/branchpoint-sdk/) (§8–§10; a separate group so
the pinned §3–§6 files never change).
Every rule below is exercised by a vector or by a test of both reference implementations (`reference/python`,
`reference/ts`). The key words MUST, MUST NOT and SHOULD are normative.

## 1. Notation

- `‖` is byte concatenation. `x[a..b]` is bytes `a` (inclusive) to `b` (exclusive).
- `framed(x)` = `u32le(len(x)) ‖ x`. `u32le`, `u64le` are little-endian unsigned integers; `u64be` big-endian.
- Strings are their UTF-8 bytes **as given, with no Unicode normalisation**.
- `hex` is lowercase hexadecimal. `b64u` is base64url without padding.
- `HMAC` is HMAC-SHA256. `sha256` is SHA-256. Ed25519 is PureEdDSA (RFC 8032).

## 2. Domains

Every hash and signature input starts with a distinct domain, so nothing verifies across kinds:

| Domain | Used by |
|---|---|
| `bpa1\n` | **bucket** (HMAC message prefix) |
| `bpa1-tag\n` | **unit_tag** (HMAC message prefix) |
| `seam.branchpoint.workload-cert.v1` | **workload cert** (first framed part of the body) |
| `seam.branchpoint.receipt.v1` | **receipt signature** and **receipt_hash** |
| `seam.branchpoint.chain-genesis.v1` | **chain** genesis |
| `seam.branchpoint.chain-close.v1` | **reserved** for `chain_close` (message defined later; additive) |
| `seam.branchpoint.sdk-doc.v2\n` | **SDK document** signature (§8; never `seam-config-tenant.v1`) |
| `seam.branchpoint.sdk-doc.v1\n` | **retired** (the v1 document, which bound no env; no SDK from 0.2.0 verifies it, 0.1.x readers still do, and it is never reused) |
| `seam.branchpoint.upload-batch.v1\n` | **upload batch** signature (§9, R9.2) |
| `seam.gate.point.v1\n` | **reserved Gate point id** (SHA-256 preimage prefix, §11.2; a public mapping, no key) |
| `bp2\n` | **standing allocation draw** (§12.4): the runtime's and decision-api's bp2 bucket, reused, not new |
| `seam.branchpoint.standing-unit.v1\n` | **standing allocation `unit_digest`** (§12.7; SHA-256 preimage prefix) |
| `seam.branchpoint.standing-allocation.v1\n` | **standing allocation `allocation_digest`** (§12.7; SHA-256 preimage prefix) |

## 3. Experiment evaluation

### salt_e
32 bytes carried in the signed SDK document (`ExperimentDef.salt`). The CP derives it; the derivation is
CP-internal and **not** part of this contract. Golden value: bytes `0x00, 0x01, …, 0x1f`.

### salt_kid
`salt_kid = hex(sha256(salt_e)[0..4])` (8 hex). The SDK MUST refuse an experiment whose `salt_kid` does not match
its `salt` (`config_invalid`).

### bucket
`bucket = u64be(HMAC(salt_e, "bpa1\n" ‖ experiment_id ‖ "\n" ‖ unit)[0..8]) mod 10000`, an integer `0..9999`.
`bucket_version` is `"bpa1"`. The unit is the OpenFeature `targetingKey`, its UTF-8 bytes as given.

### unit_tag
`unit_tag = hex(HMAC(salt_e, "bpa1-tag\n" ‖ unit)[0..16])` (32 hex). Only the tag leaves the process; the raw unit
never does. It is pseudonymous: the tenant's workloads and the CP hold `salt_e`, so the tenant can re-link its own
units. Sealed (`bp2`) and attested tags of one unit are unrelated and MUST NOT be joined.

### state
`STATE_PAUSED` ⇒ the caller default, no receipt, in every mode. This is the kill switch; the published experiment also carries zero
weights / `budget_bp = 0` alongside it.

### split
At least one arm; every `weight_bp ≤ 10000`; `budget_bp = 0`. Arms, in `arms[]` order, own half-open intervals
`[cum_{i−1}, cum_i)` of cumulative `weight_bp`. Live weights MUST sum to 10000; all weights 0 is treated as paused.
An arm with `weight_bp = 0` owns an empty interval. The receipt carries `mode = "split"`, the arm's `variant_id`,
`propensity_bp = weight_bp`.

### holdout
Exactly one arm (the treatment). `0 < budget_bp ≤ 10000`:
- `bucket < budget_bp` ⇒ **held out**: the caller default is served; the receipt carries `mode = "holdout"`,
  `variant_id = ""`, `propensity_bp = budget_bp`;
- otherwise ⇒ the arm; the receipt carries `mode = "holdout"`, the arm's `variant_id`,
  `propensity_bp = 10000 − budget_bp`.

These equal the runtime's holdout allocation propensities. `budget_bp = 0` ⇒ **treated as paused** (default, no
receipt): the source's kill switch publishes `budget_bp = 0`, and serving the treatment under test to every unit
would invert it. This is the runtime's stop path too: at zero every unit takes the baseline. Only which branch is the
baseline differs (the runtime keeps units on the governed live policy; the SDK serves the default).
`budget_bp = 10000` ⇒ every unit held out with `propensity_bp = 10000`. A propensity of 0 never occurs. The arm's
`weight_bp` is ignored in holdout.

### fail-soft
The evaluation path makes no network call. Each case below returns the caller default, `propensity` 1.0 in
`flagMetadata`, a named reason, **no receipt**, and consumes **no `seq`**. The checks run **in this order** and the
first that matches names the reason:

| # | Reason | When |
|---|---|---|
| 1 | `config_unavailable` | no cached SDK document, or it is stale |
| 2 | `config_unverified` | the document's CP signature does not verify |
| 3 | `ASSIGNED_BY_RUNTIME` | `assigner = ASSIGNER_RUNTIME` (see _runtime-assigned_) |
| 4 | `paused` | `state = STATE_PAUSED` |
| 5 | `unsupported_bucket_version` | `bucket_version` is not `"bpa1"` |
| 6 | `salt_absent` | no `salt` (dropped at Concluded) |
| 7 | `config_invalid` | any rule of this section fails: an `UNSPECIFIED` `mode`, `state`, `variant_kind` or `assigner`; a grammar; `len(salt) ≠ 32`; `salt_kid`; the split or holdout arm rules; `budget_bp > 10000`; a duplicate `variant_id` |
| 8 | `paused` | all-zero split weights, or holdout `budget_bp = 0` |
| 9 | `empty_unit` | the unit is the empty string |

The kill switch (4) wins over every check after it (only the assigner check, row 3, precedes it), and the grammar
check (7) runs before any bucket is computed, so the HMAC input is always parseable. `ASSIGNED_BY_RUNTIME` keeps its upper-case
form; every other reason is snake_case.

After an assignment, the SDK writes a receipt only under a valid workload certificate. Without one it still
serves the assignment but writes no receipt and consumes no `seq` (`no_certificate`): the assignment is honestly
unattested, never attested under a missing key.

### runtime-assigned
An experiment has exactly one assigner, fixed at Draft (`ExperimentDef.assigner`). The SDK never assigns an
`ASSIGNER_RUNTIME` experiment: default, reason `ASSIGNED_BY_RUNTIME`, no receipt.

`ASSIGNER_DECISION_API` (§11) is never valid in an SDK document. It has no SDK form: a reader reads it, like any
assigner it does not know, as `unspecified`, so the rows above apply in order and it is never assigned.

### grammars
| Field | Grammar |
|---|---|
| `experiment_id` | ULID `^[0-9A-HJKMNP-TV-Z]{26}$` |
| `variant_id` | `^[A-Za-z0-9_.:-]{1,64}$` (`""` only in a held-out receipt) |
| `receipt_id` | ULID `^[0-9A-HJKMNP-TV-Z]{26}$`, compared byte-wise, never case-folded |
| `sdk_key_id` | `^bk_[0-9a-hjkmnp-tv-z]{26}$` (`bk_` + 26 lowercase Crockford base32) |
| `tenant` | `^[A-Za-z0-9_-]{1,128}$` (CP tenant grammar) |
| `env` | `^[a-z][a-z0-9-]{0,31}$` (SDK document env label, §8) |

## 4. Workload certificate

### workload cert
```
wcert = framed("seam.branchpoint.workload-cert.v1")
      ‖ framed(pk)                 // the workload's Ed25519 public key, exactly 32 bytes
      ‖ u64le(not_before_ms)
      ‖ u64le(not_after_ms)
      ‖ framed(sdk_key_id)
      ‖ framed(tenant)
```
The layout follows the runtime's intermediate-certificate layout.
A verifier MUST refuse (`cert_malformed`): a wrong domain, `len(pk) ≠ 32`, a length prefix running past the end,
trailing bytes after `framed(tenant)`, `sdk_key_id` or `tenant` outside its grammar; and (`cert_window_invalid`)
`not_after_ms ≤ not_before_ms`. The certificate is valid for receipts with
`not_before_ms ≤ evaluated_at < not_after_ms`.

### cert_digest
`cert_digest = sha256(wcert)`: 64 hex in JSON, the raw 32 bytes inside hashes.

### cert signature
`Ed25519_CP.sign(sha256(wcert))` — the CP signs the **digest**, never the preimage (the runtime icert discipline;
it also keeps a digest-only KMS signer possible). The envelope `WorkloadCertificate` carries `body = wcert`,
`sig`, and `issuer_kid`, the RFC 7638 `key_id` of the CP signing key. `issuer_kid` is not signed: it only selects
which pinned CP key to try, and the signature decides (`cert_issuer_unknown` when no pinned key has that id,
`cert_sig_invalid` when the signature fails).

### key_id
`key_id = b64u(sha256('{"crv":"Ed25519","kty":"OKP","x":"' ‖ b64u(pk) ‖ '"}'))` — the RFC 7638 thumbprint of the
OKP JWK (43 chars), as the CP computes for machine credentials.

## 5. Receipts

### receipt JSON
A receipt is a JSON object with **exactly these 13 keys**, no others:

| Key | JSON type | Value |
|---|---|---|
| `receipt_id` | string | ULID (grammar above) |
| `experiment_id` | string | ULID |
| `config_digest` | string | 64 hex: `sha256(doc_bytes)`, the exact octets under the CP's detached document signature, excluding its domain prefix, tenant id and env, before any parse |
| `bucket_version` | string | `"bpa1"` |
| `salt_kid` | string | 8 hex |
| `mode` | string | `"split"` or `"holdout"` |
| `variant_id` | string | arm id, or `""` when held out |
| `propensity_bp` | integer | `1..10000` |
| `unit_tag` | string | 32 hex |
| `cert_digest` | string | 64 hex, the certificate the receipt is signed under |
| `seq` | integer | `0..2^53−1` |
| `prev_hash` | string | 64 hex |
| `evaluated_at` | integer | Unix milliseconds, `0..2^53−1` |

No float appears in signed bytes. `flagMetadata.propensity` and the learning plane's `allocation_propensity` are
`propensity_bp / 10000`, derived and never signed. The receipt JSON is defined by this table, **never** by protojson
of `branchpoint.v1.Receipt` (protojson omits zero values and renders `uint64` as strings, so it is a different
object and fails verification).

### JCS
The signed bytes are the RFC 8785 canonical form of the receipt object. In this value domain (a flat object of ASCII
keys, ASCII strings matching the grammars above, and integers `0..2^53−1`) JCS reduces to: keys sorted by code
point, no whitespace, `":"` and `","` separators, strings in double quotes (no character in the domain needs
escaping), integers in shortest decimal form. Implementations MUST refuse anything outside the domain (floats,
non-ASCII, nested values, missing or extra keys, unsafe integers) rather than canonicalise it.

### receipt signature
`sig = Ed25519_workload.sign("seam.branchpoint.receipt.v1" ‖ JCS(receipt))`. `SignedReceipt.canonical` carries the
exact JCS bytes. A verifier MUST parse `canonical`, check the schema, re-canonicalise and require byte equality
(`receipt_noncanonical`), so `receipt_hash` is unique per receipt.

### receipt_hash
`receipt_hash = sha256("seam.branchpoint.receipt.v1" ‖ JCS(receipt))` — the hash of the signed message.

### chain
Chains are scoped `(cert_digest, experiment_id)`.
- `prev_hash(0) = sha256("seam.branchpoint.chain-genesis.v1" ‖ cert_digest[32 raw bytes] ‖ experiment_id)`.
- `seq` starts at 0 and increments once per receipt the SDK evaluates, whether or not it is uploaded. Fail-soft and
  paused paths consume no `seq`.
- The SDK computes `receipt_hash(n)` before any drop decision, so `prev_hash(n+1) = receipt_hash(n)` even when `n`
  was dropped (buffer overflow); drops surface as gaps and are never hidden.

## 6. Verification

A verifier holding the pinned CP public keys checks, in order: the certificate, then each receipt's signature, then
the chain. Reasons are distinct strings so the collector and both references agree (`receipt_negative_golden.json`):

| Reason | Refusal |
|---|---|
| `cert_malformed`, `cert_window_invalid`, `cert_issuer_unknown`, `cert_sig_invalid` | the certificate (above) |
| `receipt_schema` | `canonical` is not strict JSON for a 13-key object of the right types and grammars: a duplicate key, or a number written with a fraction or exponent (`2500.0`, `0e0`), is a schema failure (a parser that coerces those to integers MUST NOT be used) |
| `receipt_noncanonical` | `canonical` is not its own JCS form |
| `receipt_cert_mismatch` | the receipt's `cert_digest` is not the batch certificate's |
| `receipt_sig_invalid` | the workload signature does not verify under the certificate's `pk` |
| `receipt_outside_cert_window` | `evaluated_at` is outside `[not_before_ms, not_after_ms)` |
| `duplicate_receipt_id` | a `receipt_id` already accepted by this verifier |
| `duplicate_seq` | a `seq` already accepted under the same scope |
| `seq_out_of_order` | within one batch, a scope's `seq` is below one already accepted in that batch |
| `chain_break` | the verifier holds receipt `n−1` (or `n = 0`) and `prev_hash(n)` is not `receipt_hash(n−1)` (genesis), or it holds receipt `n+1` and `prev_hash(n+1)` is not `receipt_hash(n)` (a late predecessor must link forward too) |

A receipt's checks run **in the table's order**; the first failure names its reason, the receipt is refused, and a
refused receipt changes no verifier state. A certificate failure refuses the whole batch before any receipt is
read. `duplicate_receipt_id` is checked against every receipt the verifier has accepted; the collector keeps that state per
tenant for its retention window.

A missing predecessor is **not** a refusal: the verifier accepts `n`, records `gap(lo .. n−1)` where `lo` is one past
the highest accepted `seq` below `n` in the scope (0 if none), and resumes the chain at `n`. A predecessor that
arrives in a later batch fills the gap only if it links both ways. Gaps are per-batch observations against the state
held at that moment, so spans can overlap across batches: the collector unions them and never sums them.

A batch envelope that cannot be decoded at all is `cert_malformed` and refuses the whole batch: a batch that is not
an object; a certificate field that is missing, not a string, or not lowercase even-length hex; or `receipts`
present but not an array (an absent `receipts` is an empty batch). A receipt signature that is not 64 bytes of
lowercase hex is `receipt_sig_invalid`. A verifier never crashes on input.

Replay from another workload fails three ways: the certificate does not match, the chain breaks, and the
`receipt_id` is a duplicate.

`evaluated_at` is the SDK's own clock: the window check binds an honest workload's receipts to its certificate, but
it is a claim, not a timestamp anyone attests.

## 7. Versioning

- The proto evolves under buf `WIRE_JSON` breaking checks; field numbers are never reused.
- A new `Assigner` value is additive. Readers treat an assigner they do not know as `UNSPECIFIED` (fail-soft row 7
  after rows 3–6), never as one they do; so `ASSIGNER_DECISION_API` (§11) changed no released reader.
- `owner` is a reserved experiment member (§11.3). Readers from 0.3.0 treat its presence as malformed; earlier readers
  ignore it as unknown, so the producer rule (§11.3: never emit a lifecycle entry) remains the primary guarantee.
- A new bucket formula is a new `bucket_version`; a new receipt key set is a new receipt domain (`….receipt.v2`).
- The proto `Outcome` is unsigned. On the SDK upload wire an outcome is covered by the batch signature (§9 R9.2);
  a per-outcome signature would be an additive message under a new domain.
- SDK semver ↔ document: each SDK release states which `branchpoint-sdk` document `v` it reads (README).
- The SDK wires (§8–§10) version independently: a new document shape is a new `v` under a new domain and a new route
  (the current document is `v: 2` under `….sdk-doc.v2`, served at `/v2/…`; `v: 1` is retired, not read); unknown
  members of `doc_bytes` and of an experiment are ignored, so additive optional fields need no new `v`; the batch (§9)
  refuses unknown members, so a new batch member is a new collector route (`/v2/…`); a new token profile is a new `typ`.

## 8. SDK document

The CP serves the experiments of each (tenant, env) to the SDK as one signed document. `env` is an **opaque label**
(grammar §3) naming one environment of the tenant, so one tenant can run independent experiment sets side by side; this
spec gives the label no meaning, and which values a control plane serves is that control plane's rule. The SDK is
configured with its tenant and its env, and accepts only a document signed for both. A control plane that runs several
isolated versions of one environment serves each its own label, and so its own document and `version` stream. An
`experiment_id` names one configuration for its whole life: a producer that moves a key to a new experiment (a
promotion, or a rollback to an older configuration) mints a new `experiment_id` and drops the predecessor's entry in
the same document `version` (R8.10 refuses a document carrying both), so receipts start a new chain (§5) and never
extend the predecessor's. Golden: `sdk_document_golden.json`
(the document key seeds, a document carrying layout L1 and the holdout layout, the exact signing message, and every
case below with its expected outcome).

### envelope

The response body is a JSON object `{"doc": <string>, "kid": <string>, "sig": <string>}`. `doc_bytes` is `doc` encoded
as UTF-8: exactly the octets that were signed. `kid` is the RFC 7638 **key_id** of the document signing key; `sig` is
`hex(Ed25519(doc_sk, "seam.branchpoint.sdk-doc.v2\n" ‖ tenant ‖ "\n" ‖ env ‖ "\n" ‖ doc_bytes))` (the CP's
tenant-document convention under its own domain, so it never verifies as a `seam-config-tenant.v1` document, nor for
another tenant or another env of the same tenant). `env` is in the signed body too (R8.6b); binding it in the message
as well keeps parity with `tenant` and stops a document signed for one env verifying, under any version, for another.
`config_digest = hex(sha256(doc_bytes))` — the value every receipt carries (§5).

### document

`doc_bytes` is a JSON object:

| Member | Type |
|---|---|
| `v` | `2` |
| `kind` | `"branchpoint-sdk"` |
| `tenant` | string, the tenant the document is for |
| `env` | string, the env the document is for (grammar §3) |
| `version` | integer `0 ..= 2^53−1`, strictly increasing per (tenant, env) |
| `issued_at_ms`, `expires_at_ms` | integers `0 ..= 2^53−1`, `issued_at_ms < expires_at_ms` (CP wall clock) |
| `experiments` | array of experiment objects |

An experiment object carries the `ExperimentDef` fields in their JSON forms: `experiment_id` (ULID), `key` and
`decision_point` (both required, `[A-Za-z0-9_.:/-]{1,128}`), `mode` (`split`|`holdout`), `state` (`live`|`paused`), `assigner`
(`sdk`|`runtime`; never `decision_api`, §11.3), `variant_kind` (`policy`|`prompt`|`model`|`toolset`|`agent`), `bucket_version` (string),
`salt_hex` (64 hex; absent after Concluded), `salt_kid`, `budget_bp` (`0..=10000`) and `arms`: an array of
`{"variant_id", "weight_bp", "bundle": {"content_digest": <64 hex>, "payload": <JSON object>}}`. `payload` is an object
only (the proto's `VariantBundle.payload` is a `Struct`); non-ASCII is allowed in it, since `doc_bytes` is signed as raw
octets and never enters receipt bytes. `content_digest` is opaque to the SDK (the reference uses
`sha256` of the payload's compact JSON). Unknown members of the document and of an experiment are ignored, except the
**reserved experiment member `owner`**: an entry carrying it (any value, `null` included) is lifecycle-owned (§11.3)
and is malformed for fail-soft row 7, so it is never assigned.

### verification

The SDK holds the configured tenant and env, its pinned document keys (the current key plus a previous-keys list) and, after
the first success, the `version` and `config_digest` of its cached document. It checks a fetched body **in this
order**; the first failure refuses the document with the named reason:

- **R8.1** (envelope) The body is at most `max_document_bytes` (default 4 MiB), checked before parsing, else
  `document_too_large`. It is strict JSON (§6: duplicate members refused) in UTF-8 with no BOM, an object with exactly the
  members `doc`, `kid`, `sig`; `doc` is a string that has a UTF-8 encoding (a lone-surrogate escape has none); `sig` is
  128 lowercase hex; `kid` is 43 base64url characters. Else `envelope_malformed`. Golden negatives: a missing member,
  a non-object body, a BOM, a non-base64url and a short `kid`, a lone surrogate, a body one octet over the cap
  (`document_too_large`) and one exactly at the cap (`accepted`, R8.1 is inclusive). The two size cases carry
  `pad_to_bytes: N`: the body is the case's `envelope` followed by `0x20` up to N octets (JSON whitespace).
- **R8.2** `kid` names a pinned document key, else `kid_unknown`.
- **R8.3** The configured tenant matches `[A-Za-z0-9_-]{1,128}` (the control plane's tenant grammar), else
  `tenant_invalid`; then the configured env matches `[a-z][a-z0-9-]{0,31}`, else `env_invalid`. Both are checked before
  the signature, since a tenant or env containing `\n` could make one domain message valid for two (tenant, env,
  document) splits. Then `sig` verifies over the domain message built with the **configured** tenant and env, else
  `sig_invalid` (so a document signed for another env is `sig_invalid`, the golden's `cross_env_replay`). A case may
  carry `tenant` and `env`, which override the golden's.
- **R8.4** `doc_bytes` is strict JSON and an object, else `doc_malformed`.
- **R8.5** `v` is the integer `2` and `kind` is `"branchpoint-sdk"`, else `doc_unsupported` (a `v: 1` body is refused
  here: v1 is retired and has no fallback).
- **R8.6** `tenant` equals the configured tenant, else `tenant_mismatch`.
- **R8.6b** `env` equals the configured env (a missing `env` never does), else `env_mismatch`.
- **R8.7** `version` is an integer `0 ..= 2^53−1`, else `version_invalid`. Below the cached version is `rollback`;
  equal to it with a different `config_digest` is `version_conflict`; equal with the same digest is the
  `unchanged` outcome (a successful no-op refresh) once R8.8–R8.10 pass.
- **R8.8** `issued_at_ms` and `expires_at_ms` are integers `0 ..= 2^53−1` with `issued_at_ms < expires_at_ms`, else
  `window_invalid`.
- **R8.9** `now_wall ≤ expires_at_ms + 300 000`, else `expired`. The five minutes absorb clock skew; the bound is
  inclusive.
- **R8.10** `experiments` is an array, else `doc_malformed`. Every entry is an object whose `key` and `experiment_id`
  are strings, else `unindexable` (it could not be found to be served as `config_invalid`). No two entries share a
  `key`, an `experiment_id` or a string `decision_point`, and no `key` equals another entry's string `decision_point`,
  else `ambiguous_lookup`. The rule is per document, so per (tenant, env): another env's document may reuse the same
  keys and decision points (the golden's `same_keys_other_env_document`). Then each entry is parsed on its own: an
  unknown enum string reads as the proto zero (`unspecified`), and any other unreadable field (key or
  `decision_point` grammar, a missing `decision_point`, salt hex, an arm without a well-formed bundle, …) marks
  that experiment malformed. Neither rejects the document: that experiment evaluates as `config_invalid` (fail-soft
  row 7) and the fixed row order still applies (a paused experiment with an unknown `mode` is `paused`).
- **R8.11** (cache) Only `accepted` or `unchanged` replaces the cache. A refusal leaves the cached document, version and
  digest untouched, and the SDK never caches a document that failed verification. So with no usable verified document
  the SDK reports fail-soft row 1 `config_unavailable` whatever the fetch failure was (the failure kind is a `stats()`
  field); row 2 `config_unverified` is reserved and this SDK never reports it.
- **R8.12** (freshness) The cached document is stale — row 1 `config_unavailable` — when `mono_now −
  last_successful_refresh > max_staleness_ms` (default 600 000 ms, ten 60 s polls) or when `now_wall > expires_at_ms +
  300 000`. `last_successful_refresh` is the local monotonic time of the last fetch that returned an `accepted` or
  `unchanged` document, or a TLS-authenticated `304` for the cached digest (a `304` carries no signature; it confirms
  over TLS that the cached document is current). The monotonic bound means CP/SDK skew never stales a fresh document;
  the wall bound stops a cold-started SDK, which has no version high-water mark, accepting an old validly signed
  document indefinitely. The CP re-signs at least every `(expires_at_ms − issued_at_ms)/2` (recommended lifetime 24 h).

## 9. Upload batch

The SDK uploads receipts and outcomes to the collector as one JSON object (`upload_batch_golden.json`: the workload
seeds, a batch built from the golden receipt chain plus one outcome with its exact signing input, an outcomes-only
batch, the outcome cases, the SDK admit case, a collector sequence and the SDK dispositions):

`{"cert": {"body_hex", "sig_hex", "issuer_kid"}, "receipts": [{"canonical": <JCS string>, "sig_hex"}], "outcomes":
[<outcome>], "dropped": {"<cert_digest>:<experiment_id>": [[lo, hi], …]}, "batch_sig_hex": <128 hex>}` — the §6 batch
plus `outcomes`, `dropped` and `batch_sig_hex`.

- **R9.1** The batch is an object whose members are among `cert`, `receipts`, `outcomes`, `dropped`, `batch_sig_hex`;
  `receipts` is present and an array (it may be empty); `outcomes`, when present, is an array. `cert` and the receipt
  items are checked as in §6. A batch is **non-empty** when it has any receipt, outcome or `dropped` entry.
  The SDK never puts two receipts with the same `receipt_id` in one batch (R9.6 requires distinct result ids).
- **R9.2** A non-empty batch carries `cert` and `batch_sig_hex` (128 lowercase hex), else it fails R9.1.
  `batch_sig_hex = hex(Ed25519(workload_sk, "seam.branchpoint.upload-batch.v1\n" ‖ JCS(batch without batch_sig_hex)))`,
  signed by the workload key whose certificate the batch carries. JCS here is RFC 8785 over objects, arrays, strings and
  integers `−(2^53−1) ..= 2^53−1` only: there are no floats, booleans or nulls in the signed form (R9.4 keeps them out).
  One certificate per batch; receipts of several experiments may share it. So outcomes and `dropped` are attributable
  to a certified workload, and an outcomes-only batch still needs a certificate: the SDK keeps an old certificate and its
  workload key for as long as outcomes for that certificate's receipts may still be recorded.
- **R9.3** `dropped`, when present, maps keys matching `[0-9a-f]{64}:[0-9A-HJKMNP-TV-Z]{26}` (`<cert_digest>:` then the
  experiment ULID) to spans `[lo, hi]` of integers `0 ..= 2^53−1` with `lo ≤ hi`: the SDK's own buffer-overflow spans. It
  is informational: the collector derives gaps from the chain (§6) and never trusts this list.
- **R9.4** An outcome is an object with members among `receipt_id`, `experiment_id` (both required ULIDs), `reward`
  (integer `−(2^53−1) ..= 2^53−1`), `metrics` (an object of at most 16 members whose keys match `[A-Za-z0-9_.:-]{1,63}`
  and whose values are integers in the same range), `observed_at` (integer `0 ..= 2^53−1`) and `verified_by`
  (`[A-Za-z0-9_.:/-]{1,128}`). A JSON number with a fraction or exponent is refused even when integral (`1.0`, `1e0`);
  `reward` and metric values are **micro-units**: the wire integer is the measure × 10^6 (the SDK API takes a
  number and sends `round_half_even(x × 10^6)`, with `x` read as the exact decimal of its shortest round-trip form (Python `repr`, JS `String`) so every language agrees; −0 → 0, and a non-finite or out-of-range value is refused); a consumer maps it to the `double` in `branchpoint.v1 Outcome` and
  `LearningOutcome` as `wire / 10^6`. One fixed scale, never caller-chosen, so every consumer reads the same value. A batch with an invalid outcome fails R9.1. The SDK
  checks each recorded outcome against R9.4 and drops an invalid one before batching, counting it in `stats()`
  (`outcomes_invalid_dropped`), so one bad outcome never refuses a batch of good receipts.

### 9.1 Collector response

- **R9.5** The collector answers in this order: a batch that fails R9.1–R9.4 is `400 {"error": "batch_malformed"}`; an
  empty batch is `200 {"outcomes": [], "results": []}`; a certificate failure (§6) is `400 {"error": <cert reason>}`;
  a `batch_sig_hex` that does not verify under the certificate's `pk` is `400 {"error": "batch_sig_invalid"}`. A refused
  batch stores nothing. Otherwise `200 {"outcomes": [{"receipt_id", "status"}, …], "results": [{"receipt_id",
  "status"}, …]}`, one entry per receipt and per outcome in batch order. A receipt `status` is `accepted`, `duplicate`
  (a receipt with this `receipt_id` is already stored with byte-identical `canonical` and `sig_hex`) or the receipt's §6
  reason (a different receipt under a stored `receipt_id` stays `duplicate_receipt_id`). An outcome is accepted only for
  a receipt stored (in this or an earlier batch) under the **same certificate digest** and `experiment_id`, else
  `outcome_receipt_unknown`; it is `duplicate` when a byte-identical outcome (compact JSON) is already stored for that
  receipt, else `accepted` (several distinct outcomes per receipt are allowed).
- **R9.6** On `200` the SDK first checks the body: an object whose `results` and `outcomes` arrays have exactly one
  entry per receipt and per outcome of the batch, in batch order, each `receipt_id` equal to the one sent, the result
  ids distinct, and each `status` a string from the R9.5 sets. A `200` that fails this — not JSON, wrong lengths, a
  missing or reordered id, an unknown status — is a transient failure: the whole batch is retried as R9.8 and nothing is
  counted (never an accept). Otherwise the SDK counts `accepted` and `duplicate` as succeeded (so a retry after a
  timeout is idempotent) and every other status as rejected, separately for receipts and outcomes; none is retried.
- **R9.7** On `400` or any other `4xx` not named in R9.8 every receipt and outcome in the batch is counted rejected and
  the batch is not retried.
- **R9.8** On `401`, `403` (the collector may not yet know a freshly issued certificate's issuer key), `408`, `429`,
  `5xx` or a network failure the batch is retried with backoff and nothing is counted rejected.
- **R9.9** HTTP redirects are never followed; a `1xx` or `3xx` answer is treated as R9.8.

## 10. SDK-key token and routes

The SDK authenticates to the CP with its SDK key (`bk_…` id, Ed25519) as a CP machine credential
(`sdk_key_token_golden.json`: a fixed seed, `iat` and `jti` → the exact compact JWS, plus the default routes).

- **R10.1** Each CP request carries `Authorization: Bearer <JWS>`, a compact JWS (`b64u(header) "." b64u(claims) "."
  b64u(sig)`, Ed25519 over the ASCII signing input) whose header is `{"alg":"EdDSA","typ":"seam-mc+jwt","kid":<sdk_key_id>}`
  and claims `{"iss":<sdk_key_id>,"sub":<sdk_key_id>,"aud":<configured CP audience>,"iat":<s>,"exp":iat+60,"jti":<b64u of
  16 random bytes>}`, each compact JSON in exactly that key order.
- **R10.2** The lifetime is 60 s, inside the CP's 300 s cap and leaving room for its ±30 s clock tolerance.
- **R10.3** One token per request: a token is never reused, and every token has a fresh `jti` (the CP replay-caches it).
- **R10.4** Tokens go to the CP routes only. **No SDK-key token is ever sent to the collector**: it authenticates a
  batch by its certificate.
- **R10.5** HTTP redirects are never followed on any route (a redirect could forward `Authorization`).
- **R10.6** Routes, provisional and SDK configuration (so a deployment choosing other paths is a config change, not a
  release): `GET {cp}/v2/branchpoint/sdk/document` (with `If-None-Match: <config_digest>`, answered `304` when current;
  the CP picks the (tenant, env) document the SDK key is bound to, and the SDK's configured env still decides, R8.6b);
  `POST {cp}/v1/branchpoint/sdk/certificates` with body `{"pk_hex": …}`, answered with the workload certificate JSON
  `{"body_hex", "sig_hex", "issuer_kid"}`; `POST {collector}/v1/branchpoint/receipts` with the §9 batch.
- **R10.7** CP route failures (the CP's error body is `{"error": <code>}`, with
  the control plane's machine-auth error codes). Golden: `cp_dispositions`.

  | Status | `error` | SDK action |
  |---|---|---|
  | `200`, `304` | — | ok |
  | `401` | `token_replayed` (`machine-auth.ts:167`) | retry once with a freshly minted token (new `jti`); a second `token_replayed` fails |
  | `429` | `token_rate_limited` (`:169–173`) or any | back off (poll schedule), keep the cache |
  | `401`/`403` | any other (`credential_inactive` `:158`, `unauthorized` `:242–249`, …) | fail with that code (`unauthorized`/`forbidden` when absent); no token retry |
  | `5xx` | any (`503 identity_unavailable` `:111–115`) | back off |
  | `3xx` | — | fail `redirect_refused` (R10.5) |
  | other | any | fail with the code, else `http_<status>` |

  Every non-ok action leaves the cached document and certificate untouched (R8.11); a failure kind is a `stats()` field.
  **One exception, final:** `credential_inactive` (on either route, `401` or `403`) means the CP authenticated the SDK
  key and found it not live (revoked, expired, rotated out, tenant disabled). The client then drops its cached document
  and certificate (evaluations serve row 1 `config_unavailable`, never attested), releases its SDK key, and makes no
  further CP call for its lifetime, scheduled or manual; receipts already buffered still upload (the upload signer keeps
  the workload key for them until close, and no new receipt is ever made with it). The
  `cp_dispositions` vector is unchanged (`fail`, `credential_inactive`): finality is client state, reported as the
  `stats()` field `sdk_key_revoked`. `unauthorized` and `forbidden` are not final (`unauthorized` is also a CP restart
  or clock skew).

## 11. Lifecycle-owned exploration (decision-api assigner)

The decision lifecycle (tenant × domain, seam `docs/design/decision-lifecycle.md`) explores with a split that
**decision-api** draws, not Branchpoint: the bp2 formula over the assignment unit, with a per-experiment salt derived
from a per-(tenant, env) exploration key `K_x` that decision-api holds and never stores, committed at READY and
revealed after the attempt's close barrier (integration plan r10.1 §5.1). The runtime enforces and seals the draw.
Branchpoint holds only a **read-only projection** of the split, so the CP and console can show it beside ordinary
experiments. This section is that projection's contract.

### 11.1 The projection

`LifecycleExplorationProjection` (proto) is derived from the decisions document's `exploration` block
(`experiment_id`, `point_id`, `rate_bp`) plus the lifecycle facts the CP holds for it. Its JSON form uses the proto
field names, the lowercase enum suffixes (`decisions_lifecycle`, `decision_api`, `live`|`paused`|`concluded`) and JSON
**numbers** for `rate_bp` and `decisions_rev` (never protojson's string form of a `uint64`).

| Field | Type | Rule |
|---|---|---|
| `experiment_id` | string | ULID (§3 grammar), minted by `domain.ready`, fresh per attempt, single-use: never reopened or reused |
| `owner` | `ExperimentOwner` | always `EXPERIMENT_OWNER_DECISIONS_LIFECYCLE` |
| `assigner` | `Assigner` | always `ASSIGNER_DECISION_API` |
| `lifecycle_attempt_id` | string | `^[A-Za-z0-9._:-]{1,128}$`: the lifecycle (certification) attempt |
| `point_id` | string | the reserved Gate point id (§11.2) |
| `rate_bp` | integer | `0..=9999`: the `explore` arm's propensity; `control` is `10000 − rate_bp`. decision-api signs `1..=9999` (Gate v2 `explore.propensity_bp`: a draw that selects every case is not an exploration draw); `0` explores nothing (a paused or restricted split) |
| `state` | `LifecycleExplorationState` | `live`, `paused` or `concluded`; follows the decisions revision, never set by Branchpoint |
| `decisions_rev` | integer | `1..=2^53−1`: the decisions-document revision projected |

- **Owner and assigner are bound.** A producer (the CP) accepts `assigner: decision_api` only with
  `owner: decisions_lifecycle`, and `owner: decisions_lifecycle` only with `assigner: decision_api`; any other pairing,
  an `UNSPECIFIED` enum, or a field outside its rule is refused, never stored. Ordinary pause, stop, extend, promote
  and adopt are refused on it; its only state changes come from domain CR ops (§11.6).
- **Arms.** The split has exactly two arms, `explore` (the model's option is executed) and `control`
  (the interim rule decides) — the closed set decision-api signs as `explore.arm`. They are implied by `rate_bp`, so
  the projection carries no `arms[]`.
- **Allocation unit.** Always `decision`: the unit is the decision id of the unit's first record, or the
  tenant-scoped business-event digest standing in for it when the domain declares one (integration plan §4.4). Never
  `subject` or `required`. It is a constant of this section, not a field.
- **Not flow-version content.** The projection is minted only by `domain.ready` and carried only by the decisions
  document; it never appears in a flow version's `experiments` section, so a flow Promote or rollback can never mint a
  new id for it (§8: a promotion mints a new `experiment_id`).
- **`lifecycle_attempt_id`** is the `attempt_id` of decision-api's lifecycle reveal route
  (`POST /v1/lifecycle/reveal{experiment_id, attempt_id}`). It is **not** the `attempt_id` of decision-api's Gate
  request, which is a Seam decision id.

### 11.2 Reserved Gate point id

decision-api's Gate decisions for one (flow, env, domain) land on a decision point whose name every party computes
the same way, so the CP, the runtime and decision-api never have to agree on a name out of band:

```
preimage = "seam.gate.point.v1\n" || flow || "\n" || env || "\n" || domain        (UTF-8; all three are ASCII)
point_id = "gate-" || lower(base32_rfc4648_nopad(SHA-256(preimage)))[0..26]
```

| Input | Grammar | Source |
|---|---|---|
| `flow` | `^[A-Za-z0-9_-]{1,128}$` | the runtime's flow id |
| `env` | `^[a-z][a-z0-9-]{0,31}$` | the env label (§8) |
| `domain` | `^[A-Za-z0-9._:-]{1,128}$` | decision-api's domain id |

- **Output.** 31 characters: `gate-` then 26 base32 characters (130 bits of the digest). It always matches the
  decision-point grammar `^[a-z][a-z0-9-]{0,62}$` of the CP and runtime.
- **Unambiguous.** `\n` is outside every input grammar, so no two distinct triples share a preimage.
- **Input outside its grammar.** The mapping is not computed: the caller gets `gate_point_input_invalid` naming the
  field (`flow`, `env` or `domain`), checked in that order. Nothing is normalised (no case folding, trimming or
  Unicode handling): `Live` is not `live`.
- **Reserved prefix.** `gate-` names belong to this mapping. A producer refuses a tenant-declared decision point whose
  name starts with `gate-` (checked by prefix, not by recomputing the hash).
- **Public, not secret.** The id is a deterministic name, keyed by nothing; it reveals the triple only to someone
  who already holds it. It is not an allocation input.

Vectors: `contract/golden/branchpoint/gate_point_golden.json` (preimages, digests, ids; negatives with the refused
field; reserved-prefix cases), generated byte-identically by both references. It is produced here and pinned by the
hub (until then it is checked by `SHA256SUMS` and both references' `--check`/`verify`).

### 11.3 Exclusion from SDK documents and runtime sections

A lifecycle-owned split is **never** published in an SDK document (§8) or a runtime `experiments` section. A producer
MUST NOT emit one there. Readers fail closed regardless:

- `decision_api` is not an SDK-document `assigner` value. A reader reads it — like a number, `null` or any string it
  does not know — as `unspecified` (R8.10), so the fail-soft rows apply in order: `paused`, `unsupported_bucket_version`,
  `salt_absent` or `config_invalid`. The experiment is never assigned, no receipt is written and no `seq` is
  consumed, and every other experiment in the document is unaffected. Every published reader (0.1.0 and 0.1.1 as of 2026-11-30) already
  behaves so, proven against the registry artifacts by `tests/compat/old_readers.py`; each SDK port and OpenFeature
  provider also tests it in tree.
- `owner` is a **reserved experiment member** in an SDK document. A reader (from 0.3.0) that finds it, with any value
  and even beside `assigner: sdk`, marks the entry malformed (row 7), so the same rows apply in order and it is never
  assigned. This is the reader's guard against a producer that copied the projection's `owner` but not its assigner;
  readers before 0.3.0 ignore the member, so the producer rule above stays the primary guarantee.
- The runtime `experiments` section has **no** assigner member: everything in it is runtime-assigned. Exclusion there
  is purely a producer rule, with no reader-side net, so the producer check is load-bearing. (Today's CP reads any
  experiment that is not `sdk` as runtime, `seam-control-plane src/products/branchpoint/experiments.ts:683`; the
  projection must therefore be stored apart from ordinary experiment records, never as one with a new assigner.)

### 11.4 Salt nondisclosure

No field that a `bk_` holder (anyone holding an SDK key) can read derives from `K_x`:

- the projection has no salt, `salt_kid`, commitment, key-id or bytes field (a proto shape test enforces it);
- the projection never enters an SDK document (§11.3), and the CP never holds the salt: decision-api derives it
  per use and commits to it over its status channel; the commitment lives in the CP's READY pre-registration, which
  no SDK document carries;
- the salt leaves decision-api only through the reveal (§11.5), into the certificate.

An SDK therefore never receives a `decision_api` salt and has nothing to reveal. Ordinary `sdk` salts are SDK-document
content by design (§3) and are unrelated to `K_x`.

### 11.5 Reveal rule

A lifecycle exploration salt is revealed only by decision-api, only to the certificate issuer
(`POST /v1/lifecycle/reveal{experiment_id, attempt_id}`, where `attempt_id` is the projection's
`lifecycle_attempt_id`, §11.1), and only when all of these hold (integration plan r10.1 §4.4 *Reveal rule*, §5.1
*Reveal*):

- the experiment's allocation unit is `decision` (always true here, §11.1; never `subject` or `required`);
- the projection is `concluded` (`LIFECYCLE_EXPLORATION_STATE_CONCLUDED`), terminal, and its `experiment_id` is single-use:
  it can never be reopened, reused or carried into another attempt;
- decision-api's close barrier has passed (integration plan §5.1: enrollment close applied across the close generation, the close
  revision applied by the runtime in every cell plus act-by and skew, and every open unit's resolution window).

decision-api refuses a reveal in any other case. The CP never holds the salt (§11.4), so it has none to show. A reveal
is single-use, bound to
(tenant, env, experiment id, attempt id), replay-protected and audited by decision-api. Revealing for a `decision`
unit avoids disclosing a subject-keyed allocation key; it does **not** make the evidence anonymous (decision ids
join to cases), so reveals and joined evidence stay tenant- and auditor-scoped.

An SDK never receives a `decision_api` salt (§11.3, §11.4) and therefore takes no part in a reveal. An ordinary
`sdk` experiment's `salt_e` is SDK-document content by design (§3, §8); a concluded `sdk` experiment's entry drops it
(fail-soft row 6). The two salts are unrelated.

### 11.6 Lifecycle ownership

The decisions lifecycle owns the projection; Branchpoint never changes it (integration plan §4.4 *Lifecycle
ownership*):

- **State follows the decisions document.** `live` while the attempt explores, `paused` while `domain.pause` holds it,
  `concluded` once `domain.offboard` or an attempt abort concludes it (integration plan §4.4). This spec adds the
  attempt's normal close as a third way in, so the reveal rule's `concluded` state (§11.5) is reachable after a
  successful attempt. Each change arrives as a new `decisions_rev`. This spec adds that a projection with a lower
  `decisions_rev` than the one stored is stale and is discarded.
- **Ordinary experiment operations are refused** by the CP itself (not only the console): pause, stop, extend,
  promote and adopt (integration plan §4.4). This spec adds reopen and every arm or rate edit. The refusal names the
  projection as lifecycle-owned.
- **Console.** The projection is shown as an evidence view of the domain (owner, attempt, point, rate, state) linking to
  the domain page, with no experiment controls.

### 11.7 Guardrail-fact bridge (Branchpoint side)

Branchpoint's guardrail sweeper pauses an ordinary experiment by changing its record and re-signing the published
experiments section. It must never do that to a projection: the split is not in that section, and only the decisions
lifecycle can change it (§11.6). For a breach on a projection the sweeper instead emits a **guardrail fact** to the
decisions lifecycle owner, which applies an idempotent, generation-checked restrictive transition
(`domain.pause{reason: guardrail_breach}`, exploration rate 0) and publishes the decisions revision (integration plan
§4.4 *Guardrail bridge*). The fact (JSON, integers as numbers):

| Member | Rule |
|---|---|
| `experiment_id` | the projection's `experiment_id` |
| `lifecycle_attempt_id` | the projection's `lifecycle_attempt_id` (the plan's `attempt_id`) |
| `breach` | `{metric}`: the key of the guardrail metric that breached, exactly as the CP's guardrail definition names it |
| `observed_at_ms` | Unix ms at which the sweeper observed the breach |
| `decisions_rev` | the projection's `decisions_rev` the sweeper evaluated: the generation the plan's "generation-checked" transition checks against (this spec's field) |

- **Idempotent by (`experiment_id`, `breach.metric`, `decisions_rev`).** This is the plan's "(experiment, breach)",
  scoped to a generation: re-emitting the same fact changes nothing once applied, while a new breach of the same metric
  after a resume (which publishes a new revision) is a new fact.
- **The sweeper never mutates the projection** and never re-signs anything for it. Branchpoint's displayed state
  changes only when the restrictive decisions revision arrives (§11.6).
- **Failure.** If the owner does not acknowledge, the sweeper retries, alerts once a bound passes, and the
  console shows **"guardrail breach not applied"** on the evidence view until the restrictive revision arrives.
- This spec adds: a breach on a `concluded` projection emits nothing (there is nothing left to restrict).

### 11.8 Bucketing: bp2, not bpa1

The lifecycle draw is the runtime's **bp2** formula over the assignment unit, with a salt derived from `K_x`
(integration plan §5.1 *The draw*). It is not `bpa1` (§3), and nothing in this repo computes it. Its vectors are the
hub's `branchpoint_bp2_bucket` group, produced by the runtime and extended for decision-api and decision-cert, plus
decision-api's `explore_draw_vectors` for the lifecycle additions (salt derivation, unit mapping; integration plan
§4.6 matrix row `branchpoint_bp2_bucket`). Neither is vendored here: this contract carries only the projection, the
point id (§11.2) and the reader rules. §12 computes the same bp2 bucket over test salts for its own vectors, anchored
to the hub's file. It never derives a salt. The `bpa1`/bp2 trap of `docs/mapping.md` (trap 2) applies: never compare a
`bpa1` bucket with a bp2 one.

## 12. Standing allocation: champion, challenger slice, standing holdout, thinning

A certified **champion** decides a decision point. Beside it run at most one **challenger** slice, a standing
**holdout** (the actuator's baseline instead of the champion), and **thinning** (the champion's automation kept on only
part of the units). This section is that allocation as a primitive that no particular actuator owns. The **actuator** is
the system that applies the served arm: it holds the salts, draws, serves and seals. Branchpoint defines the arms, the
draw, the precedence, the input rules and what is sealed. It does not assign, store a salt or see a unit.

For the decision lifecycle the actuator is **decision-api**. At decide time it serves champion, challenger slice,
holdout or thinning from the parameters of `decision-api-config.v3` (seam-control-plane
`docs/specs/decision-api-config.v3.md` § Serving, integration plan r10.1 §6.1 Certified row). This primitive does not
depend on Changeset. decision-api must be implementable from this
section and `contract/golden/branchpoint/standing_allocation_golden.json` alone, so nothing here needs a Branchpoint
library.

### 12.1 Arms

A closed set. One name per arm across the system:

| Arm | Selected by | What the actuator serves (decision-api) |
|---|---|---|
| `challenger` | the challenger slot | the challenger under its own pre-registration (decision-cert v1.7 §1.2: its option binds where it automates, the interim rule decides otherwise) |
| `holdout` | the holdout slot | the baseline: the interim rule, sealed as holdout |
| `thinned` | the thinning slot | the baseline: the interim rule (an exposure step, not part of the holdout measurement) |
| `champion` | no slot | the champion's automation under the certificate in force |

`holdout` and `thinned` serve the same baseline. They are kept apart because they mean different things: the holdout
measures the champion's lift over the baseline; thinning limits exposure.

### 12.2 Slots and parameters

Three slots, always in this order (the **precedence**). Each slot is either absent or a 2-arm bp2 split under **its own
experiment id and its own salt**:

| Slot | Rate member | Range when present | Selects its arm when | Absent value in the attestation | decision-api-config.v3 source |
|---|---|---|---|---|---|
| `challenger` | `rate_bp` | `0..=9999` | `rate_bp > 0` and `bucket < rate_bp` | id `""`, rate `0` | `challenger.experiment`, `challenger.rate_bp` (both `null`, a pure shadow: absent) |
| `holdout` | `budget_bp` | `1..=9999` | `bucket < budget_bp` | id `""`, budget `0` | `holdout.experiment`, `holdout.budget_bp` (`holdout: null`: absent) |
| `thinning` | `automation_rate_bp` | `0..=9999` | `automation_rate_bp = 0`, or `bucket ≥ automation_rate_bp` | id `""`, rate `10000` | `automation.experiment`, `automation.rate_bp` (`rate_bp: 10000`: absent) |

- **Experiment id.** `^[A-Za-z0-9._:-]{1,128}$` (the CP's decision `id` grammar, which v3's experiment ids, the
  challenger's attempt ids and the CP-minted `hold:` and `thin:` ids all satisfy). The present slots' ids are distinct.
- **Salt.** 32 bytes per present slot, derived for that slot's experiment id by the actuator (§12.9). Never an input
  to anything but the bucket.
- **Holdout fraction.** `budget_bp / 10000` of the units that reach the holdout slot, that is the units outside the
  challenger slice. Its marginal share is `(10000 − c) · h / 10^8` (§12.8).
- **Thinning is inverted** so that it matches v3: `automation_rate_bp` is the share automation *keeps*. A unit with
  `bucket ≥ automation_rate_bp` is thinned. At `0` every unit that reaches it is thinned (no bucket is needed: `bucket ≥ 0`
  always holds). At `10000` the slot is absent and names no experiment.
- **A challenger at rate 0** (closed enrollment) draws nothing; its id stays in the attestation so its earlier units
  still resolve.

### 12.3 Allocation unit

Every slot of one allocation draws over **one unit**: a non-empty string with a UTF-8 encoding (a lone surrogate is
refused), used as its UTF-8 bytes as given (no normalisation; §1). The unit identifies what is randomised:

- For decision-api it is the champion's pre-registered `exploration` unit (`unit`, `unit_source`, `unit_key_id`): the
  decision id of the unit's first record, or the tenant-scoped business-event digest standing in for it
  (decision-cert v1.6 §1.1, §1.7). For a ground-truth champion (no `exploration`) it is the decision id (v3 § Serving).
  The unit is **caller-supplied**: it arrives with the Gate request.
- **Re-roll is detected, not prevented.** The salt's secrecy (§12.9) makes a draw unpredictable, but a caller who sees
  the served arm could resubmit a case under a new unit until it lands in a preferred arm. Every reader of §12
  attestations (the holdout analysis, the actuator's monitoring) MUST apply v1.6 §1.1's one-case rule: records with the
  same case digest are one case, the earliest record's sealed allocation stands, and each later unit of that case is a
  **duplicate**, counted and reported but never analysed as a unit of its own. The challenger slice is a v1.7 attempt,
  and its issuer already applies the rule.
- **Producer rule.** One allocation is over one unit, so a producer MUST NOT configure a challenger whose
  pre-registered unit triple (`unit`, `unit_source`, `unit_key_id`) differs from the champion's. v3 § Serving draws the
  challenger slice over the challenger's own prereg unit, so the CP's challenger READY must check that the triples are
  equal. A challenger that changes `unit_source`, or follows a unit-key rotation, therefore waits for a new champion.
- The unit is never sealed raw. Only its digest is (§12.7). The digest binds the record to the unit; it is not a
  secret. An actuator whose units are sensitive (a subject id, say) MUST pass a pseudonymous unit (a keyed digest), as
  decision-api already does.

### 12.4 The draw

The bucket is the **bp2** bucket of the runtime, decision-api and decision-cert v1.6 §1.7, with no new hash and no new
domain:

```
bucket(salt, experiment_id, unit) = u64be(HMAC-SHA256(salt, "bp2\n" || experiment_id || "\n" || unit)[0..8]) mod 10000
```

Comparisons are between integers and never against a floating-point product. For one unit the arm is the first match:

```
if challenger present and challenger.rate_bp > 0 and bucket(challenger) <  challenger.rate_bp:        arm = challenger
elif holdout present                         and bucket(holdout)    <  holdout.budget_bp:              arm = holdout
elif thinning present and (thinning.automation_rate_bp = 0 or bucket(thinning) >= thinning.automation_rate_bp):
                                                                                                        arm = thinned
else:                                                                                                   arm = champion
```

- Each slot's draw depends only on the unit, its own experiment id and its own salt, so slots are independent. The units
  that reach a later slot are a uniformly random subset of those reaching an earlier one.
- A slot after the first match is not drawn. Its bucket does not change the arm, and an actuator need not compute it.
- The `bpa1` bucket of §3 is a different function (trap 2 of `docs/mapping.md`). Never compare a `bpa1` bucket with a
  `bp2` one.

### 12.5 When it applies

The allocation applies to a decision the actuator would otherwise automate under a champion **in force**. For
decision-api that is v3 § Serving step 3 (`control.state = active`, `state.certificate ≠ null`) **and** the
certificate is still in force: it has not expired, its monitor has not tripped and its key is not revoked
(decision-cert v1.7 §1.3). Expiry and a monitor trip leave the config unchanged, and decision-api observes them itself
(v3 § Serving, slice closes the CP does not write).

- **Paused or withdrawn:** nothing is drawn and no attestation is sealed (v3 step 1).
- **Certified but not in force** (expired, tripped or revoked): nothing is drawn and no attestation is sealed. No
  `champion`, `holdout` or `thinned` arm is served, because there is no champion to measure against.
- **Uncertified:** the slots are ignored. The champion's own exploration draw (`state.experiment`, v3 step 2) and a §12
  allocation never occur on one decision. How a `challenger` decision also carries its exploration mark (v1.7 §1.2)
  is the actuator's answer format (L5-config-da), not this section.
- The actuator applies the allocation before it acts. The arm it serves is the arm it seals (§12.7).

### 12.6 Input rules

An allocation input is `{config_digest, unit, challenger, holdout, thinning}`. Each slot is `null` (absent) or
`{experiment_id, <rate member>, salt}`, with the salt given as 64 lowercase hex characters (`salt_hex`) in the vectors.
The checks run **in this order**. The first failure refuses with `allocation_invalid` and names that field:

1. `config_digest`: `^sha256:[0-9a-f]{64}$`;
2. `unit`: a non-empty string with a UTF-8 encoding;
3. for each slot in precedence order, if present: the slot is an object (field `<slot>`); its `experiment_id` is in
   the grammar and differs from every earlier present slot's (`<slot>.experiment_id`); its rate member is an integer in
   its range (`<slot>.<member>`; a boolean, string, `null` or float is not an integer); its salt is 32 bytes
   (`<slot>.salt`).

On a refusal nothing is drawn, no arm is served as drawn and no attestation is sealed. The actuator's own fail-closed
path applies (for decision-api, a config that reaches this was already refused by its v3 reader; this check is the
last net).

### 12.7 The attestation: what the actuator seals

The actuator seals this flat object with every decision it serves under §12, inside the same signed record or answer
that carries the decision, before the decision is acted on. It is serialised with the JCS of §5 (a flat object, ASCII
strings, integers in `0..2^53−1`, keys sorted), and it is the **receipt for the served arm**.

| Key | Value |
|---|---|
| `arm` | `challenger`, `holdout`, `thinned` or `champion` |
| `bucket_version` | `"bp2"` |
| `challenger_experiment_id`, `challenger_rate_bp` | the challenger slot, or `""`, `0` |
| `holdout_experiment_id`, `holdout_budget_bp` | the holdout slot, or `""`, `0` |
| `thinning_experiment_id`, `thinning_automation_rate_bp` | the thinning slot, or `""`, `10000` |
| `config_digest` | `sha256:` + hex SHA-256 of the served config document's bytes: the exact octets under its signer's detached signature, excluding the signing domain prefix, tenant and env, before any parse. For decision-api this is the `config.doc_sha256` its Gate answer already seals for the `decision-api-config.v3` document it served under |
| `unit_digest` | `sha256:` + hex SHA-256(`"seam.branchpoint.standing-unit.v1\n"` ‖ unit) |

```
allocation_digest = "sha256:" || hex(SHA-256("seam.branchpoint.standing-allocation.v1\n" || JCS(attestation)))
```

- **Arm, unit, experiment ids, config.** These are the four things the actuator attests. With the slots' rates they
  make the record self-describing: propensities follow from it without the config (§12.8).
- **No salt, no bucket.** Neither is sealed. The draw is recomputed from the disclosed salt (§12.9).
- **No tenant, env or point.** The actuator's signed record already binds them.
- **The sealed arm is the served arm.** A decision served under another arm than the one sealed is an actuator error.
  It is counted, never dropped: for the challenger this is decision-cert v1.7 §1.2's `not_executed` rule.
- An actuator MAY seal only `allocation_digest` if it keeps the attestation beside the record. decision-api seals the
  object (L5-config-da).
- `config_digest` here takes the `sha256:` form of the actuator's records. §5's receipt `config_digest` is bare hex
  over the SDK document. The name is the same, but the documents and forms differ.
- **Versioning.** The attestation has no version member. "Exactly these ten keys" fails closed, and the record that
  carries it is itself versioned. A future shape takes a new digest domain (`….standing-allocation.v2`) and a new
  unit-digest domain if the unit rule changes.

### 12.8 Verification and propensities

A verifier reads a sealed attestation strictly. It refuses it as `allocation_invalid` (vectors `attestation_negatives`)
unless:

- the bytes are the canonical JCS of an object with exactly the ten keys, with no duplicates, no floats and no strings
  for integers;
- `arm` and `bucket_version` are in their sets, and both digests are in the `sha256:` form;
- each slot is either absent with exactly its absent values, or present with an id in the grammar and a rate in range;
- the present ids are distinct;
- the arm is possible under the sealed rates: its marginal propensity (below) is not zero. A `challenger` arm at rate
  0, a `holdout` or `thinned` arm whose slot is absent, and a `champion` arm at `automation_rate_bp = 0` are all
  refused.

With the record's unit, the verifier recomputes `unit_digest`. A verifier that holds the config document under
`config_digest` checks that the six slot members equal that document's slots for the decision's domain (for v3:
`challenger`, `holdout` and `automation`, mapped as in §12.2). Once a slot's salt is disclosed, it recomputes that
slot's bucket, and the arm must follow from §12.4.

**Propensities** follow from the sealed rates. They are derived, never sealed, and use integers only. With `c`, `h`, `a` the sealed
`challenger_rate_bp`, `holdout_budget_bp` and `thinning_automation_rate_bp` (absent values included):

| Arm | Conditional on reaching its deciding slot (bp) | Marginal (units of 10⁻¹²) |
|---|---|---|
| `challenger` | `c` | `c · 10^8` |
| `holdout` | `h` | `(10000 − c) · h · 10^4` |
| `thinned` | `10000 − a` | `(10000 − c) · (10000 − h) · (10000 − a)` |
| `champion` | `a` | `(10000 − c) · (10000 − h) · a` |

The four marginals of one configuration sum to exactly 10¹² and never exceed 2⁵³ − 1. The holdout comparison (champion
lift over the baseline) compares `holdout` units with units that passed the holdout draw. Both sides are outside the
challenger slice, so it is a randomised split at `h`, analysed by unit.

### 12.9 Salts

- Each slot's salt is derived per experiment id by the actuator, and two slots never share one. Branchpoint never
  holds it. For decision-api it is derived like any experiment's (v1.6 §1.7, decision-api `explore_draw_vectors`;
  v3 § Not frozen here). For another actuator, the derivation is the actuator's own.
- The salt never appears in a config, an attestation, an SDK document, a runtime `experiments` section or the §11
  projection (§11.4 applies to every §12 salt).
- **Disclosure.** The challenger slot's salt is revealed with its attempt (v1.6 §1.7, v1.7; §11.5's rule). The holdout and
  thinning slots are standing. Their salts are disclosed only for a **retired** experiment id: no unit draws under
  that id again, and the id is never reused. To audit a standing slot, the producer rotates its id (a new
  `hold:`/`thin:` id). The actuator reveals the retired salt only after a barrier like §11.5's: the rotation has been
  applied by every replica in every cell, plus act-by and clock skew, so no draw under the old id can still be sealed.
  Then it reveals under §11.5's other conditions (a `decision` unit, single-use, bound to the tenant, env and
  experiment id, and audited).
- **Rotation re-draws every unit.** A new id means a new salt and new buckets, so a business-event unit retried across
  a rotation can change arm (the one-case rule of §12.3 keeps the earliest). A rate change under the same id does not
  re-draw: `bucket < rate` is nested in the rate, so raising a holdout budget keeps every unit already held out, and
  a ramp needs no rotation.

### 12.10 Scope

- §12 is never published in an SDK document (§8) or a runtime `experiments` section (§11.3's producer rule applies). It
  has no SDK form. An SDK consumer gets the same effect from separate `split` and `holdout` experiments (§3), each with
  its own §5 receipts.
- There is no proto message. decision-api does not import the proto, and a message added later is additive.
- No Changeset. The actuator is whoever applies the served arm. A future actuator implements this section and is
  checked by the same vectors.

### 12.11 Vectors

`contract/golden/branchpoint/standing_allocation_golden.json`, generated byte-identically by both references:

- `configs` holds named configurations, each with its rates, test salts and `config_digest`;
- `cases` holds one per (configuration, unit), with each present slot's bucket, the draws, the arm, the attestation,
  its JCS, `allocation_digest` and the derived propensities. In `draws`, `in` means the slot selected its arm; `out`
  means the slot was reached and did not select it (a challenger at rate 0 included); `none` means the slot is absent
  or not reached. `buckets` lists the bucket of every present slot, reached or not, as information. A rate-0 challenger
  and a thinning slot at 0 do not need theirs (§12.2);
- the `boundary_*` configurations set each slot's rate to the unit's bucket and to the bucket plus one;
- `refusals` holds inputs with the field each must name;
- `attestation_negatives` holds sealed bytes a verifier must refuse;
- `hub_bp2_anchor` replays the hub's `branchpoint_bp2_bucket` golden: the challenger slot uses its salt and experiment
  id, so `subj-a` lands in bucket 6314 in both files, and `edge-1870` and `edge-1081` land in buckets 0 and 9999.

The file is produced here, and the hub pins it on its L5 train.

## 13. Tests: metric, unit and widening steps

A test compares options at one decision point. Three things must be said before it starts, and every reader must read them alike: what is
measured (§13.1), what the test divides by (§13.2), and how the shares grow (§13.3). They are JSON objects inside the control plane's signed
documents; that signature covers them, so they carry none of their own.

**For all three:** a wrong object is refused as a whole, with `format_invalid` and the name of the first wrong field. A reader never repairs one and never
fills in a default. Whole numbers only, at most 2^53 − 1. The checks run in this order:

1. The members: all of them stand there and no others. A missing or an unknown one names the object that it belongs to: `metric`, `document`, or `steps.<n>` for step `n`, counted from 1.
2. The values, in the order of the tables. A wrong value names its member, such as `wait_ms`; inside a step it is `steps.<n>.shares` or `steps.<n>.by_kind`.
3. The rules between steps (§13.3), step by step: `steps.<n>.smaller`.

A wrong unit name is `allocation_unit`, and a wrong value of a unit `unit_value`.

### 13.1 Metric

```json
{"key": "refund_cost", "type": "amount", "unit": "EUR", "direction": "lower", "wait_ms": 2592000000, "missing": "zero"}
```

| Member | Rule |
|---|---|
| `key` | `^[a-z][a-z0-9_]{0,62}$`, unique at its decision point |
| `type` | `result`: right or wrong. `amount`: a named value, a whole number with decimals and a unit |
| `unit` | `null` for a result. For an amount: three capitals are money (an ISO 4217 code), or another unit, `^[a-z][a-z0-9_]{0,31}$` |
| `direction` | which way is better: `higher` or `lower`. A result is always `higher`: more right ones are better |
| `wait_ms` | how long after the decision the result may still happen, at least 1 |
| `missing` | what it means when nothing was heard by the end of the wait |

`missing` is `not_given` (nothing is known, and it is never counted as a failure), or an answer that the owner of the decision point fixed
beforehand: `right` or `wrong` for a result, `zero` for an amount.

- **A missing amount is not 0**, and a missing result is not wrong, unless the metric says so.
- The last millisecond of the wait still belongs to it: at `decided + wait_ms` a reader is `waiting`, one millisecond later `missing` holds.
- An answer from `missing` is written once, marked as "nothing by the deadline", by the system that keeps the results. A reader of results does not make one up,
  and a real report always goes before it.
- A decision point has several metrics, each with its own wait. The point has no waiting time beside them: where one number is needed for the whole
  point, it is the longest wait of its metrics.
- A shape says nothing about a list of currencies or about the longest wait that is allowed. The control plane checks both when it signs.

### 13.2 Unit

`allocation_unit` of a decision point names what a test divides by. In one step, all decisions with the same unit and the same kind of case get the same option.
With shares of their own (`by_kind`, §13.3), two kinds of case can give one unit two options.

| Value | Meaning |
|---|---|
| a name, `^[a-z][a-z0-9_]{0,62}$` | a thing in the customer's world, such as `customer` or `order_line`. The call brings its value |
| `decision` | the decision itself, by its id. Every decision is drawn anew |
| `no_unit` | nothing is divided here |

- **Refused names:** `subject` and `caller`, because one program that calls for everybody would put everybody into one option; and `required`,
  because it does not say what is required.
- **The value** is 1 to 256 bytes of UTF-8, used as given (§1). An empty or longer one, or one that is not text, is refused (`unit_value`).
- **No unit means the main option.** When the value is missing, or the point says `no_unit`, the decision gets the main option with the share 10000, is recorded
  as "no unit" and is in no comparison. Otherwise a caller could leave the value out until it gets the option it wants. An empty value is a mistake and not "no unit".
- With `decision` and `no_unit`, a value that a call brings is not used.
- **The unit is fixed** for the life of a decision point. Another unit is another decision point. A call brings a value, never the name.

### 13.3 Widening steps

```json
{"main": "now", "options": ["now", "a", "b"], "choice": "case", "step": 2,
 "steps": [{"shares": [8000, 1000, 1000]}, {"shares": [5000, 2500, 2500]}]}
```

| Member | Rule |
|---|---|
| `options` | 2 to 16 different ids, `^[a-z][a-z0-9-]{0,31}$` |
| `main` | one of them: the option in force. All others are **new options** |
| `choice` | `decision`: drawn for every decision. `case`: drawn once, at the start of a case |
| `steps` | 1 to 32 steps in their order. `shares` has one share for each option, in the order of `options`, in 1/10000; together exactly 10000 |
| `step` | the step in force, counted from 1 |

A step may also have `by_kind`, the one member that may be left out: an object with at least one member, from the kind of case (1 to 256 bytes of UTF-8) to a list
of shares under the same rules as `shares`. An empty object is refused. A kind that is not in it goes by `shares` of that step. So one document can give each kind of case its own speed. A plain split is a document with one step.

- **From one step to the next no new option gets smaller**, also not for a kind of case (`steps.<n>.smaller`, `n` being the later step). A change that needs this is a new test.
- Moving on is a newly signed document with a higher `step`; going back is one with a lower `step`. Going on again gives everybody the same option as before.
- A step that was in force is not changed any more, and `main` and `options` are not either. New steps may be added at the end.
- `choice` `case` needs a unit other than `decision`. The unit then has to be known when the case starts.

**The draw.** The bucket is the `bp2` bucket of §12.4, over the 32 bytes of the test's salt, the test's id and the unit, both as their UTF-8 bytes (§1).
The ranges that belong to the options are built step by step, up to the step in force, from the shares that hold for the kind of the case:

```
bucket = u64be(HMAC-SHA256(salt, "bp2\n" ‖ experiment_id ‖ "\n" ‖ unit)[0..8]) mod 10000

end = 0; every new option has 0
for each step 1 .. step:
    for each new option, in the order of `options`:
        gain = its share in this step - its share in the step before
        if gain > 0: it also gets the range [end, end + gain); end = end + gain
a bucket in no range belongs to main
```

A range once given never moves, so within one kind of case **growing a share moves nobody out of a new option**: units only move from main to a new option. The share is exact in every step.
The ranges of §3, one after the other by share, do not do this with three options. From 8000, 1000, 1000 to 5000, 2500, 2500 they
move everybody who had the first new option to another one. With two options both rules keep everybody.

**What a decision gets:** the option, and `share_bp`, the share that this option had in the step in force, for the kind of the case.

- With `choice` `case`, the option and the share of the start stay until the case ends, also when the step changes meanwhile. They are read from the record of the start and never drawn again.
- Without a unit: main, 10000 (§13.2).

- **Paused:** every new choice is main, 10000. A case that is already open keeps its option. Taking an option away from open cases too is a
  withdrawal of that option, not a pause, and not part of this format.

**Not in use yet.** The runtime draws by the ranges of §3 until its own change to the ranges above. **Until then a test with three or more options MUST NOT be widened**;
one with two options may be. These steps are not part of the SDK document (§8), and no released SDK reads them.

### 13.4 Examples

In `contract/golden/branchpoint/`, generated byte for byte alike by both references:

- `metric_definition_golden.json`: `accepted`, `refused` with the field each must name, and `nothing_heard` at both sides of the end of the wait;
- `allocation_unit_golden.json`: `accepted` and `refused` names, `calls` with the unit that each is divided by (`null` with `no_unit: true`), and `refused_calls`;
- `widening_steps_golden.json`: `accepted` documents with their ranges in every step, `choices` (what a unit gets in every step), `cases` (the same case before and after a
  step, for both kinds of `choice`), and `refused`. The salt is a test salt.
