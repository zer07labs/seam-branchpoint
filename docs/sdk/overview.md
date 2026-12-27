# Branchpoint SDKs — architecture

How the Python (`sdk/python`) and TypeScript (`sdk/ts`) SDKs are built. The wire shapes are normative in
[`docs/spec/branchpoint-v1.md`](../spec/branchpoint-v1.md) (§8 SDK document, §9 upload batch, §10 SDK-key token);
this page explains the moving parts and their failure semantics, and does not restate the shapes. Each SDK's README
has the API, the configuration, and the full `stats()` key list (identical in both).

## Two paths

`evaluate()` is synchronous and makes **zero network calls** (asserted by `sdk/python/tests/test_no_network.py` and
`sdk/ts/test/no_network.test.ts`). All I/O
runs on a background worker: a thread in Python, guarded promise chains with unref'd timers in Node.

```mermaid
flowchart LR
  subgraph hot["evaluate() — caller's thread, no I/O"]
    A[flag key + unit] --> B{cached verified<br/>document?}
    B -- no / stale / invalid --> F[fail-soft:<br/>caller default + reason]
    B -- yes --> C[bpa1 bucket → arm]
    C --> D{workload cert<br/>current?}
    D -- no --> E[assignment, unattested<br/>reason no_certificate]
    D -- yes --> G[receipt: 13-key JCS,<br/>chain link, unit_tag HMAC]
    G --> H[(bounded buffer)]
  end
  subgraph bg["background worker"]
    P[poll document<br/>If-None-Match] --> V[verify §8:<br/>sig, tenant, env, version, expiry]
    V --> K[(cache)]
    R[renew certificate<br/>before expiry] --> Q[(cert + workload key)]
    H --> S[flush: sign receipts + batch<br/>R9.2 batch_sig, dropped spans]
    S --> U[collector]
  end
  K -.read.-> B
  Q -.read.-> D
```

- **Signing happens at flush, not at evaluate.** Evaluate builds the receipt and links the chain (HMACs plus a SHA-256
  chain hash); each receipt's Ed25519 signature and the batch signature are made at flush, so the hot path stays at p99 < 50 µs (perf tests in both suites).
  In Node the uploader signs the next batch's receipts ahead on libuv's threadpool (`Signer.signAsync`, made by
  `WorkloadKey`), so signing uses spare cores instead of the main thread; any receipt left unsigned is signed at assembly.
- **The CP routes** (document, certificate) carry a fresh `seam-mc+jwt` SDK-key token. The collector route never
  sees it, and no transport follows a redirect (R10.4–R10.5).
- **One workload key per client**, reused across certificate renewals. A receipt chain is per
  (cert_digest, experiment_id), so a renewal starts new chains, and the old ones end cleanly.

## Failure semantics

Nothing on the evaluate path throws. Every failure picks a row in the spec's fail-soft order, returns the caller's
default where there is no verified assignment, and is counted in `stats()`.

| Situation | evaluate returns | counted as |
|---|---|---|
| no document yet, refused document, stale past `max_staleness` | caller default | `evaluations.config_unavailable`, `document_failures`; `document_refusal` holds the last refusal reason |
| experiment invalid in an otherwise good document | caller default for that flag only | `evaluations.config_invalid` |
| no current certificate | the assignment, without a receipt | `evaluations.no_certificate` |
| receipt buffer full | the assignment; receipt dropped and declared as a gap | `evaluations.receipt_dropped`, `receipts_dropped_overflow` |
| a batch fails to build or sign | n/a (worker) | declared gap, `receipts_dropped_error` |
| CP answers `credential_inactive` (SDK key revoked): final, no further CP call | caller default (cache and certificate dropped) | `evaluations.config_unavailable`, `sdk_key_revoked: true` |
| collector 4xx (except 401/403/408/429) / malformed 200 or 3xx (never followed) / 5xx, 401, 403, 408, 429 | n/a (worker) | rejected / whole batch retried / backed off and retried |

A receipt is never silently lost: it is uploaded, rejected by the collector, or declared in a `dropped` span that the
collector's verifier sees as the matching gap. `close()` flushes within a deadline and counts what is still buffered as dropped (a send already in flight at the
deadline settles on its own and is not counted twice).

## When attested evidence counts

An SDK assignment is evidence only if its receipts arrive and verify. What that means for a caller:

- **Results of an SDK experiment never promote a variant by themselves.** Only sealed evidence, from decisions the
  runtime made, can do that. A person decides on an attested result.
- **Missing receipts can refuse a whole experiment.** At least 99.5 % of the receipts its chains expect must be there,
  and a chain that forks refuses it too. So call `close()` before a process exits, and watch the dropped counters in
  `stats()`.
- **Revoking an SDK key refuses the evidence of every experiment it reported for,** receipts from before the
  revocation and from the keys it was rotated from or to included. Going on takes a new experiment and a new key.
- **One live or paused SDK experiment per decision point.** A second one is refused until the first is concluded or closed.
- **Name metrics `[a-z][a-z0-9_]{0,62}`.** The upload accepts more (spec R9.4), but an experiment can only declare
  names of this form, so any other metric is stored and never analysed.
- **An experiment whose declared reward source is a judge model** (`judge:…`) is accepted only on a decision point of the
  low risk tier. Do not report a judge's score as an ordinary reward: nothing can tell them apart afterwards.

## Privacy

The unit id never leaves the process. Receipts carry `unit_tag` (HMAC under the experiment salt), and outcomes refer to
receipts by id. The OpenFeature providers put only receipt evidence in `flag_metadata`. The OTel hook never emits the
targeting key, and drops any attribute equal to it. Sentinel tests in both suites assert this. For subject erasure
(what the SDKs hold, and why nothing waits on them) see [`docs/erasure.md`](../erasure.md).

## OpenFeature and OTel

`seam_branchpoint.openfeature` and `@zer07labs/seam-branchpoint/openfeature` wrap one client each (a provider owns its
client). Reasons map to OpenFeature `SPLIT` / `DISABLED` / `DEFAULT` / `ERROR`, with the table in each README. Provider
events (READY, STALE, CONFIGURATION_CHANGED) follow the actual cache state. Both OpenFeature and OTel are optional
dependencies: the core imports neither.

## Conformance

`tests/conformance/conformance.py` runs both SDKs on the same inputs, asserts identical evaluations and receipt bytes,
and feeds each SDK's uploaded batches to the unchanged reference verifier (`reference/python/branchpoint_ref.py`).

## Old readers and the L1-D barrier

The lifecycle exploration split (`assigner: decision_api`, spec §11) must never be assigned by an SDK, and the
integration plan's L1-D barrier needs that to hold for the readers already in callers' processes, not only the tree.
`tests/compat/old_readers.py` takes every published version from its one source (up to 0.3.0 PyPI and npm, later
ones Cloudsmith), verifies its registry digest, and runs the same case table (`tests/compat/cases.json`) through each one's shipped code: core evaluate, the receipt
gate, the client end to end, the OpenFeature provider, and the whole-document refusals. HEAD runs too, built as it
ships. `--self-test` proves the probes can fail.

Result on 2026-11-30: Python 0.1.0 and 0.1.1 and npm 0.1.0 and 0.1.1 refuse every `decision_api` case on every
layer (the fail-soft reason in §3 order, no receipt, no bucket or unit tag, the sibling unaffected). So the
**minimum reader for the barrier is any published version (≥ 0.1.0)**; no caller has to upgrade for it. 0.3.0 adds
the reserved `owner` member as a second guard; readers before it assign an `owner` + `assigner: sdk` entry (recorded
as an expected gap), which the CP never produces, since its projection always carries `assigner: decision_api`.

The probe covers the reader half. The producer half (no lifecycle entry in any SDK document, the owner⇔assigner
refusal) is the control plane's L1-D test, and it must cover both the v1 document builder (which 0.1.x readers
still fetch) and the v2 one.

The check needs the registries, so it is not in the pre-push gate or per-PR CI. It runs by hand (CLAUDE.md) and in
`release.yml` after every publish, where `--require <version>` makes the new release probe itself as published.
