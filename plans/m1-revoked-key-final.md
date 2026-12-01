# M1 — the SDKs treat a revoked SDK key as final; a closed client holds no key

Source: security-hardening W0 brief `s0-seam-branchpoint.md` (owner decisions 2026-11-30), audit finding
"M+ branchpoint ts client.ts:527,620,284 attests after sdk_key_revoked MED; python client.py:268 keeps sdk key after
close LOW". Re-verified on main ace1b18: both still present.

## Findings (verified)
- TS `#docFail`/`#certFail` (client.ts:527,620) treat a CP `credential_inactive` like any `fail`: the poll and the
  renewal keep running on the poll schedule, the cached document keeps serving, and `#evaluate` (client.ts:284) keeps
  attesting under the current certificate until its `notAfter`. Python does the same (`_tick` re-polls/renews).
- Python `close()` drops the workload key but keeps `self._sdk_key` (the SDK-key private key). TS `close()` keeps
  `#sdkKey` too.

## Design
- **Trigger:** a CP route answer whose disposition reason is `credential_inactive` (CP `machine-auth.ts`: the
  credential is authenticated but not live — revoked, expired, rotated out, tenant disabled; only the key holder can
  reach it). `unauthorized` / `forbidden` stay retryable: `unauthorized` is also a CP restart (`iat < bootedAt`) or
  clock skew, so treating it as final would brick fleets on a CP deploy.
- **Effect (final for the client's lifetime, both SDKs):** drop the cached document and the certificate (evaluate →
  row 1 `config_unavailable`, never attested), drop the workload key and the SDK key, stop the poll and renewal
  timers; `refresh()`/`renewCertificate()` (py `refresh_document`/`renew_certificate`) return `credential_inactive`
  without a network call. Receipts already buffered (attested while the key was live) still upload; close works as
  before. New `stats()` key `sdk_key_revoked` (bool) in both SDKs.
- `cpDisposition` / `cp_disposition` and the golden `cp_dispositions` vectors are unchanged (the action is still
  `fail credential_inactive`); the finality is client state. Spec R10.7 gains the exception.
- **Close:** both SDKs drop the SDK key reference on close.

## Phases
### P1 — TS + Python implementation, tests, docs. Status: DONE
- `sdk/ts/src/client.ts`, `sdk/python/src/seam_branchpoint/client.py`.
- Tests: revoked on document and on certificate route → no further CP calls (timers and manual), evaluate default
  unattested, cache dropped, keys dropped; closed python client holds no key (`_sdk_key`, `_key`, slots).
- Docs: spec R10.7, `docs/sdk/overview.md`, both READMEs (stats key), DECISIONS.
