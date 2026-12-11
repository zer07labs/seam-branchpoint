# L1-R/seam-branchpoint: the old-reader refusal, proven on every published reader, then release 0.3.0

Wave `L1-R/seam-branchpoint` (board `decision-lifecycle-2026-12`, brief `briefs/l1r-readers.md`, last row). Integration
plan r10.1 §4.4 ("an old reader that meets the unknown assigner refuses it (fail-closed), never assigns. Tests in the
L1-D barrier: … old-reader refusal in each SDK port") and §8 row L1-R ("each repo … ends with a **released** artifact
whose version the L1-D barrier will check").

## Context

#25 (74b3562) added `ASSIGNER_DECISION_API = 3`, the lifecycle projection and the 0.3.0 `owner` reader rule, with
refusal tests in both SDKs (`sdk/python/tests/test_lifecycle_projection.py`, `sdk/ts/test/lifecycle_projection.test.ts`),
both OpenFeature providers (`sdk/python/tests/test_openfeature.py:347`, `sdk/ts/test/openfeature.test.ts:463`) and
conformance (`tests/conformance/conformance.py:82`). Those tests run against the **tree**. Their docstrings say the
`decision_api` cases "passed against the 0.2.0 reader", but 0.2.0 was never released. The readers actually in the field are
**PyPI `seam-branchpoint` 0.1.0, 0.1.1** and **npm `@zer07labs/seam-branchpoint` 0.1.0, 0.1.1** (plus empty name
placeholders PyPI 0.0.0 and npm 0.0.0-stage, which contain no reader). Nothing yet proves the *published* readers refuse.

What the published code does (read this session): 0.1.1 Python `evaluate.py:29` `ASSIGNERS = ("sdk", "runtime")`,
`_config_invalid` (`evaluate.py:95-110`) marks any other assigner invalid, `evaluate()` (`evaluate.py:166-190`) returns
the fail-soft default before bucketing, and `chain.evaluation_problem` (`chain.py:207-212`) refuses a receipt for
`assigner != "sdk"`. npm 0.1.0 and 0.1.1 `dist/evaluate.js:14` have the same `ASSIGNERS`. So the refusal is expected to
hold; this plan turns that expectation into evidence that runs against the real artifacts.

API drift between 0.1.x and HEAD that a cross-version probe must tolerate: the document v2 `env` binding (Flows W1) —
Python `FakeCP.__init__`/`BranchpointClient.__init__` gained a required `env` kwarg; TS `FakeCpOptions`/`ClientOptions`
gained `env` (0.1.0 and 0.1.1 fake types are identical; 0.1.x constructors ignore unknown members, `client.js:88`,
`fake.js:55`). Also: at HEAD `decision_point` is required (missing → malformed, `document.py:109`), in 0.1.x it is
optional, so every probe entry carries one. Python `experiment_json` requires salt bytes; the no-salt case deletes
`salt_hex` and `salt_kid`. The OpenFeature providers, reason names, `Assignment` fields and `stats()` keys are
unchanged since 0.1.1. A `decision_api` entry is refused per entry on every reader: whole-document refusal happens
only on `unindexable` / `ambiguous_lookup` (`document.py:202-214`, `document.js` ~150-170). The TS `fake.js` ships in `dist/` but is not in the package
`exports` map (only `.` and `./openfeature`), so the probe imports it by file path. Test helpers under `tests/` and
`test/` are not shipped and must not be used.

Release precondition: PROGRESS "Flows W5" / DECISIONS:274 hold the 0.2.0+ release until the CP serves
`/v2/branchpoint/sdk/document` in prd (CP P8). Verified 2026-11-30: `cp.seam.zer07labs.com` and
`cp.partner.seam.zer07labs.com` answer 401 on `/v2/branchpoint/sdk/document` and 404 on an unknown `/v2/branchpoint/*`
route, so the route is deployed and auth-gated (routing precedes auth). The CP's v2 builder and P8 merged 2026-11-23
(seam-control-plane 83e53ea0, 49ede706) and CP main deploys on merge. `/v1/branchpoint/sdk/document` also still
answers 401, so the 0.1.x readers in the field keep working; this plan proves their reader half only. The hub slice for this repo already equals the hub (`seam/contract/slices/seam-branchpoint.json`
@632efdc5f, group sha256s identical); none of the seam#320 pins (decision-cert v0.10.0, gate_response v2, config v2,
gate_policy.v1) are in this repo's slice, so no re-vendor.

## Phases

### P1 — old-reader probes and driver
- **Status:** DONE (2026-11-30). Risk: complex. Divergences: wheels-only via uv `--no-build` (uv has no
  `--only-binary`); published wheels are downloaded, sha256-checked and installed by path (not by name); 300 units per
  case, not 500; `document` is a fifth row per reader; `--self-test` inverts a separate `control-sdk` entry and requires
  every row to fail *on the control*; `--versions` dropped (not needed); `--wait` added for `--require` (registry lag);
  a registry listing no published reader fails the run. Receipts-written count on 0.1.x is covered by the per-call
  no-receipt check and the upload subset check, not an exact count.
- **Delivers:** `tests/compat/` — a driver that resolves every published reader from the registries, installs each in
  isolation, runs a black-box probe against its *public* package code, and runs the same probe against HEAD.
- **Depends on:** none.
- **Files:** `tests/compat/old_readers.py` (uv script, the driver), `tests/compat/cases.json` (the one case table
  both probes read), `tests/compat/probe_py.py`, `tests/compat/probe_ts.mjs`, `tests/compat/README.md`.
- **Approach:**
  - Driver lists versions live (PyPI JSON `https://pypi.org/pypi/seam-branchpoint/json`, `npm view … versions --json`),
    so a new release is covered without editing. Placeholders are skipped by an explicit, named list
    (`0.0.0` PyPI, `0.0.0-stage` npm) with the reason printed; any other version that fails to install is a FAILURE,
    never a skip. A yanked version is still in the field and is probed (`==V` installs it). Optional `--versions`.
    Each probed artifact's registry digest (PyPI wheel sha256, npm `dist.integrity`) is recorded in the summary, so
    the evidence names exact bytes.
  - Python: per version `uv run --isolated --no-project --python 3.12 --with seam-branchpoint==V --with
    openfeature-sdk==0.8.1 python -I tests/compat/probe_py.py` with `--only-binary :all:` (PyPI also has sdists); HEAD is tested as it
    ships: `uv build --wheel` into the scratch dir and `--with <that wheel>` (a `--with ./sdk/python` path install is
    cached by uv and would run a stale build after a source edit, since the version string doesn't change). The probe prints the
    imported `__version__` and `__file__` and the driver asserts the version matches (so HEAD and a cached wheel can't
    be confused).
  - TS: per version `npm pack` into a fresh scratch dir, extract, `npm install --no-save` the peers
    (`@openfeature/server-sdk`, `@opentelemetry/api` at the versions `sdk/ts/package.json` dev-pins) next to it, run
    `node tests/compat/probe_ts.mjs <package dir>`; HEAD uses `npm pack` of `sdk/ts` after `npm run build` (exercises the
    `files` whitelist and `exports`). Peers pinned to `sdk/ts/package.json`'s dev pins, including `@openfeature/core`,
    installed with `--ignore-scripts`. Scratch dirs are
    created with `mkdtemp` and removed at the end.
  - The probes use only what ships: Python `seam_branchpoint` (`_fake`, `document.parse_experiment`,
    `evaluate.evaluate`, `chain.evaluation_problem`, `BranchpointClient`, `openfeature.BranchpointProvider`); TS `dist/`
    (`index.js` incl. `parseExperiment`, `evaluate`, `evaluationProblem`, `BranchpointClient`; `fake.js` by path;
    `openfeature/index.js`). Kwargs drift (`env`) handled by `inspect.signature`
    filtering in Python; TS passes `env` always (older options objects ignore unknown members).
  - Four layers, per case: (1) **core** — `parse_experiment` + `evaluate` over 500 units: outcome `default`, no
    receipt, no bucket and no unit tag (salt nondisclosure, reader half); (2) **receipt gate** (only the cases whose `sdk` twin is
    receipt-bearing: live, by decision_point, numeric, null) — the twin differs only in `assigner`; its evaluation is
    receipt-bearing and `evaluation_problem` / `evaluationProblem` accepts it for the twin and refuses it for the
    `decision_api` definition; (3) **client end to end** — a signed document from the package's own `FakeCP`
    holding a live sibling split plus the cases; every case returns the caller default with the expected reason, no
    receipt, `receipts_written` unchanged, and the sibling still assigns and is the only receipt uploaded (seq 0);
    (4) **OpenFeature** — a fresh client per provider (the Python provider owns its client, `openfeature/__init__.py:57`);
    resolves the caller default with no variant, reason `DISABLED` for `paused` and `DEFAULT` otherwise, and
    `flag_metadata == {bp_reason, experiment_id}`.
  - Whole-document cases (client layer, separate documents): a projection-shaped entry with no `key`/`experiment_id`
    → document refused `unindexable`, nothing assigned; an entry whose `decision_point` collides with a sibling key →
    `ambiguous_lookup`. Fail-closed on every reader; asserted, so the behaviour is pinned.
  - Cases (fail-soft order, spec §3): `decision_api` live → `config_invalid`; found by `decision_point` too; no salt →
    `salt_absent`; paused → `paused`; numeric (`3`) and `null` assigner → `config_invalid`. The `owner` cases (0.3.0
    rule, §11.3) are refused on readers ≥ 0.3.0; on 0.1.x `owner` + `assigner: sdk` is observed to **assign**, recorded
    as an `expected-gap` row (pinned, so a change is detected). Not a barrier gap: the CP projection always carries
    `assigner: decision_api`.
  - **Negative control, every version:** the same live entry with `assigner: "sdk"` must assign and receipt. If it
    doesn't, the probe is vacuous for that version and the run FAILS. This is what makes a green result mean something.
  - Output: one line per (port, version, layer) and a final JSON summary; exit 1 on any failure.
  - Rejected: reusing the in-repo test files against old wheels (fixtures depend on HEAD-only helpers; tried, they
    error in collection); running this in per-PR CI (it downloads from public registries and doesn't depend on the
    PR's diff — the in-tree tests already cover HEAD in CI).
- **Edge cases & failure modes:** registry unreachable → FAIL with the HTTP status, never "0 versions, pass"; a version
  that yanked/404s → FAIL; a version whose public API lacks a probe entry point → FAIL naming the symbol (so drift is
  visible, not skipped); scratch cleanup on error (try/finally); `-I` isolation for Python run on downloaded code.
- **Acceptance criteria:**
  1. `uv run --script tests/compat/old_readers.py` exits 0 and prints PASS rows for python 0.1.0, 0.1.1, HEAD and ts
     0.1.0, 0.1.1, HEAD, for all four layers, with the imported version shown.
  2. The placeholder versions are listed as skipped with their reason; no other skip exists.
  3. `--self-test` (the probe expects refusal of the `sdk` twin instead) makes **every** (port, version, layer) row
     FAIL, and the driver checks that itself and exits 0 only if all rows failed.
  4. HEAD rows refuse the `owner` cases; 0.1.x rows show them `expected-gap (assigns)`.
  5. The summary carries each artifact's registry digest.
- **Tests:** the driver's `--self-test` (AC3) plus the run itself (AC1). Shown in PROGRESS with output tails.

### P2 — gate wiring, docs, tracked files, release bookkeeping
- **Status:** DONE (2026-11-30). Risk: simple. Also reconciled spec §5 line 36 (v1 "no SDK verifies it" → 0.1.x
  still do) and dated the "every published reader" lists so they don't go stale after 0.3.0.
- **Delivers:** the check in the local gate, the L1-D evidence and minimum reader version documented, stale docstrings
  corrected, version notes for 0.3.0.
- **Depends on:** P1.
- **Files:** `CLAUDE.md` (a separate "Release / compat (needs registry access)" block, not the pre-push gate, so a
  push never depends on PyPI/npm being reachable), `.github/workflows/release.yml` (a post-publish `compat` job,
  `needs: [pypi, npm]`, runs the driver so each release probes itself as published), `docs/sdk/overview.md` (a short "Old readers and the L1-D barrier"
  section), `sdk/python/tests/test_lifecycle_projection.py` + `sdk/ts/test/lifecycle_projection.test.ts` (docstring:
  "passed against the 0.2.0 reader (never released)" → points at `tests/compat/` as the evidence on the published 0.1.x
  readers), `docs/spec/branchpoint-v1.md:538` (the same claim), `PROGRESS.md`, `DECISIONS.md`.
- **Approach:** state plainly: every published reader (0.1.0, 0.1.1) refuses `decision_api` entries fail-closed; the
  L1-D barrier's minimum reader for this repo is therefore **any published version ≥ 0.1.0**, and 0.3.0 is the
  first that also refuses the `owner` member (defence in depth, not required by the barrier since the CP projection
  always carries `assigner: decision_api`). The released artifact for L1-R is 0.3.0. State that the probe covers the reader half; the
  L1-D "SDK-document exclusion" test (CP) must cover both the v1 and v2 document builders, since 0.1.x readers still
  fetch v1. Record in DECISIONS why the check runs at release and by hand, not per PR.
- **Acceptance criteria:** CLAUDE.md lists the command; overview names the versions verified, the date, and the
  minimum; no remaining text claims 0.2.0 was the old-reader evidence; full local gate green.
- **Tests:** the full local gate from CLAUDE.md.

### P3 — release 0.3.0 (after merge)
- **Status:** TODO. Risk: complex.
- **Delivers:** `seam-branchpoint 0.3.0` on PyPI and `@zer07labs/seam-branchpoint 0.3.0` on npm.
- **Depends on:** P2 merged to main.
- **Approach:** `gh workflow run release.yml --ref main -f target=both`; watch; the post-publish `compat` job probes
  0.3.0 as a *published* reader (owner cases refused on it); verify both registries list 0.3.0.
  Publishing is irreversible; the owner lifted K0 ("publishing may proceed", OWNER-DECISIONS) and the brief requires a
  released artifact. The release guard refuses an already-published version and mismatched versions. The /v2
  precondition is verified above.
- **Failure modes:** one registry publishes and the other fails → re-dispatch with that `target` only (the guard
  refuses the published one); never bump the version to work around it.
- **Acceptance criteria:** both registries show 0.3.0; the post-release probe run is PASS including 0.3.0 rows;
  PROGRESS records the run id.

## Long-term posture
No contract, proto or golden change; no one-way door in the PR (test/docs only). The release is irreversible but
pre-authorized and mechanically guarded. The driver discovers versions from the registries, so it stays correct as
releases accumulate; its cost grows linearly with versions (seconds each).

## Enterprise concerns
Downloaded packages are untrusted code: Python runs with `-I`, each in an isolated env; npm packages are extracted to
fresh temp dirs and nothing is run from inside them except the probe passing the path. No secrets involved.

## Open questions
None critical. Decided (Opus): local gate, not CI (network, diff-independent); the probe lives under `tests/compat/`.

## Plan review
Round 1 (fresh Opus, against code and the published tarballs/wheels): REVISE. Applied: name `evaluationProblem`;
`decision_point` and salt-deletion drift; HEAD built as a wheel / `npm pack` (stale uv path-install cache bug); peers
incl. `@openfeature/core`, `--ignore-scripts`; layer-2 case subset; OF reason mapping explicit; fresh client per
provider; whole-document cases; owner rows as pinned expected gaps; AC3 requires every row to fail; yanked versions
probed, wheels only; registry digests recorded; compat block separate from the pre-push gate; spec :538; barrier
scope (v1 and v2 builders); post-publish compat job in release.yml; one shared case table. Release precondition:
the reviewer asked for an authenticated v2 fetch; decided (Opus) the merged+deployed CP P8/B4 plus the routed,
auth-gated prd endpoint suffice, since a 0.3.0 reader fails soft on any bad document and the CP keeps serving v1.
Not taken: a weekly scheduled run (one line in DEFERRED.md). Round 2: not needed (all items mechanical).
