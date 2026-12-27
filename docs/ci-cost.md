# CI cost

The cost rules for this repo's Actions, written during the initial CI-cost pass (2026-11-08).

## Baseline (measured)

- **Spend over the last 30 days: zero.** The repo had no workflow runs before this PR (`gh run list` is empty).
  The org billing endpoint for Actions usage does not answer for this account (HTTP 410), so the per-workflow
  breakdown comes from run history, and there is none.
- Nothing is removed by this pass, because nothing existed before it. The rules below are the starting point.

## What runs

| Workflow | Trigger | Jobs | Runner | Billed per run |
|---|---|---|---|---|
| `ci` | `pull_request` (opened, synchronize, reopened, ready_for_review) | 4 (`changes`, `contract gate`, `perf gate (python)`, `perf gate (ts)`) | `blacksmith-2vcpu-ubuntu-2404`; both perf gates on `blacksmith-8vcpu-ubuntu-2404` | about 1 + 3 + 1 + 1 minutes, each 8-vCPU minute at 4× the 2-vCPU rate: about 12 2-vCPU-equivalent minutes (see the perf section below) |
| `ci` | `pull_request` that changes only `docs/**/*.md` | 2 (`changes`, `contract gate`); the perf gates report as skipped | `blacksmith-2vcpu-ubuntu-2404` | about 4 minutes |
| `ci` | `merge_group` | as for `pull_request` | same | same |
| `ci` | `workflow_dispatch` | 3 (no filter) | same | about 11 2-vCPU-equivalent minutes |
| `ci` | push to `main` | none | n/a | 0 (the PR or the queue already ran that tree) |
| `release` | `workflow_dispatch` from `main` only | `guard`, `build`, `publish` (Cloudsmith, Python and/or npm), then `compat` (the old-reader check, `tests/compat/`) | Blacksmith 2-vCPU | not measured yet; four jobs, so at least 4 minutes, once per release |

## Rules applied

1. **One job for the suite without perf.** Each job is billed rounded up to the minute. `contract gate` takes 2 to 3
   minutes in all, so splitting it would raise the bill for little gain in feedback time. The perf tests are separate
   jobs because they need another runner (see the perf section below), and the path filter `changes` is one so that the
   perf gates can start or be skipped without waiting for `contract gate` (rule 4).
2. **The smallest runner that fits.** The 2-vCPU Blacksmith label is the smallest the org uses. Only the perf gates have
   a measured need for more, and they run on 8 vCPU.
3. **Concurrency with cancel-in-progress on PRs.** A new push to a PR cancels the run it supersedes. The group is
   keyed by event and ref, so queue runs and manual runs are never cancelled.
4. **A docs-only change starts no 8-vCPU job.** `changes` runs `scripts/ci_changes.py` on every pull request and queue
   entry. It skips the two perf gates only if every changed file is a document (`docs/**/*.md`) that no perf gate reads.
   Any other path, an empty list, or an error in the filter or in the job runs them.
   - `contract gate` is never skipped: it takes about 2.5 minutes on the smallest runner, its tests may read any document,
     and it refuses planning files.
   - A document that a perf gate reads must be in `READ_BY_PERF` in the script (none is today). The perf gates delete
     every unlisted document before they start, so a test that reads one fails in the pull request that adds the read.
   - A skipped perf gate reports as skipped, which satisfies a required check.
   - `scripts/test_ci_changes.py` tests the filter and its use in `ci.yml`, in `contract gate`.
5. **No duplicate runs.** There is no `push` trigger, so a merge does not re-run the tree the PR already proved.
6. **Local gate first.** The commands in `CLAUDE.md` are the full gate. Run them before pushing, and re-run CI
   only for an infrastructure failure, once.

## Estimate

About 12 2-vCPU-equivalent minutes per PR push, of which 8 are the two perf gates, and about 4 for a push to a
docs-only PR. There is no recurring or scheduled spend.

## SDK suites update (2026-11-08)

The SDK suites are added to the same single job rather than new jobs, so the per-job minute rounding is paid once:
the Python SDK on the 3.11 floor (with extras, core only, then the `openfeature-sdk` floor), the TypeScript SDK
(`npm ci`, typecheck, build, tests), and the cross-SDK conformance script. uv and npm caches are keyed on
`sdk/python/uv.lock` and `sdk/ts/package-lock.json`. Measured locally, the added work takes about 85 s for Python (two full runs plus the floor), 30 s for TS and 17 s for
conformance; CI has not been measured yet. With the 3.11 download and installs, the estimate is **about 4 billed minutes per PR push** (was about 1), still on
the smallest runner, still no recurring spend. The perf tests run in CI with the same bounds; if the 2-vCPU runner
cannot meet them, that is reported as a finding, not hidden by loosening the bound. The timeout is 20 minutes.

## Perf job and required checks (2026-11-10)

PR #5 merged with `contract gate` red: Python `test_perf` measured p99 = 51.2 µs against the 50 µs bound on the
2-vCPU runner (the evaluate thread and the signing worker share two cores), and `main` had no protection, so nothing
stopped the merge. Two changes:

- **The wall-clock tests leave `contract gate` and run as two jobs, one per SDK, with the bounds unchanged** (p99 < 50 µs
  and >= 20k attested evals/s in both). `contract gate` runs everything else (`--ignore=tests/test_perf.py`,
  `npm run test:unit`). This is the measured need that rules 1 and 2 name. Locally,
  `pytest` and `npm test` still run everything. Measured on PR #6:

  | Host | Python p99 | Python 20k/s | TS p99 | TS 20k/s |
  |---|---|---|---|---|
  | Blacksmith 2 vCPU (PRs #2–#5) | 51.2 µs ✘ on #5 | ✔ | ~14 µs ✔ | ~21k, 0 drops ✔ (5/5) |
  | Blacksmith 4 vCPU (2 runs) | 30.4 ✔ / 57.5 ✘ | ✔ | 38.7 ✔ | 6.7k ✘ |
  | GitHub `ubuntu-24.04` | 46.7 ✔ | 13.2k ✘ | not reached | not reached |
  | Blacksmith 8 vCPU | 29.5 ✔ | ✔ | 15.4 ✔ | 16.9k ✘ |

  - `perf gate (python)` runs on **Blacksmith 8 vCPU**, the only host with headroom. The evaluate thread and the
    signing worker compete for cores.
  - `perf gate (ts)` also runs on **Blacksmith 8 vCPU** since #7. It used to sign every receipt on Node's main thread, so
    throughput was capped by one core's Ed25519 rate (~27k/s on a fast core, below 20k/s on the CI cores) and the
    10k buffer overflowed. The uploader now signs each batch's receipts ahead on libuv's threadpool
    (`Signer.signAsync`), so a bigger host spends its spare cores on signing. Measured locally (Node 22.18, Linux,
    paced sweep): main topped out at ~27k/s with drops at 30k; the fix sustained 30k/s with zero drops and ~33–39k/s
    peak. The bound is unchanged.
  - Cost: two 8-vCPU minutes per push, none for a docs-only PR (rule 4).
- **Ruleset `main` (repo settings, not in git).** It requires a pull request plus the `contract gate` and `perf gate (python)`
  checks, and `perf gate (ts)` again since #7 landed (it was advisory until then), and it blocks deletion and force-push. It has no bypass actors, so `gh pr merge` refuses a red or pending
  PR, and auto-merge (now enabled) waits for green. Every suite job reports on every run, the perf gates as skipped for a
  docs-only change, so a required check is never missing.
