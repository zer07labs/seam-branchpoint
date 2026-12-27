# Old-reader check

Integration plan r10.1 §4.4 requires an old reader that meets the unknown assigner `decision_api` to refuse it
(fail-closed, never assign), in every SDK port, as an L1-D barrier test. The in-tree tests
(`sdk/python/tests/test_lifecycle_projection.py`, `sdk/ts/test/lifecycle_projection.test.ts`, the two OpenFeature test
files, `tests/conformance/`) prove this for the tree. This directory proves it for the **published** readers, the
ones running in callers' processes.

```
uv run --script tests/compat/old_readers.py               # every release up to 0.3.0 + HEAD as it would ship
uv run --script tests/compat/old_readers.py --self-test   # exit 0 only if every row FAILS (the probes can fail)
uv run --script tests/compat/old_readers.py --no-head --cloudsmith DIR --require 0.3.1   # release.yml, after publishing
uv run --script tests/compat/test_release.py              # dry run of release.yml; publishes nothing
```

**One source per version.** Up to 0.3.0 a release comes from PyPI or npm, every later one from Cloudsmith, and no
version is looked for in two places. A later version on PyPI or npm fails the run: nothing is published there any more.
The Cloudsmith repository needs a key, and the probes run downloaded code, so the two are kept apart. First
`python3 tests/compat/cloudsmith.py fetch --dir DIR --require VERSION` downloads and checks the files (key in
`CLOUDSMITH_API_KEY`), then `old_readers.py --cloudsmith DIR` reads them without a key. Without `--cloudsmith` the
later releases are not checked, and the verdict says so.

**When a release stops halfway.** `publish` asks about both packages before the first upload. If an upload then fails:

| On Cloudsmith | Do |
|---|---|
| Python or npm complete, the other missing | dispatch again with `target: npm` or `target: python` for the missing one |
| both complete, a later step failed | dispatch again with `target: check`; it uploads nothing |
| only the Python wheel or only the Python source package, or a file that Cloudsmith marks as failed | the version counts as existing and can't be completed. Delete it on Cloudsmith, then raise the version in the four places and release that. Left there, it stops every later release at "Fetch the releases back" |

If `main` has moved, a re-run is refused: dispatch a new run. If `sdk/` changed in between, don't add the missing half
from the newer commit: raise the version and release both.

Needs network (PyPI, npm), uv and Node >= 22.18. `old_readers.py` is not in the pre-push gate (a push must not depend on the
registries) and not in per-PR CI (it doesn't depend on the diff); it runs by hand and after every release.

| File | Role |
|---|---|
| `cloudsmith.py` | Before an upload: do the built files say the right name and version inside. The questions to Cloudsmith: is this version absent (before an upload), and fetch every release after 0.3.0. Any answer that is not complete stops. Runs no package code. |
| `test_release.py` | Runs the steps of `release.yml` as written against a local stand-in for Cloudsmith: no upload can reach another registry, an existing version is refused, both packages build and install. In per-PR CI. |
| `old_readers.py` | Lists versions from the registries, fetches and verifies each (wheel sha256 / npm `sha512` integrity), installs it in isolation, runs the probe, prints one row per (port, version, layer) and a verdict. HEAD is built as it ships (`uv build --wheel`, `npm pack`). |
| `cases.json` | The one case table both probes read: the `decision_api` entries, the 0.3.0 `owner` entries, the control and the whole-document cases. |
| `probe_py.py`, `probe_ts.mjs` | Use only shipped package code (no test helpers), so one file runs against 0.1.0, 0.1.1 and HEAD. |

Layers per reader: `core` (parse + evaluate: default, the fail-soft reason in spec §3 order, no bucket, no unit tag),
`receipt_gate` (the assigner-sdk twin is receipt-bearing; `evaluation_problem` refuses it under the `decision_api`
definition), `client` (a signed document from the package's own fake CP, end to end: nothing written or uploaded but
the sibling's receipt), `openfeature` (the provider resolves the caller default, `DISABLED` for `paused`, `DEFAULT`
otherwise), `document` (a projection-shaped entry with no key is refused `unindexable`, a decision_point collision
`ambiguous_lookup`; the cached document is kept and the sibling keeps assigning).

Every layer checks a control entry (`assigner: sdk`) that must assign: a probe that can't see an assignment can't
prove a refusal. `--self-test` inverts only the control, so every row must fail.

Readers before 0.3.0 do not know the reserved `owner` member and assign an `owner` + `assigner: sdk` entry. That is
recorded as `expected-gap` (pinned: a change fails the row). It is not a barrier gap, because the CP's lifecycle
projection always carries `assigner: decision_api`, which every published reader refuses.

Placeholders skipped by name: PyPI `0.0.0`, npm `0.0.0-stage` (name reservations with no reader). Any other version
that cannot be fetched, verified or installed fails the run. Yanked versions are probed.
