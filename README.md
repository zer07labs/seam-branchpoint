# seam-branchpoint

The neutral `branchpoint.v1` contract and the SDK cores and OpenFeature providers for **attested-grade
experiments**: the SDK assigns variants locally (`bpa1` buckets over a CP-signed config) and writes Ed25519-signed,
hash-chained receipts that the Seam collector verifies.

The contract, golden vectors, SDK cores and OpenFeature providers (`sdk/python`, `sdk/ts`) are available;
the current SDK release is **0.3.1**.

## Names

| Kind | Name | Status |
|---|---|---|
| Python | `seam-branchpoint` (import `seam_branchpoint`) | 0.3.1: SDK core and optional OpenFeature/OTel extras |
| npm | `@zer07labs/seam-branchpoint` | 0.3.1: SDK core and OpenFeature/OTel integration |
| Buf (BSR) | `buf.build/zer07labs/branchpoint` | module `branchpoint.v1` |

The OpenFeature providers ship as `seam_branchpoint.openfeature` and `@zer07labs/seam-branchpoint/openfeature`.

## Where the packages are

| Release | Python | npm |
|---|---|---|
| 0.3.1 and later | Seam's private package repository on Cloudsmith | the same |
| 0.3.0 and earlier | PyPI | npmjs.org |

Nothing after 0.3.0 is published on PyPI or npm. The Cloudsmith repository is for Seam's own projects; everybody else
uses 0.3.0 from the public registries, or builds from this source.

For Seam's own projects: the repository also serves the earlier releases. Take this package from that one place, so
that a package of the same name elsewhere is never picked up.

**Python with uv**, in `pyproject.toml`. `explicit` means that only the packages named under `sources` come from there.
The token goes in the environment as `UV_INDEX_SEAM_USERNAME=token` and `UV_INDEX_SEAM_PASSWORD`:

```toml
[[tool.uv.index]]
name = "seam"
url = "https://dl.cloudsmith.io/basic/zer07labs/internal/python/simple/"
explicit = true

[tool.uv.sources]
seam-branchpoint = { index = "seam" }
```

**Python with pip** can't bind one package to one index. Use the Cloudsmith address as the only index
(`--index-url`, never `--extra-index-url`); it passes the public dependencies through. The token goes in `~/.netrc`
(`machine dl.cloudsmith.io login token password <token>`):

```sh
pip install --index-url https://dl.cloudsmith.io/basic/zer07labs/internal/python/simple/ seam-branchpoint==0.3.1
```

**npm**, in `.npmrc`. This line sends every `@zer07labs` package there, and nothing else:

```
@zer07labs:registry=https://npm.cloudsmith.io/zer07labs/internal/
//npm.cloudsmith.io/zer07labs/internal/:_authToken=${SEAM_PACKAGES_TOKEN}
```

## Document versions each SDK release reads

| SDK release | `branchpoint-sdk` document `v` |
|---|---|
| 0.0.0 (placeholder) | none — reads no document |
| 0.1.0 (Python and TypeScript) | `v = 1` |
| 0.1.1 (Python and TypeScript) | `v = 1` |
| 0.3.0 (Python and TypeScript) | `v = 2` only (signed for one (tenant, env); `env` is a required client argument; `GET …/v2/branchpoint/sdk/document`). `v = 1` is retired and refused. Never assigns a lifecycle-owned entry (`assigner` `decision_api`, or the reserved `owner` member; spec §11.3). |
| 0.3.1 (Python and TypeScript) | As 0.3.0. Bug fixes. |

Every release's notes repeat its row.

## Contents

| Path | What |
|---|---|
| [`docs/spec/branchpoint-v1.md`](docs/spec/branchpoint-v1.md) | normative spec: bucket, tag, certificate, receipt, chain, verification |
| [`proto/branchpoint/v1/branchpoint.proto`](proto/branchpoint/v1/branchpoint.proto) | typed schema (buf module) |
| [`docs/mapping.md`](docs/mapping.md) | field map to `seam.event.v1` and the sealed Allocation trailer |
| [`docs/erasure.md`](docs/erasure.md) | subject erasure: what Branchpoint holds; the evidence wait never defers an erasure |
| [`contract/golden/branchpoint/`](contract/golden/branchpoint/) | golden vectors shared by every SDK and the collector |
| `reference/python`, `reference/ts` | independent reference implementations that regenerate the vectors byte-identically |
| [`contract/golden/branchpoint-sdk/`](contract/golden/branchpoint-sdk/) | golden vectors for the §8–§10 SDK wires |
| [`sdk/python`](sdk/python/README.md), [`sdk/ts`](sdk/ts/README.md) | the SDKs: client, uploader, OpenFeature provider, OTel hook |
| [`docs/sdk/overview.md`](docs/sdk/overview.md) | SDK architecture: evaluate path vs background worker, failure semantics, privacy |
| `tests/conformance/` | cross-SDK conformance: identical receipt bytes, uploads verify against the reference |

## Running an experiment

Branchpoint is an opt-in add-on on a tenant that already holds `runtime`.
Use Python 3.11+ and install the management CLI from your organization's authenticated Seam package index:

```sh
pip install seam-cli==0.5.0
# Supply your CP origin and tenant through CP_ORIGIN and TENANT first.
export SEAM_CP_URL="$CP_ORIGIN" SEAM_CP_TENANT="$TENANT"
export SEAM_CP_TOKEN_FILE="$HOME/.config/seam/human-token"
seam branchpoint list
seam branchpoint create --file experiment.json
seam branchpoint status "$EXPERIMENT_ID"
seam branchpoint update "$EXPERIMENT_ID" --expected-experiment-rev "$EXPERIMENT_REV" --file experiment-update.json
seam branchpoint transition "$EXPERIMENT_ID" shadow --file shadow.json
seam branchpoint transition "$EXPERIMENT_ID" live --expected-experiment-rev "$EXPERIMENT_REV" --file live.json
```

Configure exactly one credential source. For people, prefer `SEAM_CP_TOKEN_FILE` (or the global
`--token-file` flag before `branchpoint`): an existing owner-only regular file, mode 0600, with no symlink.
Other sources are `SEAM_CP_TOKEN`, machine credentials, or OAuth client credentials; tokens are never CLI arguments.
Machine credentials cannot create or approve experiments. `create` creates Draft; take `EXPERIMENT_ID` from
its response. Prepare JSON request files using the installed client's `seam_control_plane.types` request types;
`--file -` reads stdin. `shadow.json` and `live.json` carry the reviewed record's `content_sha256`.
Read the current revision with `status` before each update, Live or verdict submission and set `EXPERIMENT_REV`;
`expected_experiment_rev` may instead be in the JSON. The CLI never refreshes revisions or retries conflicts.

Live submits a pending approval. A second person must review `pending_live` from `status`, put its
`submission_id` and `content_sha256` in `approve-live.json`, and run this with **their own token file**:

```sh
seam --token-file "$APPROVER_TOKEN_FILE" branchpoint transition "$EXPERIMENT_ID" approve-live --file approve-live.json
seam branchpoint evidence "$EXPERIMENT_ID"
seam branchpoint transition "$EXPERIMENT_ID" paused --file pause.json
```

The server enforces separation of duties. `pause.json` carries the record's `content_sha256` and optionally
`reason: "manual"`; resuming uses `live` and a second approval again. Concluded is set by the server's stop
rules/sweeper; there is no manual Concluded transition. Inspect `status`, then submit and approve a verdict:

```sh
seam branchpoint transition "$EXPERIMENT_ID" verdict --expected-experiment-rev "$EXPERIMENT_REV" --file verdict.json
seam --token-file "$APPROVER_TOKEN_FILE" branchpoint transition "$EXPERIMENT_ID" approve-verdict --file approve-verdict.json
```

`verdict.json` carries `verdict: "stop"`, `"promote"` (with `arm`), or `"extend"` (with `extend_max_duration_s`).
The second person reviews `pending_verdict` from `status` and supplies its `verdict_id` and `content_sha256`
in `approve-verdict.json`: stop/promote closes the experiment; extend returns it to Live.
To close Draft / server-assigned Shadow where permitted, use
`seam branchpoint transition "$EXPERIMENT_ID" closed --file close.json` with the record's `content_sha256`.

Decision points use `--resource point` on `list`, `status`, `create`, and `update`:

```sh
seam branchpoint create "$POINT_ID" --resource point --file point.json
seam branchpoint update "$POINT_ID" --resource point --expected-point-rev "$POINT_REV" --file point-update.json
```

Point create sends revision 0; read `POINT_REV` with `status --resource point` before updating.
Exit codes: 0 success, 1 CP refusal (stderr JSON with `status`, plus `error` / `message` / `request_id` when present),
2 invalid configuration/input. SDK evaluation, receipts and the uploader are covered elsewhere in this README
and in [`sdk/python/README.md`](sdk/python/README.md) and [`sdk/ts/README.md`](sdk/ts/README.md).

## License

Apache-2.0.
