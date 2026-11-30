#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["protobuf>=5.28"]
# ///
"""Proto shape gate for the branchpoint.v1 contract (spec §11).

Builds the module with `buf build` and checks the lifecycle projection's frozen shape:
- `ASSIGNER_DECISION_API = 3` and the new enums' values;
- `LifecycleExplorationProjection`'s exact field numbers, names and types;
- salt nondisclosure, structurally: the projection has no `bytes` field and no field whose name looks like key
  material (salt, kid, key, commit, seed, secret), so no `bk_`-readable form can carry anything derived from `K_x`;
- `ExperimentDef` (the SDK's view) is unchanged: the projection never became an SDK-document field.

Run from the repo root: `uv run --script tests/contract/test_proto_shape.py` (needs `buf` on PATH).
`--self-test` also proves the gate fails on a projection that grew a `bytes salt` field.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

from google.protobuf import descriptor_pb2

REPO = Path(__file__).resolve().parents[2]
F = descriptor_pb2.FieldDescriptorProto

KEY_MATERIAL = re.compile(r"salt|kid|key|commit|seed|secret", re.IGNORECASE)

ENUMS = {
    "Assigner": {"ASSIGNER_UNSPECIFIED": 0, "ASSIGNER_RUNTIME": 1, "ASSIGNER_SDK": 2, "ASSIGNER_DECISION_API": 3},
    "ExperimentOwner": {"EXPERIMENT_OWNER_UNSPECIFIED": 0, "EXPERIMENT_OWNER_DECISIONS_LIFECYCLE": 1},
    "ExplorationArm": {"EXPLORATION_ARM_UNSPECIFIED": 0, "EXPLORATION_ARM_EXPLORE": 1, "EXPLORATION_ARM_CONTROL": 2},
    "ProjectionState": {"PROJECTION_STATE_UNSPECIFIED": 0, "PROJECTION_STATE_LIVE": 1, "PROJECTION_STATE_PAUSED": 2,
                        "PROJECTION_STATE_CONCLUDED": 3},
}

PROJECTION = {  # number: (name, type, type_name)
    1: ("experiment_id", F.TYPE_STRING, ""),
    2: ("owner", F.TYPE_ENUM, ".branchpoint.v1.ExperimentOwner"),
    3: ("assigner", F.TYPE_ENUM, ".branchpoint.v1.Assigner"),
    4: ("lifecycle_attempt_id", F.TYPE_STRING, ""),
    5: ("point_id", F.TYPE_STRING, ""),
    6: ("rate_bp", F.TYPE_UINT32, ""),
    7: ("state", F.TYPE_ENUM, ".branchpoint.v1.ProjectionState"),
    8: ("decisions_rev", F.TYPE_UINT64, ""),
}

EXPERIMENT_DEF = {1: "experiment_id", 2: "key", 3: "decision_point", 4: "mode", 5: "state", 6: "bucket_version",
                  7: "salt", 8: "salt_kid", 9: "arms", 10: "budget_bp", 11: "variant_kind", 12: "assigner"}


def build(proto_root: Path) -> descriptor_pb2.FileDescriptorProto:
    out = subprocess.run(["buf", "build", str(proto_root.parent), "-o", "-#format=binpb"], check=True,
                         capture_output=True).stdout
    fds = descriptor_pb2.FileDescriptorSet.FromString(out)
    files = [f for f in fds.file if f.package == "branchpoint.v1"]
    if len(files) != 1:
        raise SystemExit(f"expected one branchpoint.v1 file, got {[f.name for f in files]}")
    return files[0]


def check(fd: descriptor_pb2.FileDescriptorProto) -> list[str]:
    errs: list[str] = []
    enums = {e.name: {v.name: v.number for v in e.value} for e in fd.enum_type}
    for name, want in ENUMS.items():
        if enums.get(name) != want:
            errs.append(f"enum {name}: {enums.get(name)} != {want}")
    msgs = {m.name: m for m in fd.message_type}
    proj = msgs.get("LifecycleExplorationProjection")
    if proj is None:
        return errs + ["message LifecycleExplorationProjection is missing"]
    got = {f.number: (f.name, f.type, f.type_name) for f in proj.field}
    if got != PROJECTION:
        errs.append(f"LifecycleExplorationProjection fields {got} != {PROJECTION}")
    for f in proj.field:
        if f.type == F.TYPE_BYTES:
            errs.append(f"salt nondisclosure: LifecycleExplorationProjection.{f.name} is a bytes field")
        if KEY_MATERIAL.search(f.name):
            errs.append(f"salt nondisclosure: LifecycleExplorationProjection.{f.name} names key material")
        if f.type == F.TYPE_MESSAGE:
            errs.append(f"LifecycleExplorationProjection.{f.name} is a message field (could nest key material)")
    if proj.oneof_decl or proj.nested_type:
        errs.append("LifecycleExplorationProjection must stay flat (no oneofs, no nested messages)")
    ed = msgs.get("ExperimentDef")
    ed_fields = {f.number: f.name for f in ed.field} if ed else {}
    if ed_fields != EXPERIMENT_DEF:
        errs.append(f"ExperimentDef changed: {ed_fields} != {EXPERIMENT_DEF}")
    return errs


def self_test() -> None:
    """The gate must reject a projection that grew `bytes salt = 9;`."""
    src = (REPO / "proto/branchpoint/v1/branchpoint.proto").read_text("utf-8")
    marker = "  uint64 decisions_rev = 8;\n"
    assert marker in src
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "proto"
        (root / "branchpoint/v1").mkdir(parents=True)
        (root / "branchpoint/v1/branchpoint.proto").write_text(src.replace(marker, marker + "  bytes salt = 9;\n"))
        (Path(tmp) / "buf.yaml").write_text("version: v2\nmodules:\n  - path: proto\n")
        errs = check(build(root))
    if not any("bytes field" in e for e in errs) or not any("names key material" in e for e in errs):
        raise SystemExit(f"self-test: the gate did not catch a bytes salt field: {errs}")
    print("self-test OK — a projection with `bytes salt` is refused")


def main() -> int:
    errs = check(build(REPO / "proto"))
    for e in errs:
        print(f"FAIL {e}")
    if errs:
        return 1
    print("OK — branchpoint.v1 projection shape and salt nondisclosure hold")
    if "--self-test" in sys.argv:
        self_test()
    return 0


if __name__ == "__main__":
    sys.exit(main())
