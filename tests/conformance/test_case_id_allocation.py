"""A case id (a uuid) as the Branchpoint unit, and 100 vectors that every implementation must give.

    uv run --project sdk/python pytest tests/conformance/test_case_id_allocation.py
    python3 tests/conformance/test_case_id_allocation.py --write     # after a deliberate change of the cases

Every expected value comes from `expected()` below: spec §3 (docs/spec/branchpoint-v1.md) written a second time, with
its own HMAC and no import from the SDK. The SDK is only compared with it. All ids, salts and tenants are made up.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from functools import lru_cache
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
VECTORS = REPO / "contract/golden/branchpoint-sdk/case-id-vectors.json"
# A lower-case uuid of version 4 or 7.
CASE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
ABOUT = ("Made-up data. Case ids as the unit of branchpoint.v1 (bpa1, spec §3). `vectors`: 100 valid case_ids; "
         "a reader must give the same outcome, variant_id, propensity_bp, reason, bucket and unit_tag. `refused_ids`: "
         "not a case_id; a caller refuses them before hashing. `v1` there is what the published v1 does if asked.")


# --- the second implementation of spec §3 -------------------------------------------------------------------------
def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """RFC 2104 by hand; every key here is 32 bytes."""
    block = key.ljust(64, b"\0")
    inner = hashlib.sha256(bytes(x ^ 0x36 for x in block) + message).digest()
    return hashlib.sha256(bytes(x ^ 0x5C for x in block) + inner).digest()


def bucket_of(salt: bytes, experiment_id: str, unit: str) -> int:
    mac = hmac_sha256(salt, b"bpa1\n" + experiment_id.encode() + b"\n" + unit.encode())
    return int(mac[:8].hex(), 16) % 10000


def expected(e: dict, unit: str) -> dict:
    def answer(outcome, variant_id="", propensity_bp=10000, reason="", bucket=None, unit_tag=None):
        return {"outcome": outcome, "variant_id": variant_id, "propensity_bp": propensity_bp, "reason": reason,
                "bucket": bucket, "unit_tag": unit_tag}

    weights = [a["weight_bp"] for a in e["arms"]]
    salt = None if e["salt_hex"] is None else bytes.fromhex(e["salt_hex"])
    split = e["mode"] == "split"
    # The fail-soft table, rows 3 to 9, first match wins.
    if e["assigner"] == "runtime":
        return answer("default", reason="ASSIGNED_BY_RUNTIME")
    if e["state"] == "paused":
        return answer("default", reason="paused")
    if e["bucket_version"] != "bpa1":
        return answer("default", reason="unsupported_bucket_version")
    if salt is None:
        return answer("default", reason="salt_absent")
    if (hashlib.sha256(salt).hexdigest()[:8] != e["salt_kid"]
            or len({a["variant_id"] for a in e["arms"]}) != len(weights)
            or (split and (sum(weights) not in (0, 10000) or e["budget_bp"] != 0))
            or (not split and len(weights) != 1)):
        return answer("default", reason="config_invalid")
    if (split and sum(weights) == 0) or (not split and e["budget_bp"] == 0):
        return answer("default", reason="paused")
    if unit == "":
        return answer("default", reason="empty_unit")
    bucket = bucket_of(salt, e["experiment_id"], unit)
    tag = hmac_sha256(salt, b"bpa1-tag\n" + unit.encode())[:16].hex()
    if not split:
        budget = e["budget_bp"]
        if bucket < budget:
            return answer("held_out", "", budget, "", bucket, tag)
        return answer("variant", e["arms"][0]["variant_id"], 10000 - budget, "", bucket, tag)
    left = bucket
    for arm in e["arms"]:
        if left < arm["weight_bp"]:
            return answer("variant", arm["variant_id"], arm["weight_bp"], "", bucket, tag)
        left -= arm["weight_bp"]
    raise AssertionError("weights that sum to 10000 own every bucket")


# --- the cases ----------------------------------------------------------------------------------------------------
@lru_cache(maxsize=None)
def thing(n: int) -> str:
    """Made-up case_id number n; even numbers are version 4, odd ones version 7 with a time in 2026."""
    h = hashlib.sha256(f"made-up thing {n}".encode()).hexdigest()
    if n % 2:
        h = "019b" + h[4:]
    return f"{h[:8]}-{h[8:12]}-{'47'[n % 2]}{h[13:16]}-{'89ab'[int(h[16], 16) % 4]}{h[17:20]}-{h[20:32]}"


def experiment(name: str, weights: list[int], *, tenant="tenant-a", env="live", ulid="", **over) -> dict:
    """`ulid` gives two experiments one id. The salt depends on tenant and id, as the control plane derives it."""
    digits = hashlib.sha256(f"made-up experiment {ulid or name}".encode()).digest()
    eid = "01" + "".join("0123456789ABCDEFGHJKMNPQRSTVWXYZ"[b % 32] for b in digits[:24])
    salt = hashlib.sha256(f"made-up salt {tenant} {eid}".encode()).digest()
    return {"arms": [{"variant_id": f"arm-{i}", "weight_bp": w} for i, w in enumerate(weights)], "assigner": "sdk",
            "bucket_version": "bpa1", "budget_bp": 0, "env": env, "experiment_id": eid, "mode": "split",
            "salt_hex": salt.hex(), "salt_kid": hashlib.sha256(salt).hexdigest()[:8], "state": "live",
            "tenant": tenant, "variant_kind": "policy", **over}


def build() -> dict:
    experiments: dict[str, dict] = {}
    rows: list[tuple[str, str, str]] = []  # (case, experiment, case_id)

    def at(name: str, e: dict, buckets: list[int]) -> None:
        """One row per wanted bucket: the first made-up thing that falls into it."""
        experiments[name] = e
        salt, want, found, n = bytes.fromhex(e["salt_hex"]), set(buckets), {}, 0
        while len(found) < len(want):
            b = bucket_of(salt, e["experiment_id"], thing(n))
            if b in want and b not in found:
                found[b] = thing(n)
            n += 1
        rows.extend((f"bucket {b}", name, found[b]) for b in buckets)

    at("half", experiment("half", [5000, 5000]), [0, 4999, 5000, 9999])
    at("thirds", experiment("thirds", [3333, 3333, 3334]), [0, 3332, 3333, 3334, 6665, 6666, 6667, 9999])
    at("one-arm", experiment("one-arm", [10000]), [0, 5000, 9999])
    borders = [1428 * i for i in range(1, 7)]
    at("seven-arms", experiment("seven-arms", [1428] * 6 + [1432]),
       [0, *(b for x in borders for b in (x - 1, x)), 9999])
    at("twenty-arms", experiment("twenty-arms", [500] * 20), [0, 499, 500, 4999, 5000, 7250, 9499, 9500, 9501, 9999])
    at("empty-arms", experiment("empty-arms", [0, 2500, 0, 7500, 0]), [0, 2499, 2500, 9999])
    at("first-arm-1bp", experiment("first-arm-1bp", [1, 9999]), [0, 1, 9999])
    at("last-arm-1bp", experiment("last-arm-1bp", [9999, 1]), [0, 9998, 9999])
    # One experiment whose first arm is widened from 10% to 50%: the same five things before and after.
    at("widen-before", experiment("widen-before", [1000, 9000], ulid="widen"), [0, 999, 1000, 4999, 5000])
    at("widen-after", experiment("widen-after", [5000, 5000], ulid="widen"), [0, 999, 1000, 4999, 5000])

    for budget, buckets in ((1000, [0, 999, 1000, 1001, 9999]), (1, [0, 1]), (9999, [9998, 9999]), (10000, [0, 9999])):
        name = f"holdout-{budget}"
        at(name, experiment(name, [10000], mode="holdout", budget_bp=budget), buckets)

    not_eligible = {
        "paused": experiment("paused", [5000, 5000], state="paused"),
        "paused-holdout": experiment("paused-holdout", [10000], state="paused", mode="holdout", budget_bp=1000),
        "all-weights-zero": experiment("all-weights-zero", [0, 0]),
        "holdout-budget-zero": experiment("holdout-budget-zero", [10000], mode="holdout"),
        "assigned-by-runtime": experiment("assigned-by-runtime", [5000, 5000], assigner="runtime"),
        "salt-absent": experiment("salt-absent", [5000, 5000], salt_hex=None),
        "other-bucket-version": experiment("other-bucket-version", [5000, 5000], bucket_version="bpa2"),
        "weights-sum-9999": experiment("weights-sum-9999", [3333, 3333, 3333]),
        "wrong-salt-kid": experiment("wrong-salt-kid", [5000, 5000], salt_kid="00000000"),
        "holdout-two-arms": experiment("holdout-two-arms", [5000, 5000], mode="holdout", budget_bp=1000),
        "same-arm-twice": experiment("same-arm-twice", [], arms=[{"variant_id": "arm-0", "weight_bp": 5000}] * 2),
    }
    experiments.update(not_eligible)
    rows.extend(("not eligible", name, thing(i)) for i, name in enumerate(not_eligible))

    # Two tenants whose experiments have the same ids, and two environments of each, with the same three things.
    for tenant in ("tenant-a", "tenant-b"):
        for env in ("live", "sandbox-v1"):
            name = f"{tenant}-{env}"
            experiments[name] = experiment(name, [5000, 5000], tenant=tenant, env=env, ulid=f"scope {env}")
            rows.extend(("same thing in another scope", name, thing(i)) for i in range(100, 103))

    forms = ["00000000-0000-4000-8000-000000000000", "ffffffff-ffff-4fff-bfff-ffffffffffff",
             "00000000-0000-7000-8000-000000000000", "ffffffff-ffff-7fff-bfff-ffffffffffff",
             *(f"019b4d2c-7e00-7abc-9def-00000000000{i}" for i in range(1, 4))]  # three neighbours of one millisecond
    rows.extend(("lowest, highest and neighbouring ids", "half", t) for t in forms)

    good = thing(0)
    refused = [("empty", ""), ("one character too long", good + "0"), ("two ids", good + good), ("4096 long", "a" * 4096),
               ("one character short", good[:-1]), ("upper case", good.upper()), ("no hyphens", good.replace("-", "")),
               ("urn form", f"urn:uuid:{good}"), ("line end", good + "\n"), ("version 1", good[:14] + "1" + good[15:]),
               ("other variant", good[:19] + "c" + good[20:])]
    return {
        "about": ABOUT,
        "experiments": experiments,
        "refused_ids": [{"text": t, "v1": expected(experiments["half"], t), "why": why} for why, t in refused],
        "vectors": [{"case": c, "experiment": e, "n": i, "case_id": t, **expected(experiments[e], t)}
                    for i, (c, e, t) in enumerate(rows, 1)],
    }


def render() -> bytes:
    """Sorted keys, raw UTF-8, no floats, one entry per line, so that 100 vectors are 100 lines to read."""
    def line(x: object) -> str:
        return json.dumps(x, sort_keys=True, ensure_ascii=False)

    g = build()
    exps = ",\n".join(f"    {line(k)}: {line(v)}" for k, v in sorted(g["experiments"].items()))
    lists = [",\n".join(f"    {line(x)}" for x in g[k]) for k in ("refused_ids", "vectors")]
    return (f'{{\n  "about": {line(g["about"])},\n  "experiments": {{\n{exps}\n  }},\n  "refused_ids": [\n{lists[0]}\n'
            f'  ],\n  "vectors": [\n{lists[1]}\n  ]\n}}\n').encode()


# --- the tests ----------------------------------------------------------------------------------------------------
if __name__ != "__main__":
    sys.path.insert(0, str(REPO / "sdk/python/src"))
    import seam_branchpoint as sdk

    G = json.loads(VECTORS.read_text("utf-8"))
    BY_EXPERIMENT = {name: [v for v in G["vectors"] if v["experiment"] == name] for name in G["experiments"]}


def sdk_answer(e: dict, unit: str) -> dict:
    d = sdk.ExperimentDef(
        experiment_id=e["experiment_id"], mode=e["mode"], state=e["state"], bucket_version=e["bucket_version"],
        salt=None if e["salt_hex"] is None else bytes.fromhex(e["salt_hex"]), salt_kid=e["salt_kid"],
        arms=tuple(sdk.Arm(a["variant_id"], a["weight_bp"]) for a in e["arms"]), budget_bp=e["budget_bp"],
        variant_kind=e["variant_kind"], assigner=e["assigner"])
    r = sdk.evaluate(d, unit)
    return {"outcome": r.outcome, "variant_id": r.variant_id, "propensity_bp": r.propensity_bp, "reason": r.reason,
            "bucket": r.bucket, "unit_tag": r.unit_tag or None}


def test_second_implementation_gives_the_published_v1_values():
    golden = REPO / "contract/golden/branchpoint"
    published = json.loads((golden / "bpa1_golden.json").read_text("utf-8"))
    salt = bytes(range(32))  # spec §3, salt_e
    assert len(published["buckets"]) >= 4
    for row in published["buckets"]:
        assert bucket_of(salt, published["experiment_id"], row["unit"]) == row["bucket"]
    for row in json.loads((golden / "unit_tag_golden.json").read_text("utf-8"))["tags"]:
        assert hmac_sha256(salt, b"bpa1-tag\n" + row["unit"].encode())[:16].hex() == row["unit_tag"]


def test_the_file_is_what_the_cases_give():
    assert VECTORS.read_bytes() == render()


def test_100_of_100_vectors_agree_with_the_sdk():
    mismatches = [v["n"] for v in G["vectors"] for e in [G["experiments"][v["experiment"]]]
                  if not (sdk_answer(e, v["case_id"]) == expected(e, v["case_id"])
                          == {k: v[k] for k in ("outcome", "variant_id", "propensity_bp", "reason", "bucket", "unit_tag")})]
    assert mismatches == []
    assert [v["n"] for v in G["vectors"]] == list(range(1, 101))
    assert len({(v["experiment"], v["case_id"]) for v in G["vectors"]}) == 100


def test_every_unit_is_a_case_id_of_both_versions():
    ids = [v["case_id"] for v in G["vectors"]]
    assert all(CASE_ID.fullmatch(t) for t in ids)
    versions = Counter(t[14] for t in ids)
    assert set(versions) == {"4", "7"} and min(versions.values()) >= 30, versions
    assert {t[19] for t in ids} == set("89ab")


def test_all_holdout_vectors_below_the_budget_are_held_out():
    holdout = [v for v in G["vectors"] if v["experiment"].startswith("holdout-") and v["bucket"] is not None]
    held = [v for v in holdout if v["bucket"] < G["experiments"][v["experiment"]]["budget_bp"]]
    assert len(holdout) == 11 and len(held) == 6
    assert all((v["outcome"], v["variant_id"]) == ("held_out", "") for v in held)
    assert all(v["outcome"] == "variant" for v in holdout if v not in held)
    assert sum(v["outcome"] == "held_out" for v in G["vectors"]) == 6


def test_every_border_has_a_vector_on_both_sides():
    for name, rows in BY_EXPERIMENT.items():
        e, buckets = G["experiments"][name], {v["bucket"] for v in rows}
        if None in buckets or name == "twenty-arms" or name.startswith("tenant-"):
            continue
        ends = [e["budget_bp"]] if e["mode"] == "holdout" else [
            sum(a["weight_bp"] for a in e["arms"][:i]) for i in range(1, len(e["arms"]))]
        wanted = {b for x in ends for b in (x - 1, x) if 0 <= b <= 9999}
        assert wanted <= buckets, (name, wanted - buckets)


def test_not_eligible_things_get_the_default_and_the_named_reason():
    rows = [v for v in G["vectors"] if v["case"] == "not eligible"]
    assert len(rows) == 11
    assert all((v["outcome"], v["variant_id"], v["bucket"]) == ("default", "", None) for v in rows)
    assert Counter(v["reason"] for v in rows) == {
        "paused": 4, "config_invalid": 4, "ASSIGNED_BY_RUNTIME": 1, "salt_absent": 1, "unsupported_bucket_version": 1}


def test_widening_the_first_arm_keeps_every_thing_that_had_it():
    before, after = ({v["case_id"]: v["variant_id"] for v in BY_EXPERIMENT[f"widen-{x}"]} for x in ("before", "after"))
    assert before.keys() == after.keys() and len(before) == 5
    assert [t for t in before if before[t] == "arm-0" != after[t]] == []
    assert (list(before.values()).count("arm-0"), list(after.values()).count("arm-0")) == (2, 4)


def test_tenants_and_environments_are_separated_by_salt_and_experiment_only():
    names = [f"{t}-{e}" for t in ("tenant-a", "tenant-b") for e in ("live", "sandbox-v1")]
    a_live, a_sandbox, b_live, _ = (G["experiments"][n] for n in names)
    assert a_live["experiment_id"] == b_live["experiment_id"] and a_live["salt_hex"] != b_live["salt_hex"]
    assert a_live["experiment_id"] != a_sandbox["experiment_id"] and a_live["salt_hex"] != a_sandbox["salt_hex"]
    assert len({tuple(v["case_id"] for v in BY_EXPERIMENT[n]) for n in names}) == 1
    tags = {v["unit_tag"] for n in names for v in BY_EXPERIMENT[n]}
    assert len(tags) == 12  # three things, four scopes, no tag twice
    # v1 itself hashes neither name, and its definition has no place for them: with one salt and one id, one answer.
    assert {"salt", "experiment_id"} <= sdk.ExperimentDef.__dataclass_fields__.keys()
    assert not {"tenant", "env"} & sdk.ExperimentDef.__dataclass_fields__.keys()


def test_what_is_not_a_case_id_is_refused_before_hashing():
    assert len(G["refused_ids"]) == 11
    for r in G["refused_ids"]:
        assert not CASE_ID.fullmatch(r["text"]), r["why"]
        assert sdk_answer(G["experiments"]["half"], r["text"]) == r["v1"] == expected(G["experiments"]["half"], r["text"])
    # The published v1 refuses only the empty one; it gives all others an arm, so a caller has to refuse them itself.
    assert [r["why"] for r in G["refused_ids"] if r["v1"]["outcome"] == "default"] == ["empty"]


if __name__ == "__main__":
    if sys.argv[1:] != ["--write"]:
        sys.exit(__doc__)
    VECTORS.write_bytes(render())
    print(f"wrote {VECTORS}")
