"""L1-D barrier (spec §11): an experiment whose `assigner` is `decision_api` — the lifecycle-owned exploration split
that decision-api draws — is never assigned by an SDK. It is never valid in an SDK document; if a producer ever put
one there, a reader reads the unknown assigner as `unspecified` and the fail-soft rows apply in order (§3): the
caller default, no receipt, no `seq`, while every other experiment in the same document keeps assigning.

The `decision_api` cases need no reader change: no reader knows `decision_api`. They pin the in-tree half of the
old-reader refusal the integration plan relies on (IP r10.1 §4.4); `tests/compat/old_readers.py` runs the same cases
against every published reader (0.1.0 and 0.1.1 as of 2026-11-30). The `owner` cases
are the 0.3.0 rule: `owner` is a reserved experiment member (§11.3)."""

from __future__ import annotations

import pytest

from _env import EID_SPLIT, L2_ARMS, SALT, make_env, ready

from seam_branchpoint._fake import experiment_json
from seam_branchpoint.document import parse_experiment
from seam_branchpoint.evaluate import evaluate

EID_LIVE = "01JBP9000000000000000000D1"
EID_NOSALT = "01JBP9000000000000000000D2"
EID_PAUSED = "01JBP9000000000000000000D3"
EID_NUM = "01JBP9000000000000000000D4"
EID_NULL = "01JBP9000000000000000000D5"
EID_OWNED = "01JBP9000000000000000000D6"
EID_OWNER_NULL = "01JBP9000000000000000000D7"
EID_OWNED_PAUSED = "01JBP9000000000000000000D8"
EID_OWNED_RUNTIME = "01JBP9000000000000000000D9"
EID_OWNED_NOSALT = "01JBP900000000000000000DA0"
EID_OWNER_EMPTY = "01JBP900000000000000000DA1"

EXPLORE_ARMS = [("explore", 500), ("control", 9500)]


def _projected(key: str, eid: str, **kw) -> dict:
    return experiment_json(key, eid, SALT, EXPLORE_ARMS, assigner="decision_api", decision_point=f"dp.{key}", **kw)


def _owned(key: str, eid: str, owner: object = "decisions_lifecycle", **kw) -> dict:
    """0.3.0 rule (spec §11.3): `owner` is a reserved experiment member. Its presence alone, whatever the value and even
    beside `assigner: sdk`, marks the entry lifecycle-owned and never assigned."""
    e = experiment_json(key, eid, SALT, EXPLORE_ARMS, decision_point=f"dp.{key}", **kw)
    e["owner"] = owner
    return e


def _experiments() -> list[dict]:
    no_salt = _projected("gate-nosalt", EID_NOSALT)
    del no_salt["salt_hex"]  # the lifecycle projection carries no salt at all
    numeric = _projected("gate-num", EID_NUM)
    numeric["assigner"] = 3  # a non-string assigner (e.g. a proto enum number leaked as JSON) is also unspecified
    null = _projected("gate-null", EID_NULL)
    null["assigner"] = None
    owned_nosalt = _owned("owned-nosalt", EID_OWNED_NOSALT)
    del owned_nosalt["salt_hex"]
    return [
        experiment_json("checkout", EID_SPLIT, SALT, L2_ARMS, decision_point="dp.checkout"),
        _projected("gate-live", EID_LIVE),
        no_salt,
        _projected("gate-paused", EID_PAUSED, state="paused"),
        numeric,
        null,
        _owned("owned-sdk", EID_OWNED),  # a producer bug that also wrote assigner: sdk
        _owned("owned-null", EID_OWNER_NULL, owner=None),  # presence, not value
        _owned("owned-empty", EID_OWNER_EMPTY, owner=""),
        _owned("owned-paused", EID_OWNED_PAUSED, state="paused"),
        _owned("owned-runtime", EID_OWNED_RUNTIME, assigner="runtime"),
        owned_nosalt,
    ]


CASES = [
    ("gate-live", EID_LIVE, "config_invalid"),      # live, valid salt and arms: only the assigner is wrong
    ("dp.gate-live", EID_LIVE, "config_invalid"),   # found by decision_point too
    ("gate-nosalt", EID_NOSALT, "salt_absent"),     # row 6 precedes row 7
    ("gate-paused", EID_PAUSED, "paused"),          # row 4 precedes row 7
    ("gate-num", EID_NUM, "config_invalid"),
    ("gate-null", EID_NULL, "config_invalid"),
    ("owned-sdk", EID_OWNED, "config_invalid"),         # owner wins over assigner: sdk
    ("dp.owned-sdk", EID_OWNED, "config_invalid"),
    ("owned-null", EID_OWNER_NULL, "config_invalid"),
    ("owned-empty", EID_OWNER_EMPTY, "config_invalid"),
    ("owned-paused", EID_OWNED_PAUSED, "paused"),       # row 4 precedes row 7
    ("owned-runtime", EID_OWNED_RUNTIME, "ASSIGNED_BY_RUNTIME"),  # row 3 precedes row 7
    ("owned-nosalt", EID_OWNED_NOSALT, "salt_absent"),  # row 6 precedes row 7
]


@pytest.fixture
def env():
    return ready(make_env(experiments=_experiments()))


def _chain_state(c):
    s = c.stats()
    return dict(c._chain._heads), s["receipts_written"], s["receipts_buffered"]


@pytest.mark.parametrize(("name", "eid", "reason"), CASES)
def test_decision_api_assigner_is_never_assigned(env, name, eid, reason):
    c = env.client
    before, n0 = _chain_state(c), c.stats()["evaluations"].get(reason, 0)
    for i in range(200):
        a = c.evaluate(name, f"unit-{i}", default="safe")
        assert (a.value, a.outcome, a.reason, a.variant_id, a.receipt_id, a.evidence_grade) == \
            ("safe", "default", reason, None, None, None)
        assert a.propensity == 1.0
        assert a.experiment_id == eid
    assert _chain_state(c) == before  # no receipt written or buffered, no seq consumed
    assert c.stats()["evaluations"][reason] - n0 == 200
    # the sibling in the same document still assigns and receipts
    a = c.evaluate("checkout", "unit-0")
    assert a.outcome == "variant" and a.receipt_id is not None and a.experiment_id == EID_SPLIT


def test_sibling_experiment_still_assigns_and_receipts(env):
    c = env.client
    for name, _, _ in CASES:
        c.evaluate(name, "unit-0")
    a = c.evaluate("checkout", "unit-0")
    assert a.outcome == "variant" and a.receipt_id is not None and a.experiment_id == EID_SPLIT
    c.flush()
    uploaded = env.uploaded_receipts()
    assert uploaded and {r["experiment_id"] for r in uploaded} == {EID_SPLIT}


@pytest.mark.parametrize("entry", _experiments()[1:], ids=lambda e: e["key"])
def test_nothing_keyed_is_computed_for_a_lifecycle_entry(entry):
    """Salt nondisclosure, the reader's half (§11.4): no bucket and no unit_tag is ever derived from such an entry's
    salt, so nothing keyed by it can leave in a receipt, an upload or flag metadata."""
    d = parse_experiment(entry)
    for i in range(500):
        ev = evaluate(d, f"unit-{i}")
        assert (ev.outcome, ev.receipt, ev.bucket, ev.unit_tag) == ("default", False, None, ""), entry["key"]


def test_owner_member_is_the_only_difference():
    """The same entry without `owner` assigns: the refusal comes from the reserved member, not from anything else."""
    e = _owned("owned-sdk", EID_OWNED)
    assert parse_experiment(e).malformed
    del e["owner"]
    assert not parse_experiment(e).malformed
    assert evaluate(parse_experiment(e), "unit-0").receipt
