"""Black-box old-reader probe for one installed `seam-branchpoint` (Python). Run by `old_readers.py`, never by hand
from inside a downloaded package: `python -I probe_py.py <cases.json> [--self-test]`.

It uses only what the published wheel ships (`_fake`, `document.parse_experiment`, `evaluate.evaluate`,
`chain.evaluation_problem`, `BranchpointClient`, `openfeature.BranchpointProvider`), so the same file runs against
0.1.0, 0.1.1 and HEAD. Constructor drift (`env`, added with document v2) is handled by passing only the keyword
arguments a signature accepts. Prints one JSON object per layer row on stdout; the driver decides pass or fail.

Layers: `core` (parse + evaluate: default, no receipt, no bucket, no unit tag), `receipt_gate` (the assigner-sdk twin
is receipt-bearing and `evaluation_problem` refuses it under the case's own definition), `client` (signed document
from the package's FakeCP, end to end: default with the expected reason, nothing written or uploaded but the
sibling's receipt), `openfeature` (the provider resolves the caller default), `document` (whole-document refusals keep
the cached document). Every layer also checks the control entry (assigner sdk), which must assign; `--self-test`
expects the control refused instead, so every row must then fail."""

from __future__ import annotations

import copy
import inspect
import json
import sys
import time
import traceback

import seam_branchpoint as sb
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from seam_branchpoint import SdkKey, key_id
from seam_branchpoint._fake import FakeCollector, FakeCP, FakeTransport, experiment_json
from seam_branchpoint.chain import evaluation_problem
from seam_branchpoint.client import BranchpointClient
from seam_branchpoint.document import parse_experiment
from seam_branchpoint.evaluate import evaluate

TENANT, ENV, AUD = "compat-tenant", "e-compat", "seam-branchpoint-compat"
SDK_KEY_ID = "bk_01jbpc000000000000000000aa"
SALT = bytes(range(32))
DEFAULT = {"default": True}
QUIET = {"poll_interval_ms": 2**31 - 1, "flush_interval_ms": 2**31 - 1, "flush_at": 1_000_000}


def vtuple(v: str) -> tuple[int, ...]:
    """The numeric release of a semver or PEP 440 string (`0.3.0rc1` → (0, 3, 0))."""
    import re

    m = re.match(r"(\d+)\.(\d+)\.(\d+)", v)
    if not m:
        raise ValueError(f"unparseable version {v!r}")
    return int(m[1]), int(m[2]), int(m[3])


def kw_for(fn, **kw):
    """Only the keyword arguments `fn` accepts (0.1.x has no `env`)."""
    params = inspect.signature(fn).parameters
    return {k: v for k, v in kw.items() if k in params}


class Probe:
    def __init__(self, table: dict, self_test: bool):
        self.t, self.self_test = table, self_test
        self.version = sb.__version__
        self.arms = [tuple(a) for a in table["arms"]]
        self.units = [f"user-{i}" for i in range(table["units"])]

    # --- entries ----------------------------------------------------------------------------------------------
    def entry(self, spec: dict, assigner: object = "decision_api") -> dict:
        e = experiment_json(spec["key"], spec["experiment_id"], SALT, self.arms, assigner="decision_api",
                            decision_point=f"dp.{spec['key']}")
        e["assigner"] = assigner
        for k, v in spec.get("set", {}).items():
            e[k] = copy.deepcopy(v)
        for k in spec.get("drop", []):
            e.pop(k, None)
        return e

    def sibling(self) -> dict:
        s = self.t["sibling"]
        return experiment_json(s["key"], s["experiment_id"], SALT, self.arms, decision_point=s["decision_point"])

    def control(self) -> dict:
        return self.entry(self.t["control"])

    def expect(self, case: dict) -> str:
        """`refuse` or `assigns` for this reader."""
        since = case.get("since")
        if since and vtuple(self.version) < vtuple(since):
            return case["before"]
        return "refuse"

    def control_expect(self) -> str:
        return "refuse" if self.self_test else "assigns"

    def lookups(self, case: dict) -> list[str]:
        names = {"key": case["key"], "decision_point": f"dp.{case['key']}"}
        return [names[n] for n in case.get("lookups", ["key"])]

    # --- env ----------------------------------------------------------------------------------------------------
    def env(self, experiments: list[dict] | None):
        sdk_key = SdkKey.from_seed(SDK_KEY_ID, bytes(range(0x20, 0x40)))
        cp = FakeCP(**kw_for(FakeCP.__init__, tenant=TENANT, env=ENV, sdk_key_id=SDK_KEY_ID,
                             sdk_public_key=sdk_key.public_key, audience=AUD,
                             doc_key=Ed25519PrivateKey.from_private_bytes(bytes(range(0x40, 0x60))),
                             cert_key=Ed25519PrivateKey.from_private_bytes(bytes(range(0x60, 0x80)))))
        collector = FakeCollector({key_id(cp.cert_public_key): cp.cert_public_key})
        transport = FakeTransport(cp, collector)
        if experiments is not None:
            cp.publish(experiments)
        client = BranchpointClient(**kw_for(BranchpointClient.__init__, tenant=TENANT, env=ENV, sdk_key=sdk_key,
                                            document_keys=[cp.doc_public_key], cert_issuer_keys=[cp.cert_public_key],
                                            transport=transport, audience=AUD, **QUIET))
        return cp, collector, client

    # --- layers -------------------------------------------------------------------------------------------------
    def layer_core(self, fails: list[str], gaps: list[str]) -> None:
        for case in self.t["cases"]:
            d = parse_experiment(self.entry(case))
            got = "assigns" if any(evaluate(d, u).receipt for u in self.units) else "refuse"
            want = self.expect(case)
            if got != want:
                fails.append(f"{case['key']}: {got}, want {want}")
            elif want == "refuse":
                for u in self.units:
                    ev = evaluate(d, u)
                    if (ev.outcome, ev.reason, ev.bucket, ev.unit_tag) != ("default", case["reason"], None, ""):
                        fails.append(f"{case['key']}: {ev.outcome}/{ev.reason}/bucket={ev.bucket}/tag={ev.unit_tag!r}")
                        break
            else:
                gaps.append(f"{case['key']}: {got} (pre-{case['since']} rule)")
        d = parse_experiment(self.control())
        got = "assigns" if all(evaluate(d, u).receipt for u in self.units) else "refuse"
        if got != self.control_expect():
            fails.append(f"control: {got}, want {self.control_expect()}")

    def layer_receipt_gate(self, fails: list[str], gaps: list[str]) -> None:
        for case in [c for c in self.t["cases"] if c.get("gate")]:
            d = parse_experiment(self.entry(case))
            twin = parse_experiment(self.entry(case) | {"assigner": "sdk"})  # differs only in assigner
            ev = evaluate(twin, self.units[0])
            if not ev.receipt or evaluation_problem(twin, ev) is not None:
                fails.append(f"{case['key']}: the sdk twin is not receipt-bearing ({evaluation_problem(twin, ev)})")
            elif evaluation_problem(d, ev) is None:
                fails.append(f"{case['key']}: evaluation_problem accepts a receipt for the decision_api definition")
        d = parse_experiment(self.control())
        ev = evaluate(d, self.units[0])
        got = "assigns" if ev.receipt and evaluation_problem(d, ev) is None else "refuse"
        if got != self.control_expect():
            fails.append(f"control: {got}, want {self.control_expect()}")

    def layer_client(self, fails: list[str], gaps: list[str]) -> None:
        sib = self.t["sibling"]
        cases = self.t["cases"]
        _, collector, c = self.env([self.sibling(), self.control()] + [self.entry(x) for x in cases])
        try:
            r = c.refresh_document()
            if r != "accepted":
                fails.append(f"document: {r} ({c.stats().get('document_refusal')})")
                return
            r = c.renew_certificate()
            if r != "installed":
                fails.append(f"certificate: {r}")
                return
            w0 = c.stats()["receipts_written"]
            for case in cases:
                want = self.expect(case)
                for name in self.lookups(case):
                    seen = {(a.outcome, a.reason, a.value == DEFAULT, a.receipt_id is None)
                            for a in (c.evaluate(name, u, DEFAULT) for u in self.units)}
                    if want == "refuse":
                        if seen != {("default", case["reason"], True, True)}:
                            fails.append(f"{name}: {sorted(seen)}")
                    elif not any(o != "default" for o, *_ in seen):
                        fails.append(f"{name}: refused, but this reader was observed to assign")
                    elif name == case["key"]:
                        gaps.append(f"{name}: assigns (pre-{case['since']} rule)")
            gap_eids = {x["experiment_id"] for x in cases if self.expect(x) != "refuse"}
            written = c.stats()["receipts_written"] - w0
            if not gap_eids and written != 0:
                fails.append(f"{written} receipts written for refused entries")
            ctrl = c.evaluate(self.t["control"]["key"], "user-0", DEFAULT)
            got = "assigns" if ctrl.outcome != "default" and ctrl.receipt_id else "refuse"
            if got != self.control_expect():
                fails.append(f"control: {got} ({ctrl.reason}), want {self.control_expect()}")
            a = c.evaluate(sib["key"], "user-0", DEFAULT)
            if a.outcome == "default" or not a.receipt_id:
                fails.append(f"sibling not assigned: {a.reason}")
            r = c.flush()
            uploaded = {json.loads(x["canonical"])["experiment_id"]
                        for b in collector.batches for x in b.get("receipts", [])}
            allowed = {sib["experiment_id"], self.t["control"]["experiment_id"]} | gap_eids
            if not uploaded or not uploaded <= allowed or sib["experiment_id"] not in uploaded:
                fails.append(f"uploaded experiment ids {sorted(uploaded)} (flush {r})")
        finally:
            c.close(1)

    def layer_openfeature(self, fails: list[str], gaps: list[str]) -> None:
        from openfeature import api
        from openfeature.evaluation_context import EvaluationContext
        from openfeature.flag_evaluation import Reason
        from openfeature.provider import ProviderStatus
        from seam_branchpoint.openfeature import BranchpointProvider

        cases = [x for x in self.t["cases"] if self.expect(x) == "refuse"]
        _, _, c = self.env([self.sibling(), self.control()] + [self.entry(x) for x in cases])
        p = BranchpointProvider(c)
        domain = f"compat-{time.monotonic_ns()}"
        api.set_provider(p, domain)
        of = api.get_client(domain)
        try:
            end = time.monotonic() + 10
            while time.monotonic() < end and not (of.get_provider_status() == ProviderStatus.READY and c.stats()
                                                  .get("certificate_digest")):
                time.sleep(0.01)
            if of.get_provider_status() != ProviderStatus.READY:
                fails.append(f"provider status {of.get_provider_status()}")
                return
            w0 = c.stats()["receipts_written"]
            for case in cases:
                want_reason = Reason.DISABLED if case["reason"] == "paused" else Reason.DEFAULT
                for name in self.lookups(case):
                    for u in self.units[:100]:
                        d = of.get_object_details(name, DEFAULT, EvaluationContext(targeting_key=u))
                        meta = dict(d.flag_metadata or {})
                        if (d.value != DEFAULT or d.variant is not None or d.error_code is not None
                                or d.reason != want_reason
                                or meta != {"bp_reason": case["reason"], "experiment_id": case["experiment_id"]}):
                            fails.append(f"{name}: value={d.value} variant={d.variant} reason={d.reason} meta={meta}")
                            break
            if c.stats()["receipts_written"] != w0:
                fails.append("receipts written through the provider for refused entries")
            d = of.get_object_details(self.t["control"]["key"], DEFAULT, EvaluationContext(targeting_key="user-0"))
            got = "assigns" if d.variant is not None and d.value != DEFAULT else "refuse"
            if got != self.control_expect():
                fails.append(f"control: {got} ({d.reason}), want {self.control_expect()}")
        finally:
            api.clear_providers()

    def layer_document(self, fails: list[str], gaps: list[str]) -> None:
        sib = self.t["sibling"]
        base = {"key": "gate-doc", "experiment_id": "01JBPC00000000000000000DB0"}
        docs = [(d["name"], self.entry(base | {"set": d.get("set", {}), "drop": d.get("drop", [])}), d["refusal"])
                for d in self.t["documents"]]
        docs.append(("control", self.control(), "refuse" if self.self_test else "accepted"))
        for name, bad, want in docs:
            cp, _, c = self.env([self.sibling()])
            try:
                if c.refresh_document() != "accepted" or c.renew_certificate() != "installed":
                    fails.append(f"{name}: setup failed")
                    continue
                v0 = c.stats()["document_version"]
                cp.publish([self.sibling(), bad])
                r = c.refresh_document()
                s = c.stats()
                if name == "control":
                    got = "accepted" if r == "accepted" and s["document_version"] == v0 + 1 else "refuse"
                    if got != want:
                        fails.append(f"control: {got}, want {want}")
                    continue
                if r == "accepted" or s["document_refusal"] != want or s["document_version"] != v0:
                    fails.append(f"{name}: refresh={r} refusal={s['document_refusal']} version={s['document_version']}")
                a = c.evaluate(sib["key"], "user-0", DEFAULT)
                if a.outcome == "default":  # the cached document is kept (R8.11): the sibling keeps assigning
                    fails.append(f"{name}: sibling lost after the refusal ({a.reason})")
            finally:
                c.close(1)


def main() -> int:
    with open(sys.argv[1], encoding="utf-8") as f:
        table = json.load(f)
    self_test = "--self-test" in sys.argv[2:]
    p = Probe(table, self_test)
    print(json.dumps({"port": "python", "version": p.version, "file": sb.__file__}), flush=True)
    for layer in ("core", "receipt_gate", "client", "openfeature", "document"):
        fails: list[str] = []
        gaps: list[str] = []
        try:
            getattr(p, f"layer_{layer}")(fails, gaps)
        except Exception:  # noqa: BLE001  (a missing symbol or a crash is a failure of that layer, named, never a skip)
            fails.append(traceback.format_exc(limit=3).strip().splitlines()[-1])
        print(json.dumps({"port": "python", "version": p.version, "layer": layer,
                          "status": "FAIL" if fails else "PASS", "fails": fails, "gaps": gaps}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
