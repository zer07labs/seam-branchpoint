// Black-box old-reader probe for one unpacked `@zer07labs/seam-branchpoint` (TypeScript). Run by `old_readers.py`:
// `node probe_ts.mjs <cases.json> <package dir> [--self-test]`. The package dir is an `npm pack` extraction whose
// peers (`@openfeature/server-sdk`, `@openfeature/core`, `@opentelemetry/api`) are installed in an ancestor
// `node_modules`.
//
// It uses only what the published tarball ships: `dist/index.js` (`parseExperiment`, `evaluate`,
// `evaluationProblem`, `BranchpointClient`), `dist/fake.js` by path (it ships but is not in `exports`) and
// `dist/openfeature/index.js`, so the same file runs against 0.1.0, 0.1.1 and HEAD. 0.1.x option objects ignore the
// `env` member added with document v2. Same layers, cases and output as probe_py.py (see its docstring).

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual as same } from "node:util";

const [tablePath, pkg, ...flags] = process.argv.slice(2);
const SELF_TEST = flags.includes("--self-test");
const T = JSON.parse(readFileSync(tablePath, "utf8"));
const load = (p) => import(pathToFileURL(join(pkg, p)).href);
const bp = await load("dist/index.js");
const fake = await load("dist/fake.js");
const VERSION = JSON.parse(readFileSync(join(pkg, "package.json"), "utf8")).version;
const req = createRequire(join(pkg, "package.json"));

const TENANT = "compat-tenant", ENV = "e-compat";
const SALT = Uint8Array.from({ length: 32 }, (_, i) => i);
const DEFAULT = { default: true };
const QUIET = { flushAt: 1_000_000, flushIntervalMs: 2 ** 31 - 1, pollIntervalMs: 2 ** 31 - 1 };
const ARMS = T.arms.map(([variantId, weightBp]) => ({ variantId, weightBp, payload: { v: variantId } }));
const UNITS = Array.from({ length: T.units }, (_, i) => `user-${i}`);
const keepAlive = setInterval(() => {}, 1 << 30); // the client's timers are unref()ed

const vt = (v) => { const m = /^(\d+)\.(\d+)\.(\d+)/.exec(v); if (!m) throw new Error(`unparseable version ${v}`); return m.slice(1, 4).map(Number); };
const lt = (a, b) => { const x = vt(a), y = vt(b); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i]; return false; };

function entry(spec, assigner = "decision_api") {
  const e = fake.experimentJson({ key: spec.key, experimentId: spec.experiment_id, decisionPoint: `dp.${spec.key}`,
    arms: ARMS, salt: SALT });
  e.assigner = assigner;
  for (const [k, v] of Object.entries(spec.set ?? {})) e[k] = structuredClone(v);
  for (const k of spec.drop ?? []) delete e[k];
  return e;
}
const sibling = () => fake.experimentJson({ key: T.sibling.key, experimentId: T.sibling.experiment_id,
  decisionPoint: T.sibling.decision_point, arms: ARMS, salt: SALT });
const control = () => entry(T.control);
const expect = (c) => (c.since && lt(VERSION, c.since) ? c.before : "refuse");
const controlExpect = () => (SELF_TEST ? "refuse" : "assigns");
const lookups = (c) => (c.lookups ?? ["key"]).map((n) => (n === "key" ? c.key : `dp.${c.key}`));

function env(experiments) {
  const pk = new bp.SdkKey(fake.FAKE_SDK_KEY_ID, fake.FAKE_SDK_KEY_SEED).publicKey;
  const cp = new fake.FakeCP({ tenant: TENANT, env: ENV, sdkKeyId: fake.FAKE_SDK_KEY_ID, sdkKeyPublic: pk });
  const collector = new fake.FakeCollector({ issuerKeys: [cp.issuerPublicKey] });
  const transport = new fake.FakeTransport(cp, collector);
  if (experiments) cp.publish(experiments);
  const client = new bp.BranchpointClient({ tenant: TENANT, env: ENV, sdkKeyId: fake.FAKE_SDK_KEY_ID,
    sdkKeySeed: fake.FAKE_SDK_KEY_SEED, documentKeys: [cp.documentPublicKey], certIssuerKeys: [cp.issuerPublicKey],
    transport, logger: { warn: () => {} }, ...QUIET });
  return { cp, collector, client };
}

const layers = {
  core(fails, gaps) {
    for (const c of T.cases) {
      const d = bp.parseExperiment(entry(c));
      const got = UNITS.some((u) => bp.evaluate(d, u).receipt) ? "assigns" : "refuse";
      const want = expect(c);
      if (got !== want) fails.push(`${c.key}: ${got}, want ${want}`);
      else if (want === "refuse") {
        for (const u of UNITS) {
          const ev = bp.evaluate(d, u);
          if (ev.outcome !== "default" || ev.reason !== c.reason || ev.bucket !== null || ev.unitTag !== null) {
            fails.push(`${c.key}: ${ev.outcome}/${ev.reason}/bucket=${ev.bucket}/tag=${ev.unitTag}`);
            break;
          }
        }
      } else gaps.push(`${c.key}: ${got} (pre-${c.since} rule)`);
    }
    const d = bp.parseExperiment(control());
    const got = UNITS.every((u) => bp.evaluate(d, u).receipt) ? "assigns" : "refuse";
    if (got !== controlExpect()) fails.push(`control: ${got}, want ${controlExpect()}`);
  },

  receipt_gate(fails) {
    for (const c of T.cases.filter((x) => x.gate)) {
      const d = bp.parseExperiment(entry(c));
      const twin = bp.parseExperiment({ ...entry(c), assigner: "sdk" }); // differs only in assigner
      const ev = bp.evaluate(twin, UNITS[0]);
      if (!ev.receipt || bp.evaluationProblem(twin, ev) !== null)
        fails.push(`${c.key}: the sdk twin is not receipt-bearing (${bp.evaluationProblem(twin, ev)})`);
      else if (bp.evaluationProblem(d, ev) === null)
        fails.push(`${c.key}: evaluationProblem accepts a receipt for the decision_api definition`);
    }
    const d = bp.parseExperiment(control());
    const ev = bp.evaluate(d, UNITS[0]);
    const got = ev.receipt && bp.evaluationProblem(d, ev) === null ? "assigns" : "refuse";
    if (got !== controlExpect()) fails.push(`control: ${got}, want ${controlExpect()}`);
  },

  async client(fails, gaps) {
    const { collector, client: c } = env([sibling(), control(), ...T.cases.map((x) => entry(x))]);
    try {
      const r = await c.refresh();
      if (r !== "accepted") { fails.push(`document: ${r} (${c.stats().document_refusal})`); return; }
      const rc = await c.renewCertificate();
      if (rc !== "installed") { fails.push(`certificate: ${rc}`); return; }
      const w0 = c.stats().receipts_written;
      const gapEids = new Set(T.cases.filter((x) => expect(x) !== "refuse").map((x) => x.experiment_id));
      for (const cs of T.cases) {
        const want = expect(cs);
        for (const name of lookups(cs)) {
          const seen = new Set(UNITS.map((u) => {
            const a = c.evaluate(name, u, DEFAULT);
            return JSON.stringify([a.outcome, a.reason, a.value === DEFAULT, a.receiptId === null]);
          }));
          if (want === "refuse") {
            const ok = JSON.stringify(["default", cs.reason, true, true]);
            if (seen.size !== 1 || !seen.has(ok)) fails.push(`${name}: ${[...seen].join(" ")}`);
          } else if (![...seen].some((s) => JSON.parse(s)[0] !== "default"))
            fails.push(`${name}: refused, but this reader was observed to assign`);
          else if (name === cs.key) gaps.push(`${name}: assigns (pre-${cs.since} rule)`);
        }
      }
      const written = c.stats().receipts_written - w0;
      if (gapEids.size === 0 && written !== 0) fails.push(`${written} receipts written for refused entries`);
      const ctrl = c.evaluate(T.control.key, "user-0", DEFAULT);
      const got = ctrl.outcome !== "default" && ctrl.receiptId ? "assigns" : "refuse";
      if (got !== controlExpect()) fails.push(`control: ${got} (${ctrl.reason}), want ${controlExpect()}`);
      const a = c.evaluate(T.sibling.key, "user-0", DEFAULT);
      if (a.outcome === "default" || !a.receiptId) fails.push(`sibling not assigned: ${a.reason}`);
      const fr = await c.flush();
      const up = new Set(collector.batches.flatMap((b) => (b?.receipts ?? []).map((x) => JSON.parse(x.canonical).experiment_id)));
      const allowed = new Set([T.sibling.experiment_id, T.control.experiment_id, ...gapEids]);
      if (!up.has(T.sibling.experiment_id) || [...up].some((e) => !allowed.has(e)))
        fails.push(`uploaded experiment ids ${[...up].sort()} (flush ${fr})`);
    } finally {
      await c.close(1000);
    }
  },

  async openfeature(fails) {
    // The peer resolves to its CommonJS build from here; the API is a globalThis singleton, so the provider's own
    // import (its ESM build) and this one drive the same OpenFeature instance.
    const m = await import(pathToFileURL(req.resolve("@openfeature/server-sdk")).href);
    const { OpenFeature, StandardResolutionReasons, ProviderStatus } = { ...m.default, ...m };
    const { BranchpointProvider } = await load("dist/openfeature/index.js");
    OpenFeature.setLogger({ error() {}, warn() {}, info() {}, debug() {} });
    const cases = T.cases.filter((x) => expect(x) === "refuse");
    const { client: c } = env([sibling(), control(), ...cases.map((x) => entry(x))]);
    const p = new BranchpointProvider(c);
    const domain = `compat-${process.hrtime.bigint()}`;
    try {
      await OpenFeature.setProviderAndWait(domain, p);
      const of = OpenFeature.getClient(domain);
      if (of.providerStatus !== ProviderStatus.READY) { fails.push(`provider status ${of.providerStatus}`); return; }
      const w0 = c.stats().receipts_written;
      for (const cs of cases) {
        const wantReason = cs.reason === "paused" ? StandardResolutionReasons.DISABLED : StandardResolutionReasons.DEFAULT;
        for (const name of lookups(cs)) {
          for (const u of UNITS.slice(0, 100)) {
            const d = await of.getObjectDetails(name, DEFAULT, { targetingKey: u });
            const meta = { ...d.flagMetadata };
            if (!same(d.value, DEFAULT) || d.variant !== undefined || d.errorCode !== undefined || d.reason !== wantReason
                || !same(meta, { bp_reason: cs.reason, experiment_id: cs.experiment_id })) {
              fails.push(`${name}: value=${JSON.stringify(d.value)} variant=${d.variant} reason=${d.reason} meta=${JSON.stringify(meta)}`);
              break;
            }
          }
        }
      }
      if (c.stats().receipts_written !== w0) fails.push("receipts written through the provider for refused entries");
      const d = await of.getObjectDetails(T.control.key, DEFAULT, { targetingKey: "user-0" });
      const got = d.variant !== undefined && !same(d.value, DEFAULT) ? "assigns" : "refuse";
      if (got !== controlExpect()) fails.push(`control: ${got} (${d.reason}), want ${controlExpect()}`);
    } finally {
      await OpenFeature.clearProviders();
    }
  },

  async document(fails) {
    const base = { key: "gate-doc", experiment_id: "01JBPC00000000000000000DB0" };
    const docs = T.documents.map((d) => [d.name, entry({ ...base, set: d.set ?? {}, drop: d.drop ?? [] }), d.refusal]);
    docs.push(["control", control(), SELF_TEST ? "refuse" : "accepted"]);
    for (const [name, bad, want] of docs) {
      const { cp, client: c } = env([sibling()]);
      try {
        if ((await c.refresh()) !== "accepted" || (await c.renewCertificate()) !== "installed") {
          fails.push(`${name}: setup failed`);
          continue;
        }
        const v0 = c.stats().document_version;
        cp.publish([sibling(), bad]);
        const r = await c.refresh();
        const s = c.stats();
        if (name === "control") {
          const got = r === "accepted" && s.document_version === v0 + 1 ? "accepted" : "refuse";
          if (got !== want) fails.push(`control: ${got}, want ${want}`);
          continue;
        }
        if (r === "accepted" || s.document_refusal !== want || s.document_version !== v0)
          fails.push(`${name}: refresh=${r} refusal=${s.document_refusal} version=${s.document_version}`);
        const a = c.evaluate(T.sibling.key, "user-0", DEFAULT);
        if (a.outcome === "default") fails.push(`${name}: sibling lost after the refusal (${a.reason})`);
      } finally {
        await c.close(1000);
      }
    }
  },
};

console.log(JSON.stringify({ port: "ts", version: VERSION, file: join(pkg, "dist/index.js") }));
for (const layer of ["core", "receipt_gate", "client", "openfeature", "document"]) {
  const fails = [], gaps = [];
  try {
    await layers[layer](fails, gaps);
  } catch (e) { // a missing symbol or a crash fails that layer, named, never a skip
    fails.push(String(e?.stack ?? e).split("\n").slice(0, 2).join(" | "));
  }
  console.log(JSON.stringify({ port: "ts", version: VERSION, layer, status: fails.length ? "FAIL" : "PASS", fails, gaps }));
}
clearInterval(keepAlive);
