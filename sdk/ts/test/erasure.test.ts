// Subject erasure (docs/erasure.md): the SDK holds nothing a purge waits on. After evaluations and an accepted flush,
// no raw unit string survives anywhere in the heap, and the upload buffer is empty. The client keeps its state in
// #private fields that reflection cannot reach, so the check reads a V8 heap snapshot instead. The unit is assembled
// only inside each evaluate call from two random halves, and the search needle is built only after the snapshot, so
// the test itself never keeps the unit alive. Limits (docs/erasure.md): V8 truncates snapshot strings at 1024
// characters and omits Buffer contents, so a unit kept only there would go undetected.

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { after, describe, test } from "node:test";
import { getHeapSnapshot, setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { harness } from "./_harness.ts";

const keepAlive = setInterval(() => {}, 1 << 30); // the client's timers are unref()ed (see client.test.ts)
after(() => clearInterval(keepAlive));

setFlagsFromString("--expose-gc");
const gc = runInNewContext("gc") as () => void;
const QUIET = { flushAt: 1_000_000, flushIntervalMs: 2 ** 31 - 1, pollIntervalMs: 2 ** 31 - 1 };

async function heapText(): Promise<string> {
  gc();
  gc();
  const chunks: Buffer[] = [];
  for await (const c of getHeapSnapshot()) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

const halves = (): [string, string] => [`erasure-subject-${randomBytes(6).toString("hex")}`, randomBytes(6).toString("hex")];

describe("subject erasure: no raw unit survives in the SDK (docs/erasure.md)", () => {
  test("after evaluations and an accepted flush, the unit is nowhere in the heap and the buffer is empty", async () => {
    const h = harness({ client: QUIET });
    await h.client.start();
    const [a, b] = halves();
    for (const key of ["checkout", "dp.checkout", "no-such-flag"]) {
      for (let i = 0; i < 3; i++) h.client.evaluate(key, [a, b].join(":"), "safe");
    }
    assert.ok(h.client.stats().receipts_written >= 1);
    await h.client.flush();
    assert.equal(h.client.stats().receipts_buffered, 0);
    assert.ok(h.collector.batches.length > 0);
    const text = await heapText();
    assert.equal(text.includes([a, b].join(":")), false, "the raw unit is still reachable");
    await h.client.close();
  });

  test("the check is not vacuous: a retained unit is found", async () => {
    const [a, b] = halves();
    const retained = { unit: [a, b].join(":") }; // a client that kept it would look like this
    const text = await heapText();
    assert.equal(text.includes([a, b].join(":")), true);
    assert.ok(retained.unit.length > 0);
  });
});
