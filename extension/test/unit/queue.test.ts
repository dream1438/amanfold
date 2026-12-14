// The service-worker queue: order, error isolation, and the re-entrancy trap
// that made an extra `serial()` around deleteAccount hang the e2e run.
import { test } from "node:test";
import assert from "node:assert/strict";

(globalThis as Record<string, unknown>).__AMANFOLD_TEST__ = false;
const { serial, current } = await import("../../src/background/queue.ts");

const tick = () => new Promise((r) => setTimeout(r, 5));

test("jobs run one at a time, in order", async () => {
  const log: string[] = [];
  const job = (n: string) => async () => {
    log.push(`start ${n}`);
    await tick();
    log.push(`end ${n}`);
    return n;
  };
  const out = await Promise.all([serial(job("a")), serial(job("b")), serial(job("c"))]);
  assert.deepEqual(out, ["a", "b", "c"]);
  assert.deepEqual(log, ["start a", "end a", "start b", "end b", "start c", "end c"]);
});

test("a failed job does not stop the ones after it", async () => {
  const failed = serial(async () => {
    throw new Error("boom");
  });
  const next = serial(async () => "still runs");
  await assert.rejects(failed, /boom/);
  assert.equal(await next, "still runs");
});

test("a job may queue more work if it does not wait for it", async () => {
  const log: string[] = [];
  await serial(async () => {
    void serial(async () => void log.push("queued"));
    log.push("outer done");
  });
  await serial(async () => undefined);
  assert.deepEqual(log, ["outer done", "queued"]);
});

test("awaiting serial() from inside a job never settles (why deleteAccount must not be re-wrapped)", async () => {
  let innerRan = false;
  const outer = serial(async () => {
    await serial(async () => {
      innerRan = true;
    });
  }, "outer");
  const winner = await Promise.race([outer.then(() => "settled"), tick().then(() => tick()).then(() => "hung")]);
  assert.equal(winner, "hung");
  assert.equal(innerRan, false);
  assert.equal(current()?.label, "outer");
});
