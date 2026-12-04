import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { Worker } from "node:worker_threads";
import { IdempotencyGate } from "../dist/index.js";

const workerSource = String.raw`
const { parentPort, workerData } = require("node:worker_threads");
(async () => {
  const { IdempotencyGate } = await import(workerData.moduleUrl);
  const gate = new IdempotencyGate(workerData.storePath);
  const start = Date.now() + 150;
  while (Date.now() < start) {}
  const result = gate.reserve("shared-owner", workerData.purchaseId, "same-intent", {
    amount: 10,
    window: workerData.window,
  });
  parentPort.postMessage({ outcome: result.outcome, state: result.state });
  gate.close();
})().catch((error) => parentPort.postMessage({ error: error.stack || String(error) }));
`;

function runWorkers(count, storePath, moduleUrl, { sameKey = false, window } = {}) {
  const workers = [];
  const promises = Array.from({ length: count }, (_, i) => new Promise((resolve, reject) => {
    const worker = new Worker(workerSource, {
      eval: true,
      workerData: {
        storePath,
        moduleUrl,
        purchaseId: sameKey ? "one-purchase" : `purchase-${i}`,
        window,
      },
    });
    workers.push(worker);
    worker.once("message", (message) => message.error ? reject(new Error(message.error)) : resolve(message));
    worker.once("error", reject);
  }));
  return { promises: Promise.all(promises), workers };
}

test("32 competing processes: exactly one reservation and 31 replays", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "boundra-concurrency-"));
  const storePath = join(dir, "shared.sqlite");
  const gate = new IdempotencyGate(storePath);
  const moduleUrl = pathToFileURL(join(process.cwd(), "dist/index.js")).href;
  const { promises, workers } = runWorkers(32, storePath, moduleUrl, { sameKey: true });
  t.after(async () => {
    await Promise.all(workers.map((w) => w.terminate()));
    gate.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const results = await promises;
  assert.equal(results.filter((r) => r.outcome === "RESERVED").length, 1);
  assert.equal(results.filter((r) => r.outcome === "REPLAY").length, 31);
  assert.equal(gate.get("shared-owner", "one-purchase")?.state, "RESERVED");
});

test("competing unique purchases cannot overrun the atomic window budget", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "boundra-window-"));
  const storePath = join(dir, "shared.sqlite");
  const gate = new IdempotencyGate(storePath);
  const moduleUrl = pathToFileURL(join(process.cwd(), "dist/index.js")).href;
  const { promises, workers } = runWorkers(20, storePath, moduleUrl, {
    window: { seconds: 60, amount: 50 },
  });
  t.after(async () => {
    await Promise.all(workers.map((w) => w.terminate()));
    gate.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const results = await promises;
  assert.equal(results.filter((r) => r.outcome === "RESERVED").length, 5);
  assert.equal(results.filter((r) => r.outcome === "WINDOW_EXCEEDED").length, 15);
});
