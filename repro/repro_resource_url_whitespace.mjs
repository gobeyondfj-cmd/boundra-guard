// Verify the same resource.url fixture with the TypeScript implementation.
// Usage: npm --prefix adapter-ts run build && node repro/repro_resource_url_whitespace.mjs [output.json]
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { paymentRequirementsFrom402 } from "../adapter-ts/dist/index.js";

const fixturePath = fileURLToPath(new URL("./fixtures/resource-url-whitespace-v1.json", import.meta.url));
const fixture = JSON.parse(readFileSync(fixturePath, "utf8"));
const results = [];
const failures = [];

for (const row of fixture.rows) {
  const payload = {
    resource: row.resource,
    accepts: [{ amount: "1", payTo: "merchant", asset: "USDC", network: "base" }],
  };
  let actual;
  try {
    const parsed = paymentRequirementsFrom402(payload);
    actual = { outcome: parsed.resource === "" ? "absent" : "bind", identity: parsed.resource };
  } catch (error) {
    if (error?.name !== "PaymentParseError") throw error;
    actual = { outcome: "veto" };
  }
  results.push({ id: row.id, ...actual });
  for (const [key, expected] of Object.entries(row.expected)) {
    if (actual[key] !== expected) failures.push({ id: row.id, field: key, expected, actual: actual[key] });
  }
}

const failedIds = new Set(failures.map((f) => f.id));
const report = {
  fixture_version: fixture.version,
  rows: results,
  passed: results.length - failedIds.size,
  failed: failedIds.size,
};
const encoded = JSON.stringify(report, null, 2) + "\n";
if (process.argv[2]) writeFileSync(process.argv[2], encoded, "utf8");
process.stdout.write(encoded);
if (failures.length) {
  console.error(JSON.stringify(failures));
  process.exitCode = 1;
}
