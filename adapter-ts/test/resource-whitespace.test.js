import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { PaymentParseError, paymentRequirementsFrom402 } from "../dist/index.js";

const fixturePath = fileURLToPath(new URL(
  "../../repro/fixtures/resource-url-whitespace-v1.json",
  import.meta.url,
));
const fixture = JSON.parse(readFileSync(fixturePath, "utf8"));

for (const row of fixture.rows) {
  test(`shared resource.url fixture: ${row.id}`, () => {
    const payload = {
      resource: row.resource,
      accepts: [{ amount: "1", payTo: "merchant", asset: "USDC", network: "base" }],
    };
    if (row.expected.outcome === "veto") {
      assert.throws(() => paymentRequirementsFrom402(payload), PaymentParseError);
      return;
    }
    const parsed = paymentRequirementsFrom402(payload);
    assert.equal(parsed.resource, row.expected.identity);
    assert.equal(parsed.resource === "" ? "absent" : "bind", row.expected.outcome);
  });
}
