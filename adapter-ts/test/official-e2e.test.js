import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { Guard, IdempotencyGate, createBoundraHooks } from "../dist/index.js";

const NETWORK = "eip155:84532";
const PAY_TO = "0x00000000000000000000000000000000000000a1";
const ASSET = "0x0000000000000000000000000000000000000u5c";

function challenge(amount = "1000000") {
  return {
    x402Version: 2,
    error: "Payment required",
    resource: {
      url: "https://api.example.test/weather",
      description: "one weather request",
      mimeType: "application/json",
    },
    accepts: [{
      scheme: "exact",
      network: NETWORK,
      asset: ASSET,
      amount,
      payTo: PAY_TO,
      maxTimeoutSeconds: 60,
      extra: { name: "USDC", version: "2" },
    }],
  };
}

function policy() {
  return {
    expectedAmount: 1_000_000,
    expectedToleranceBps: 0,
    expectedBindings: { payTo: PAY_TO, asset: ASSET, network: NETWORK },
    allowedPayees: [PAY_TO],
    maxAmount: 1_000_000,
  };
}

function settlement(success = true) {
  return Buffer.from(JSON.stringify({
    success,
    transaction: success ? "0xmock-settlement-tx" : "",
    network: NETWORK,
    payer: "0xmock-payer",
    ...(success ? {} : { errorReason: "mock_settlement_failed" }),
  })).toString("base64");
}

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "boundra-official-e2e-"));
  const gate = new IdempotencyGate(join(dir, "reservations.sqlite"));
  t.after(() => {
    gate.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return gate;
}

test("official wrapFetchWithPayment: allow → mock sign → settle; replay → zero new signatures", async (t) => {
  const gate = fixture(t);
  let signatures = 0;
  let paidRequests = 0;
  const client = new x402Client();
  client.setSpendControls({ allowedAssets: true });
  client.register(NETWORK, {
    scheme: "exact",
    async createPaymentPayload(x402Version, requirements) {
      signatures += 1;
      return {
        x402Version,
        payload: {
          signature: `0xmock-signature-${signatures}`,
          authorization: { to: requirements.payTo, value: requirements.amount },
        },
      };
    },
  });
  const hooks = createBoundraHooks({
    guard: new Guard(policy()),
    gate,
    account: "0xmock-payer",
    resolvePurchaseId: () => "official-e2e-order-1",
  });
  client.onBeforePaymentCreation(hooks.onBeforePaymentCreation);
  client.onPaymentCreationFailure(hooks.onPaymentCreationFailure);
  client.onPaymentResponse(hooks.onPaymentResponse);

  const mockFetch = async (request) => {
    if (!request.headers.get("PAYMENT-SIGNATURE")) {
      return new Response(JSON.stringify(challenge()), {
        status: 402,
        headers: {
          "content-type": "application/json",
          "PAYMENT-REQUIRED": Buffer.from(JSON.stringify(challenge())).toString("base64"),
        },
      });
    }
    paidRequests += 1;
    return new Response(JSON.stringify({ data: "sunny" }), {
      status: 200,
      headers: {
        "content-type": "application/json",
        "PAYMENT-RESPONSE": settlement(true),
      },
    });
  };

  const paidFetch = wrapFetchWithPayment(mockFetch, client);
  const response = await paidFetch("https://api.example.test/weather");
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { data: "sunny" });
  assert.equal(signatures, 1);
  assert.equal(paidRequests, 1);
  assert.equal(gate.get("0xmock-payer", "official-e2e-order-1")?.state, "SETTLED");
  assert.equal(gate.get("0xmock-payer", "official-e2e-order-1")?.tx_ref, "0xmock-settlement-tx");

  await assert.rejects(
    paidFetch("https://api.example.test/weather"),
    /boundra:REPLAY:.*original tx 0xmock-settlement-tx/,
  );
  assert.equal(signatures, 1, "a replay must not reach the scheme signer");
  assert.equal(paidRequests, 1, "a replay must not produce a second paid request");
});

test("official client: policy veto and signer failure have zero paid requests", async (t) => {
  const gate = fixture(t);
  let signatures = 0;
  let paidRequests = 0;
  let shouldFailSigning = false;
  const client = new x402Client();
  client.setSpendControls({ allowedAssets: true });
  client.register(NETWORK, {
    scheme: "exact",
    async createPaymentPayload(x402Version) {
      signatures += 1;
      if (shouldFailSigning) throw new Error("mock signer failure");
      return { x402Version, payload: { signature: "0xmock" } };
    },
  });
  const hooks = createBoundraHooks({
    guard: new Guard(policy()),
    gate,
    account: "0xmock-payer",
    resolvePurchaseId: (ctx) => ctx.selectedRequirements.amount === "1000000" ? "allowed-order" : "vetoed-order",
  });
  client.onBeforePaymentCreation(hooks.onBeforePaymentCreation);
  client.onPaymentCreationFailure(hooks.onPaymentCreationFailure);
  client.onPaymentResponse(hooks.onPaymentResponse);

  let offered = challenge("2000000");
  const mockFetch = async (request) => {
    if (!request.headers.get("PAYMENT-SIGNATURE")) {
      return new Response(JSON.stringify(offered), {
        status: 402,
        headers: {
          "content-type": "application/json",
          "PAYMENT-REQUIRED": Buffer.from(JSON.stringify(offered)).toString("base64"),
        },
      });
    }
    paidRequests += 1;
    return new Response("unexpected", { status: 200 });
  };
  const paidFetch = wrapFetchWithPayment(mockFetch, client);

  await assert.rejects(paidFetch("https://api.example.test/weather"), /boundra:P1-expectedAmount:/);
  assert.equal(signatures, 0, "a veto must happen before the scheme signer");
  assert.equal(paidRequests, 0);
  assert.equal(gate.get("0xmock-payer", "vetoed-order"), undefined);

  offered = challenge();
  shouldFailSigning = true;
  await assert.rejects(paidFetch("https://api.example.test/weather"), /mock signer failure/);
  assert.equal(signatures, 1);
  assert.equal(paidRequests, 0);
  assert.equal(gate.get("0xmock-payer", "allowed-order")?.state, "RELEASED");
});

test("official response hook: failed mock settlement releases, never settles", async (t) => {
  const gate = fixture(t);
  const client = new x402Client();
  client.setSpendControls({ allowedAssets: true });
  client.register(NETWORK, {
    scheme: "exact",
    async createPaymentPayload(x402Version) {
      return { x402Version, payload: { signature: "0xmock" } };
    },
  });
  const hooks = createBoundraHooks({
    guard: new Guard(policy()), gate, account: "0xmock-payer", resolvePurchaseId: () => "failed-settlement",
  });
  client.onBeforePaymentCreation(hooks.onBeforePaymentCreation);
  client.onPaymentCreationFailure(hooks.onPaymentCreationFailure);
  client.onPaymentResponse(hooks.onPaymentResponse);

  const paidFetch = wrapFetchWithPayment(async (request) => {
    if (!request.headers.get("PAYMENT-SIGNATURE")) {
      return new Response(JSON.stringify(challenge()), {
        status: 402,
        headers: {
          "content-type": "application/json",
          "PAYMENT-REQUIRED": Buffer.from(JSON.stringify(challenge())).toString("base64"),
        },
      });
    }
    return new Response(JSON.stringify({ error: "settlement failed" }), {
      status: 402,
      headers: {
        "content-type": "application/json",
        "PAYMENT-RESPONSE": settlement(false),
      },
    });
  }, client);

  const response = await paidFetch("https://api.example.test/weather");
  assert.equal(response.status, 402);
  assert.equal(gate.get("0xmock-payer", "failed-settlement")?.state, "RELEASED");
});
