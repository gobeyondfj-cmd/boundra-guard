# @boundra/guard — official x402 client adapter

TypeScript policy and idempotency hooks for `@x402/fetch` / `x402Client`.
The hooks run after a 402 challenge is selected and **before the scheme signs
a payment payload**. A policy veto or idempotency replay therefore produces
no signed authorization and no on-chain transaction.

Verified against `@x402/fetch` and `@x402/core` **2.33.0**. The package also
exposes the standalone `Guard` and `IdempotencyGate`; the official client is
an optional peer dependency.

## Requirements

- Node.js 22.5 or newer (`node:sqlite`); Node.js 24 is used in CI-less local verification.
- An x402 v2 client for the full creation/response lifecycle. Official v1
  clients do not fire `onPaymentResponse`.

## Install and build

```bash
npm install
npm test
```

`npm test` compiles the source, checks the exported hooks against the official
2.33.0 TypeScript signatures, and runs the policy, concurrency, official client
end-to-end, and shared `resource.url` whitespace suites. The shared fixture uses
an explicit 25-code-point Unicode `White_Space` set instead of host-dependent
`strip()` / `trim()`. All signatures and settlements are local mocks; no network
funds or real chain are involved.

## Register the hooks

```ts
import { x402Client, wrapFetchWithPayment } from "@x402/fetch";
import {
  Guard,
  IdempotencyGate,
  createBoundraHooks,
} from "@boundra/guard";

const gate = new IdempotencyGate("./reservations.sqlite");
const guard = new Guard({
  expectedAmount: 1_000_000,       // atomic units: 1.00 USDC
  expectedToleranceBps: 0,
  expectedBindings: {
    payTo: "0xmerchant",
    asset: "0xusdc",
    network: "eip155:84532",
  },
  allowedPayees: ["0xmerchant"],
  maxAmount: 1_000_000,
});

const hooks = createBoundraHooks({
  guard,
  gate,
  account: "0xpayer",

  // REQUIRED: return the stable identity of this logical purchase, such as
  // a cart/order/task id. A retry of that purchase returns the same id; a
  // deliberate second purchase gets a fresh id. Never return a fresh random
  // id on every retry, and never reuse one id for different purchases.
  resolvePurchaseId: (ctx) => purchaseIdForChallenge(ctx.paymentRequired),

  // Optional account-level atomic sliding-window budget, in atomic units.
  window: { seconds: 60, amount: 5_000_000 },
});

const client = new x402Client();
client.onBeforePaymentCreation(hooks.onBeforePaymentCreation);
client.onPaymentCreationFailure(hooks.onPaymentCreationFailure);
client.onPaymentResponse(hooks.onPaymentResponse);

// Register your scheme client and configure spendControls as usual, then:
const paidFetch = wrapFetchWithPayment(fetch, client);
```

Use all three functions from the **same** `createBoundraHooks` result. The
official context has no custom state bag, so the adapter carries reservation
state in a `WeakMap` keyed by the selected requirements object. In 2.33.0 the
same object reaches creation-failure hooks and becomes `paymentPayload.accepted`
for the response hook; the end-to-end suite verifies this runtime behavior.

## Decision and lifecycle semantics

1. **P0–P5 policy evaluation**: malformed amounts/resource identities,
   unexpected amount, binding mismatch/missing fields, disallowed payee,
   amount/window cap overflow, and quote injection patterns abort creation.
2. **P6 atomic reservation**: only `RESERVED` may proceed to signing.
   - Same `(account, purchase_id)` and same intent → `REPLAY` abort; a settled
     replay includes the original transaction reference in the reason.
   - Same key and different intent → `CONFLICT` abort.
   - Window overflow → `WINDOW_EXCEEDED` abort with no reservation row.
3. **Lifecycle**: successful settlement changes `RESERVED → SETTLED` and stores
   `settleResponse.transaction`. Creation failure, missing/failed settlement,
   and transport failure change `RESERVED → RELEASED`. A released purchase key
   cannot be reused; start a deliberate new purchase with a fresh key.

SQLite uses `BEGIN IMMEDIATE`, `PRIMARY KEY(account, purchase_id)`, WAL, and a
busy timeout. The test suite launches 32 competing workers against one shared
store and verifies exactly one signing permit; a separate concurrent window
test verifies that 20 unique purchases cannot overrun the budget.

## What is not implemented

- No real EIP-3009 signer, facilitator, testnet, or mainnet settlement is
  bundled. The official client path is exercised with local mocks only.
- P7 deterministic nonce derivation requires a scheme wrapper because the
  before-creation hook runs before the scheme creates the nonce.
- Lifecycle correlation is verified for official client 2.33.0. Re-run the
  type and runtime suites when upgrading the client.
- The evidence registry and P7 implementation remain in the Python engine;
  this package currently ports P0–P6.
