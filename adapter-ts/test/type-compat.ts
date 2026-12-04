import { x402Client } from "@x402/fetch";
import { Guard, IdempotencyGate, createBoundraHooks } from "../src/index.js";

declare const client: x402Client;
declare const gate: IdempotencyGate;

const hooks = createBoundraHooks({
  guard: new Guard({ maxAmount: 1_000_000 }),
  gate,
  account: "0xpayer",
  resolvePurchaseId: () => "purchase-123",
});

// Compile-time proof against the official 2.33.0 hook signatures.
client.onBeforePaymentCreation(hooks.onBeforePaymentCreation);
client.onPaymentCreationFailure(hooks.onPaymentCreationFailure);
client.onPaymentResponse(hooks.onPaymentResponse);
