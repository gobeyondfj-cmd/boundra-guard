/**
 * Boundra Guard hooks for the official x402 client lifecycle (P0–P6).
 *
 * Verified against @x402/fetch 2.33.0 / @x402/core 2.33.0:
 * - onBeforePaymentCreation receives one selected PaymentRequirements object
 *   plus the complete PaymentRequired challenge, before payload signing.
 * - onPaymentCreationFailure receives the same selectedRequirements reference.
 * - onPaymentResponse receives paymentPayload.accepted as `requirements`; the
 *   official client assigns the selectedRequirements object to `accepted`.
 * - The official context has no custom `state` bag. A WeakMap keyed by that
 *   requirements object carries the reservation through the local lifecycle.
 * - v1 responses do not fire onPaymentResponse; lifecycle hooks are v2-only.
 *
 * P7 deterministic nonce derivation is intentionally not implemented here:
 * this hook fires before the scheme creates the nonce and requires a separate
 * scheme wrapper.
 */
import { Guard, paymentRequirementsFrom402 } from "./policy.js";
import { IdempotencyGate, intentDigest } from "./idempotency.js";

export interface BeforePaymentCreationContext {
  selectedRequirements: unknown;
  paymentRequired?: unknown;
}

export interface PaymentCreationFailureContext extends BeforePaymentCreationContext {
  error?: Error;
}

export interface PaymentResponseContext {
  requirements: unknown;
  settleResponse?: {
    success: boolean;
    transaction?: string;
  };
  paymentRequired?: unknown;
  error?: Error;
}

export interface HookAbort {
  abort: true;
  reason: string;
}

export interface BoundraHookOptions {
  guard: Guard;
  gate: IdempotencyGate;
  /** Payer account scope for reservations (shared pre-sign owner). */
  account: string;
  /** Deliberate purchase identity. Never reuse it for a separate purchase. */
  resolvePurchaseId: (ctx: BeforePaymentCreationContext) => string;
  /** Optional sliding-window budget forwarded to reserve(). */
  window?: { seconds: number; amount: number };
}

interface BoundraState {
  purchaseId: string;
  intentDigest: string;
}

function reason(rule: string, detail: string): HookAbort {
  return { abort: true, reason: `boundra:${rule}${detail ? ":" + detail : ""}` };
}

function asRecord(value: unknown): Record<string, unknown> {
  return (value && typeof value === "object" ? value : {}) as Record<string, unknown>;
}

/** Rebuild the full v2 challenge because the hook supplies one selected offer. */
function challengeFromContext(ctx: BeforePaymentCreationContext): unknown {
  const selected = asRecord(ctx.selectedRequirements);
  const required = asRecord(ctx.paymentRequired);
  if ("maxAmountRequired" in selected) {
    return {
      ...selected,
      resource: selected.resource ?? required.resource ?? "",
    };
  }
  return { ...required, accepts: [ctx.selectedRequirements] };
}

/**
 * Create all three official client hooks with one shared reservation context.
 * Register these exact functions on x402Client; do not recreate individual
 * hooks separately, or response lifecycle lookup will not share the WeakMap.
 */
export function createBoundraHooks(opts: BoundraHookOptions) {
  const { guard, gate, account } = opts;
  const states = new WeakMap<object, BoundraState>();

  async function onBeforePaymentCreation(
    ctx: BeforePaymentCreationContext,
  ): Promise<HookAbort | void> {
    const challenge = challengeFromContext(ctx);
    const d = guard.evaluate402(challenge);
    if (d.decision === "VETO") {
      return reason(d.matchedRules[0] ?? "VETO", d.reasons[0] ?? "");
    }

    const dig = intentDigest(d.requirementsDigest, d.policyDigest, d.decision);
    const req = paymentRequirementsFrom402(challenge);
    const pid = opts.resolvePurchaseId(ctx);
    if (!pid) return reason("P6-no-purchase-id", "resolvePurchaseId returned an empty identity");

    const r = gate.reserve(account, pid, dig, {
      amount: req.amount,
      window: opts.window,
    });
    if (!r.maySign()) return reason(r.outcome, r.reason);

    // ALLOW implies a parsed object offer, so this is safe without coercion.
    states.set(ctx.selectedRequirements as object, {
      purchaseId: pid,
      intentDigest: dig,
    });
  }

  async function onPaymentCreationFailure(
    ctx: PaymentCreationFailureContext,
  ): Promise<void> {
    const key = ctx.selectedRequirements;
    if (!key || typeof key !== "object") return;
    const state = states.get(key);
    if (!state) return;
    gate.release(account, state.purchaseId, "creation_failure");
    states.delete(key);
  }

  async function onPaymentResponse(ctx: PaymentResponseContext): Promise<void> {
    const key = ctx.requirements;
    if (!key || typeof key !== "object") return;
    const state = states.get(key);
    if (!state) return;

    if (ctx.settleResponse?.success === true) {
      gate.settle(account, state.purchaseId, ctx.settleResponse.transaction ?? "");
    } else {
      // A missing/failed settlement, a renewed 402, or a transport error must
      // never mark a reservation settled. A released key cannot be reused.
      gate.release(account, state.purchaseId, "payment_not_settled");
    }
    states.delete(key);
  }

  return {
    onBeforePaymentCreation,
    onPaymentCreationFailure,
    onPaymentResponse,
  };
}
