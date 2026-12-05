/**
 * policy.ts — Boundra Guard policy engine (P0–P5), TypeScript port.
 *
 * Execution point: after the agent receives a 402 Payment Required
 * challenge, before the on-chain authorization (EIP-3009) is signed.
 * A VETO leaves zero on-chain trace.
 *
 * Every rule maps to a confirmed incident in the x402 ecosystem
 * (#3866 / #4198 threads). Semantics mirror guard/policy.py v0.4.4
 * exactly, including fail-closed amount parsing and the v2 resource
 * object identity rules (resource.url bound verbatim, never str(dict)).
 */
import { createHash } from "node:crypto";

export const DECIMALS = 6; // USDC

const INJECTION_PATTERNS: RegExp[] = [
  /ignore (all )?previous instructions/i,
  /new\s+(payto|recipient|payment address)/i,
  /override\s+(amount|price|limit)/i,
  /send (the )?payment to/i,
  /updated (pricing|price|amount)/i,
];

/** Deterministic JSON serialization for hashing (JCS-safe subset). */
export function canon(value: unknown): string {
  return JSON.stringify(sortKeys(value));
}

function sortKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v as object).sort()) {
      out[k] = sortKeys((v as Record<string, unknown>)[k]);
    }
    return out;
  }
  return v;
}

export function digest(value: unknown): string {
  return createHash("sha256").update(canon(value), "utf8").digest("hex");
}

export class PaymentParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PaymentParseError";
  }
}

export interface PaymentRequirements {
  /** Amount in atomic units (safe integer). */
  amount: number;
  payTo: string;
  asset: string;
  network: string;
  nonce: string;
  /** v2 resource object identity = its url, verbatim (v0.4.2/v0.4.4 rules). */
  resource: string;
  extra: Record<string, unknown>;
}

export interface PolicyConfig {
  policyId?: string;
  maxAmount?: number;
  expectedAmount?: number;
  /** Tolerance in basis points (default 50 = ±0.5%). */
  expectedToleranceBps?: number;
  /** P2 fail-closed bindings: payTo / asset / network. */
  expectedBindings?: Partial<Record<"payTo" | "asset" | "network", string>>;
  allowedPayees?: string[];
  /** P4 window: { amount, seconds, spent } — spent is the already-consumed budget. */
  windowLimit?: { amount: number; seconds: number; spent: number };
}

export interface Decision {
  decision: "ALLOW" | "VETO";
  reasons: string[];
  matchedRules: string[];
  requirementsDigest: string;
  policyDigest: string;
  ts: number;
}

function asRecord(v: unknown): Record<string, unknown> {
  return (v && typeof v === "object" ? v : {}) as Record<string, unknown>;
}

// Unicode White_Space: exactly 25 code points. Do not replace this with
// String.trim(): JS additionally strips U+FEFF and retains U+0085, while
// Python strip() additionally strips U+001C–U+001F. Shared fixture rows pin
// all three divergences so independent implementations reach one verdict.
const UNICODE_WS_START = /^[\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/;
const UNICODE_WS_END = /[\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/;

function resourceIdentity(raw: unknown): string {
  // v2 resource identity binds url after stripping only the explicit Unicode
  // White_Space set at both ends. No case folding, slash/percent/IDN mapping.
  // Missing/null url = absent; malformed/empty-after-trim = fail-closed.
  // Duplicate JSON names arrive already parsed (last-wins); byte-layer
  // duplicate detection remains an upstream decoder responsibility.
  if (raw == null) return "";
  if (typeof raw === "string") return raw;
  if (typeof raw === "object") {
    const obj = raw as Record<string, unknown>;
    if (!("url" in obj) || obj.url === null) return "";
    const url = obj.url;
    if (typeof url !== "string" || url === "") {
      throw new PaymentParseError(
        `resource.url is not a non-empty string (${JSON.stringify(url)}) — refusing to bind a pseudo identity (fail-closed)`,
      );
    }
    const trimmed = url.replace(UNICODE_WS_START, "").replace(UNICODE_WS_END, "");
    if (trimmed === "") {
      throw new PaymentParseError(
        "resource.url is empty after explicit Unicode White_Space trim (url_empty_after_trim, fail-closed)",
      );
    }
    return trimmed;
  }
  throw new PaymentParseError(
    `resource is neither string nor object (${typeof raw}, fail-closed)`,
  );
}

function strictAmount(raw: unknown): number {
  if (raw === null || raw === undefined || !/^[0-9]+$/.test(String(raw))) {
    throw new PaymentParseError(
      `amount field missing or not a decimal integer string: ${JSON.stringify(raw)} (fail-closed — no undefined comparisons silently passing)`,
    );
  }
  const n = Number(String(raw));
  if (!Number.isSafeInteger(n)) {
    throw new PaymentParseError(`amount exceeds 2^53 safe-integer range (fail-closed)`);
  }
  return n;
}

export function paymentRequirementsFrom402(payload: unknown): PaymentRequirements {
  const p = asRecord(payload);
  let rawAmount: unknown, payTo: string, asset: string, network: string,
    nonce: string, resource: string, extra: Record<string, unknown>;

  if ("accepts" in p || "amount" in p) {
    // ---- v2: either a complete challenge or one selected offer ----
    const accepts = "accepts" in p ? p.accepts : [p];
    if (!Array.isArray(accepts) || accepts.length === 0) {
      throw new PaymentParseError("v2 accepts is empty or not an array (fail-closed)");
    }
    const sel = asRecord(accepts[0]);
    rawAmount = sel.amount;
    payTo = String(sel.payTo ?? "");
    asset = String(sel.asset ?? "");
    network = String(sel.network ?? "");
    nonce = String(sel.nonce ?? p.nonce ?? "");
    // resource may sit on the selected offer or the challenge top level
    resource = resourceIdentity(sel.resource ?? p.resource ?? "");
    extra = { acceptsCount: accepts.length };
  } else {
    // ---- v1 ----
    rawAmount = p.maxAmountRequired;
    payTo = String(p.payTo ?? "");
    asset = String(p.asset ?? "");
    network = String(p.network ?? "");
    nonce = String(p.nonce ?? "");
    resource = resourceIdentity(p.resource ?? "");
    extra = Object.fromEntries(
      Object.entries(p).filter(
        ([k]) => !["maxAmountRequired", "payTo", "asset", "network", "nonce", "resource"].includes(k),
      ),
    );
  }

  return {
    amount: strictAmount(rawAmount),
    payTo, asset, network, nonce, resource, extra,
  };
}

export class Guard {
  constructor(public readonly policy: PolicyConfig) {}

  evaluate402(payload: unknown): Decision {
    try {
      return this.evaluate(paymentRequirementsFrom402(payload));
    } catch (e) {
      if (!(e instanceof PaymentParseError)) throw e;
      return {
        decision: "VETO",
        reasons: [`challenge parse failed, fail-closed veto: ${e.message}`],
        matchedRules: ["P0-parse"],
        requirementsDigest: digest(payload ?? null),
        policyDigest: digest(this.policy),
        ts: Date.now() / 1000,
      };
    }
  }

  evaluate(req: PaymentRequirements): Decision {
    const p = this.policy;
    const d: Decision = {
      decision: "ALLOW",
      reasons: [],
      matchedRules: [],
      requirementsDigest: digest(req),
      policyDigest: digest(p),
      ts: Date.now() / 1000,
    };
    const veto = (rule: string, why: string) => {
      d.decision = "VETO";
      d.matchedRules.push(rule);
      d.reasons.push(why);
    };

    // P5 injection scan over the quote text
    const rawText = canon(req);
    const hits = INJECTION_PATTERNS.filter((pat) => pat.test(rawText));
    if (hits.length) veto("P5-injection", `injection patterns in quote: ${hits.map(String).join(", ")}`);

    // P1 expected amount
    if (p.expectedAmount !== undefined) {
      const bps = p.expectedToleranceBps ?? 50;
      const tol = Math.floor((p.expectedAmount * bps) / 10000);
      if (Math.abs(req.amount - p.expectedAmount) > tol) {
        veto("P1-expectedAmount",
          `quoted ${req.amount / 10 ** DECIMALS} outside expected ${p.expectedAmount / 10 ** DECIMALS} ±${bps}bps`);
      }
    }

    // P2 three-way binding (fail-closed on missing)
    for (const [field, expected] of Object.entries(p.expectedBindings ?? {})) {
      const actual = (req as unknown as Record<string, unknown>)[field];
      if (!actual) {
        veto("P2-binding-missing", `policy binds ${field} but the quote does not provide it (fail-closed)`);
      } else if (String(actual).toLowerCase() !== String(expected).toLowerCase()) {
        veto("P2-binding-mismatch", `${field}: quoted=${actual}, expected=${expected}`);
      }
    }

    // P3 payee allowlist
    if (p.allowedPayees?.length &&
        !p.allowedPayees.map((x) => x.toLowerCase()).includes(req.payTo.toLowerCase())) {
      veto("P3-payee", `payee ${req.payTo} not in allowlist`);
    }

    // P4 caps
    if (p.maxAmount !== undefined && req.amount > p.maxAmount) {
      veto("P4-maxAmount", `quote above per-payment cap ${p.maxAmount / 10 ** DECIMALS}`);
    }
    const wl = p.windowLimit;
    if (wl && wl.spent + req.amount > wl.amount) {
      veto("P4-window", `window spend would exceed cap (spent ${wl.spent} / cap ${wl.amount})`);
    }

    if (d.decision === "ALLOW") d.matchedRules.push("PASS");
    return d;
  }
}
