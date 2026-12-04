/**
 * idempotency.ts — Boundra Guard P6 idempotency control, TypeScript port.
 *
 * Aligned with the x402 #4198 four-step plan:
 *   1. caller generates a random purchase_id (purchase identity, not a
 *      quote fingerprint);
 *   2. atomic reservation of (account, purchase_id) at a shared pre-sign
 *      owner, binding intent_digest, before signing;
 *   3. replay/conflict semantics — same key + same intent → REPLAY (no
 *      second signature, original tx_ref returned when settled);
 *      same key + different intent → CONFLICT (veto, zero on-chain trace);
 *   4. owner-only settle/release.
 *
 * Storage: node:sqlite (DatabaseSync, zero dependencies). The lookup and
 * the reservation write are one BEGIN IMMEDIATE transaction with a
 * UNIQUE(account, purchase_id) constraint — the check is atomic with the
 * commitment (contrast #3866 run 0031/S6: non-atomic windows fall to
 * concurrency).
 */
import { randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { digest } from "./policy.js";

export type Outcome =
  | "RESERVED" | "REPLAY" | "CONFLICT" | "OWNER_MISMATCH" | "WINDOW_EXCEEDED"
  | "SETTLED" | "RELEASED";

export interface ReservationResult {
  outcome: Outcome;
  account: string;
  purchaseId: string;
  state: string;
  intentDigest: string;
  reason: string;
  /** On REPLAY of a settled reservation: the original tx reference
   *  (return-the-original — "a DENY is a retry trap", #4198). */
  txRef: string;
  ts: number;
  /** True only for the call that created the reservation. */
  maySign(): boolean;
}

export function newPurchaseId(): string {
  return randomBytes(16).toString("base64url");
}

export function intentDigest(requirementsDigest: string, policyDigest: string,
                             decision: string): string {
  return digest({ req: requirementsDigest, policy: policyDigest, decision });
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS reservations (
    account       TEXT NOT NULL,
    purchase_id   TEXT NOT NULL,
    intent_digest TEXT NOT NULL,
    state         TEXT NOT NULL,
    amount        INTEGER NOT NULL DEFAULT 0,
    created_at    REAL NOT NULL,
    updated_at    REAL NOT NULL,
    tx_ref        TEXT,
    note          TEXT,
    PRIMARY KEY (account, purchase_id)
);`;

export interface Window { seconds: number; amount: number; }

export class IdempotencyGate {
  private db: DatabaseSync;

  constructor(storePath: string) {
    this.db = new DatabaseSync(storePath);
    // Shared-owner gateways may use several worker processes. Wait for a
    // competing BEGIN IMMEDIATE instead of turning lock contention into an
    // unsigned caller-visible database error.
    this.db.exec("PRAGMA busy_timeout=5000");
    this.db.exec("PRAGMA journal_mode=WAL");
    this.db.exec(SCHEMA);
  }

  close(): void { this.db.close(); }

  private result(partial: Partial<ReservationResult> & { outcome: Outcome }): ReservationResult {
    return {
      account: "", purchaseId: "", state: "", intentDigest: "",
      reason: "", txRef: "", ts: Date.now() / 1000,
      maySign() { return this.outcome === "RESERVED"; },
      ...partial,
    };
  }

  reserve(account: string, purchaseId: string, dig: string,
          opts: { amount?: number; window?: Window; note?: string } = {}): ReservationResult {
    const amount = opts.amount ?? 0;
    const now = Date.now() / 1000;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db.prepare(
        "SELECT * FROM reservations WHERE account=? AND purchase_id=?")
        .get(account, purchaseId) as Record<string, unknown> | undefined;

      if (row) {
        let r: ReservationResult;
        if (row.intent_digest === dig) {
          const settledNote = row.state === "SETTLED" && row.tx_ref
            ? `; original tx ${row.tx_ref} settled — reconcile the original result, do not retry` : "";
          r = this.result({
            outcome: "REPLAY", account, purchaseId,
            state: String(row.state), intentDigest: dig,
            txRef: String(row.tx_ref ?? ""),
            reason: `same key + same intent exists (state=${row.state}): idempotent hit, no second signature${settledNote}`,
          });
        } else {
          r = this.result({
            outcome: "CONFLICT", account, purchaseId,
            state: String(row.state), intentDigest: dig,
            reason: "same purchase_id bound to a different intent (quote swapped or drift) — VETO, zero on-chain trace",
          });
        }
        this.db.exec("COMMIT");
        return r;
      }

      if (opts.window) {
        const cutoff = now - opts.window.seconds;
        const spent = (this.db.prepare(
          "SELECT COALESCE(SUM(amount),0) AS s FROM reservations" +
          " WHERE account=? AND state IN ('RESERVED','SETTLED') AND created_at>=?")
          .get(account, cutoff) as { s: number }).s;
        if (spent + amount > opts.window.amount) {
          this.db.exec("COMMIT"); // read-only path, nothing to roll back
          return this.result({
            outcome: "WINDOW_EXCEEDED", account, purchaseId, intentDigest: dig,
            reason: `window budget exceeded: ${spent} + ${amount} > ${opts.window.amount} ` +
                    `(${opts.window.seconds}s sliding window, decided in the same transaction as the reservation)`,
          });
        }
      }

      this.db.prepare(
        "INSERT INTO reservations (account, purchase_id, intent_digest, state, amount," +
        " created_at, updated_at, note) VALUES (?,?,?,?,?,?,?,?)")
        .run(account, purchaseId, dig, "RESERVED", amount, now, now, opts.note ?? "");
      this.db.exec("COMMIT");
      return this.result({
        outcome: "RESERVED", account, purchaseId, state: "RESERVED",
        intentDigest: dig,
        reason: "new reservation created — the only caller that reaches signing",
      });
    } catch (e) {
      try { this.db.exec("ROLLBACK"); } catch { /* already rolled back */ }
      throw e;
    }
  }

  private transition(account: string, purchaseId: string, from: string[],
                     to: string, txRef = "", note = ""): ReservationResult {
    const now = Date.now() / 1000;
    const row = this.db.prepare("SELECT * FROM reservations WHERE purchase_id=?")
      .get(purchaseId) as Record<string, unknown> | undefined;
    if (!row) {
      return this.result({ outcome: "CONFLICT", purchaseId, reason: "reservation does not exist" });
    }
    if (row.account !== account) {
      return this.result({
        outcome: "OWNER_MISMATCH", account, purchaseId,
        state: String(row.state), intentDigest: String(row.intent_digest),
        reason: `reservation belongs to owner ${row.account}; ${account} may not mutate it (owner-only signing boundary)`,
      });
    }
    if (!from.includes(String(row.state))) {
      return this.result({
        outcome: "CONFLICT", account, purchaseId,
        state: String(row.state), intentDigest: String(row.intent_digest),
        reason: `illegal state transition ${row.state} → ${to}`,
      });
    }
    this.db.prepare(
      "UPDATE reservations SET state=?, updated_at=?, tx_ref=?, note=? WHERE account=? AND purchase_id=?")
      .run(to, now, txRef || String(row.tx_ref ?? ""), note || String(row.note ?? ""),
           account, purchaseId);
    return this.result({
      outcome: to as Outcome, account, purchaseId, state: to,
      intentDigest: String(row.intent_digest), reason: `${row.state} → ${to}`,
    });
  }

  settle(account: string, purchaseId: string, txRef: string): ReservationResult {
    return this.transition(account, purchaseId, ["RESERVED"], "SETTLED", txRef);
  }

  release(account: string, purchaseId: string, reason = ""): ReservationResult {
    return this.transition(account, purchaseId, ["RESERVED"], "RELEASED", reason);
  }

  get(account: string, purchaseId: string): Record<string, unknown> | undefined {
    return this.db.prepare("SELECT * FROM reservations WHERE account=? AND purchase_id=?")
      .get(account, purchaseId) as Record<string, unknown> | undefined;
  }
}
