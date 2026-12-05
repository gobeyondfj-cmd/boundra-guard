# Boundra Guard v0.4.5

A pre-signature policy engine for agent payments, with a verifiable
evidence registry. Built against the x402 ecosystem's confirmed failure
classes (#3866, #4198, #4367 threads).

## What it solves

After an agent receives a 402 Payment Required challenge and **before**
it creates an on-chain authorization (EIP-3009), Boundra Guard evaluates
policy. **A VETO leaves zero on-chain trace** — the loss that never
happens is the only true saving.

Every rule maps to a confirmed, real incident in the x402 ecosystem:

| Rule | Defends against | Evidence |
|---|---|---|
| P0 fail-closed parsing (v0.3.1) | v2 challenges with missing/malformed amounts silently passing | bshelby88's production incident (#3866, 11-26) |
| P1 expectedAmount | Server declares 10× the amount, client signs anyway | x402 #3866 (measured overcharge) |
| P2 three-way binding, fail-closed | Any of payTo/asset/network missing or mismatched → veto | @tanilo/x402-guard 0.1.1→0.2.0 lesson |
| P3 payee allowlist | Recipient substitution | #3866 injection vectors |
| P4 amount / window caps | Runaway spend | #3866 thread: spend caps as the last line of defense |
| P5 injection scan | Overreach instructions embedded in quote content | Injection hijack reproduced in #3866 |
| P6 idempotency control (v0.2) | Concurrent double-signing of identical quotes / duplicate payment | x402 #4198 (three-case acceptance matrix) |
| P7 deterministic nonce derivation (v0.3) | Double settlement after gate state loss | paidfor 0.8.0 idea + purchase_id correction (#4367 thread) |

## P7 deterministic nonce derivation (v0.3, base of the three-layer stack)

`derive_nonce(payer, purchase_id, intent_digest) → bytes32`: the same
purchase always derives the same EIP-3009 nonce, so the chain's
`AuthorizationUsed` makes a second identical signature unsettleable.
The gate decides *whether to sign*; derivation makes a second settlement
*impossible*; the registry lets anyone *recompute what happened*.
Difference from the paidfor approach: purchase_id is part of the
derivation input, so a deliberate second purchase (A10b) is not
collateral damage. Derivation inputs were checked field by field
against the #4367 bind list (validBefore excluded as a wall-clock
reading; **v0.4.1**: `resource` is now a first-class parsed field and
enters the requirements digest; **v0.4.2**: v2 `resource` is an object,
never `str(dict)`; **v0.4.5**: identity binds `url` after stripping only the
explicit Unicode `White_Space` set at both ends — no host-runtime trim and no
other normalization. The shared Python/Node fixture is
`repro/fixtures/resource-url-whitespace-v1.json`).

```python
from guard import derive_nonce
nonce = derive_nonce(account, purchase_id, dig)   # stateless, independently recomputable
```

## P6 idempotency control (v0.2, aligned with the #4198 four-step plan)

#4198 established: a quote fingerprint describes **terms**, not
**purchase identity** — only a caller-supplied purchase_id distinguishes
"duplicate submission" from "deliberate repeat purchase".

- The caller generates a random purchase_id; before signing, an
  **atomic reservation** of `(account, purchase_id)` binds the
  `intent_digest` (quote digest + policy digest + decision).
- Storage is SQLite (`PRIMARY KEY` + single `INSERT`), atomic across
  processes — a shared owner (multi-process gateway) needs no external
  lock service.
- Semantics: `RESERVED` (the only path to signing) / `REPLAY`
  (idempotent hit, no re-sign; on a settled reservation it **returns
  the original tx_ref** — the caller reconciles the original result
  instead of blind-retrying after a bare deny; "a DENY is a retry
  trap") / `CONFLICT` (same key, different intent → veto) /
  `OWNER_MISMATCH` (non-owner cannot mutate).
- Lifecycle: `RESERVED → SETTLED / RELEASED`; a retry after settle
  hits reconcile-before-retry, closing the duplicate-payment window.
- Atomic window budget (v0.2.1):
  `reserve(..., amount=…, window={"seconds", "amount"})` puts the
  window check and the reservation write in one `BEGIN IMMEDIATE`
  transaction — check and commitment are atomic, no race under
  concurrency (contrast x402 #3866 run 0031/S6: a non-atomic window
  let 7 of 8 parallel requests through).

```python
from guard import Guard, IdempotencyGate, PaymentRequirements, PolicyConfig
from guard import intent_digest, new_purchase_id

guard = Guard(policy)
gate = IdempotencyGate("reservations.sqlite", registry=reg)   # shared-owner store + evidence

d = guard.evaluate(req)
if d.decision == "ALLOW":
    r = gate.reserve(account, new_purchase_id(),
                     intent_digest(d.requirements_digest,
                                   d.policy_digest, d.decision))
    if r.may_sign(): ...        # only the call that created the reservation reaches signing
```

```bash
# Three-case comparison matrix (same purchase / shared owner, same key /
# different owners, same quote / two purchases) + intent-swap attack +
# 32-thread race + owner-only boundary + state destruction — with
# automatic offline verification at the end
python3 repro/repro_4198.py
```

## Official x402 client adapter (TypeScript, P0–P6)

`adapter-ts/` ports the policy engine and idempotency gate to TypeScript and
registers all three official `x402Client` lifecycle hooks. The integration is
type-checked and exercised end-to-end against `@x402/fetch` 2.33.0 with local
mock signing and settlement: an allowed purchase settles once, a replay never
reaches the signer, and policy/signer/settlement failures leave explicit gate
state. See `adapter-ts/README.md` for setup and purchase-id requirements.

```bash
cd adapter-ts
npm install
npm test
```

## Evidence-side closure (v0.2.1, aligned with #4198 records-only classification)

With a registry attached, the gate pins every attempt's
`(payer, purchase_id, intent_digest)` tuple into the hash chain —
including rejected REPLAY / CONFLICT / OWNER_MISMATCH attempts.
A third party holding **only the registry file** (no SQLite, no trust
in the operator's database) can classify every purchase:

```bash
python3 tools/classify_attempts.py <registry.jsonl>
# closed = exactly one signing authorization; violation = double-sign window;
# absent = insufficient records, honestly reported
```

## Evidence registry (the differentiator)

Every decision is written to an append-only registry: hash chain +
Ed25519 signatures. Anyone holding the file can verify chain integrity
and signer identity offline, **without trusting Boundra's database**
(the gap confirmed in x402 #4198: bindings cannot live only in the
operator's database).

**v0.4 evidence-layer hardening**: before writing, every field is frozen
into a JCS-safe subset (floats stringified, ASCII-only keys, integers
|n| < 2^53), reducing the divergence surface against RFC 8785 to zero —
a third-party TS/Go verifier cannot reach a split verdict. (Aligned
with the content-addressing premise of the #4510 / PR #4525 conformance
intake; measured divergence report: `docs/jcs-canon-report.md`).

**Freeze discipline**: once an evidence file is cited externally (posted
to an x402 thread or submitted for conformance), it is never modified;
new runs produce new files. Citations must give `digest_value` +
`digest_scope` (the file-bytes sha256 and the chain-tip hash named
separately — the lesson from #4510's day-one dry run).

```bash
python3 tools/check_jcs_safe.py <registry.jsonl>
# exit 0 = JCS-safe subset compliant (no divergence surface for RFC 8785 recomputation)
```

```bash
python3 tools/verify_registry.py <registry.jsonl>
# exit 0 = pass; tampering with any byte fails signature verification + chain check
```

## Quick start

```bash
# Reproduce the x402 #3866 overcharge scenario (4 contrast scenarios +
# automatic offline verification)
python3 repro/repro_3866.py
```

```python
from guard import Guard, PaymentRequirements, PolicyConfig

policy = PolicyConfig(
    expected_amount=5_000_000,                # 5.00 USDC
    expected_tolerance_bps=50,                # ±0.5%
    expected_bindings={"pay_to": "merchant.example",
                      "asset": "USDC", "network": "base"},
)
guard = Guard(policy)
req = PaymentRequirements.from_402(402_payload)
decision = guard.evaluate(req)                # ALLOW | VETO
```

## Layout

```
guard/
  policy.py       policy engine (P1–P5)
  idempotency.py  P6 idempotency control (v0.2; v0.2.1 evidence hookup + atomic window)
  nonce.py        P7 deterministic nonce derivation (v0.3) + MockChain harness
  registry.py     evidence registry + offline verification (thread-safe append)
adapter-ts/
  src/           TypeScript P0–P6 + official x402Client lifecycle hooks
  test/          policy matrix, worker concurrency, official client mock E2E
repro/
  repro_3866.py  #3866 overcharge reproduction (scenarios A–D)
  repro_4198.py  #4198 idempotency matrix + race/ownership/replay/window/state-loss (cases 1–10)
tools/
  verify_registry.py    independent verifier (chain + signatures)
  classify_attempts.py  records-only attempt classifier (v0.2.1)
  check_jcs_safe.py     JCS-safe-subset checker (v0.4, RFC 8785 alignment acceptance)
```

## Known limits (v0.4.5)

- ~~canon diverges from RFC 8785 on 8/22 vectors~~ **fixed in v0.4**:
  the write side freezes records into the JCS-safe subset, zero
  divergence surface (old evidence files are never modified; all new
  files are compliant).
- Registry records are signed with a locally generated registry key, not
  the caller's key; caller-key-signed receipts are on the roadmap (the
  full form of step 4 in the #4198 four-step plan).
- The TypeScript adapter integrates the official @x402/fetch v2 hooks, but
  uses local mock signing/settlement in tests. Real signer/testnet execution
  and the P7 scheme wrapper are not yet implemented; axios is not adapted.
- Reservation storage is a SQLite file; a distributed owner
  (multi-instance gateway) swaps in a shared store such as Postgres —
  the interface is unchanged.

## License

MIT.
