# canon() × RFC 8785 vector measurement report

**Date**: 2026-11-28
**Vectors**: alexar76/mcp-tool-set-digest `vectors/jcs-subset.json`
(22 cases, three implementations — Python/JS/Go — in agreement,
re-checked by zambodotdev). Archived in this repo at
`research/jcs-subset-vectors.json`; re-run with
`python3 research/jcs_canon_check.py`.
**Result for our historical canon (Python `json.dumps`, sorted, compact)**:
MATCH 14 / DIVERGE 8 (6 of the divergences are expect-refusal cases).

## Divergence table (8 cases)

| Case | Result | Note |
|---|---|---|
| numbers-as-written | DIVERGE | Every way JSON lets the same doubles be written |
| numbers-canonical | DIVERGE | The same doubles in the form RFC 8785 writes them |
| extras-numbers-as-written | DIVERGE | Numbers in extras, in forms JSON allows |
| extras-numbers-canonical | DIVERGE | The same doubles in the form RFC 8785 writes them |
| integer-beyond-2-53-odd | DIVERGE | 9007199254740993 has no double of its own: Python digests it as-is, RFC 8785 rounds to 9007199254740992 |
| number-overflow | DIVERGE (should-refuse) | 1e400 has no IEEE 754 double; Python emits `Infinity` — **not legal JSON** (the most serious case) |
| number-overflow-negative | DIVERGE (should-refuse) | Same for -1e400 |
| member-order-keys | DIVERGE | RFC 8785 sorts member names by UTF-16 code unit; Python sorts by Unicode code point (only diverges for keys above U+FFFF) |

All 14 remaining cases MATCH, including lone-surrogate refusals and
escape/NFC/NFD handling.

## Three root causes

1. **Number serialization** (6 cases): Python `json.dumps` uses
   repr-style output (`1e+21`, `-0.0`, integers preserved as written);
   RFC 8785 uses ECMAScript `Number::toString` and treats every number
   as a double (`9007199254740993` → `9007199254740992`).
2. **Overflow not refused** (2 cases): `1e400` exceeds double range;
   RFC 8785 refuses, Python emits `Infinity` — invalid JSON.
3. **Key ordering** (1 case): UTF-16 code unit vs Unicode code point.

## Resolution (v0.4.0)

Instead of reimplementing strict RFC 8785, the write side freezes every
record into a **JCS-safe subset** (`freeze_for_canon` in
`guard/registry.py`): floats are stringified, keys must be ASCII,
integers must satisfy |n| < 2^53, NaN/Infinity are refused. Inside this
subset Python's serializer and RFC 8785 agree byte for byte, so the
divergence surface for our registry records is zero.

Acceptance: `tools/check_jcs_safe.py` lints any registry file for
subset compliance; all evidence files in `repro/evidence/` pass.
Historical evidence files written before v0.4 keep their original
format (freeze discipline: cited artifacts never mutate) and still
verify under `tools/verify_registry.py`.
