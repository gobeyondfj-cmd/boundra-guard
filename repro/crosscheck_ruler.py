# -*- coding: utf-8 -*-
"""
repro/crosscheck_ruler.py — Boundra Guard × Reciprocal Ruler 夹具互验（R6）
=========================================================================

来源：hwcho310 在 x402 #4198 公布的 v0.2.0 golden fixture set
（2026-12-01，issuecomment-7310506396）。夹具分两层：

  R1–R5  结算后对账语义（SETTLED_OK / COMPENSATED / PENDING_RECONCILIATION /
         OVERPAID，credit_delta）——**超出 Boundra Gate 的职责层**。
         我们的层切分与 hwcho310 自己在回复中划的一致：
         pre-sign 门控（我们）vs post-settlement 经济对账（Ruler）。
         本脚本如实声明不映射，而非假装对齐。
  R6     幂等重放 + 意图冲突——正落在 P6 职责层，逐条映射验证。

映射表（R6 期望 → Boundra 语义）：
  want_http 200 / want_created=true   → reserve 返回 RESERVED（may_sign）
  want_created=false + same ledger    → REPLAY 并带回原 tx_ref
                                        （return-the-original，不产生第二个效果）
  want_http 409 INTENT_MISMATCH       → CONFLICT（同键不同意图，签名前 VETO）

证据：全程写入 hash 链 + Ed25519 登记（临时目录，不触碰已发布冻结证据）。
跑完自动离线验签。
"""
from __future__ import annotations

import hashlib
import shutil
import tempfile
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from guard import (EvidenceRegistry, IdempotencyGate, intent_digest,
                   verify_registry)


def _digest(amount_krw: int) -> str:
    """R6 的 expected/actual 金额作为报价条款替身生成意图摘要。"""
    req = hashlib.sha256(f"amount_krw:{amount_krw}".encode()).hexdigest()
    return intent_digest(req, "reciprocal-ruler-v0.2.0-fixture", "ALLOW")


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="boundra-crosscheck-"))
    try:
        reg = EvidenceRegistry(tmp / "crosscheck.registry.jsonl")
        reg.init()
        gate = IdempotencyGate(tmp / "reservations.sqlite", registry=reg)

        account, key = "caller-A", "idem_fix_01"
        rows = []

        # ---- R6 step 1：创建（want 200, created=true） ----
        r1 = gate.reserve(account, key, _digest(5000))
        rows.append(("R6.1 create",
                     "want_http=200, want_created=true",
                     f"outcome={r1.outcome}, may_sign={r1.may_sign()}",
                     r1.may_sign()))
        s1 = gate.settle(account, key, tx_ref="ledger:reciprocal-ruler/idem_fix_01")
        assert s1.state == "SETTLED"

        # ---- R6 step 2：重放（want 200, created=false, same ledger_hash） ----
        r2 = gate.reserve(account, key, _digest(5000))
        rows.append(("R6.2 replay",
                     "want_created=false, want_same_ledger_hash=true",
                     f"outcome={r2.outcome}, tx_ref={r2.tx_ref}",
                     r2.outcome == "REPLAY"
                     and r2.tx_ref == "ledger:reciprocal-ruler/idem_fix_01"))

        # ---- R6 step 3：同键不同意图（want 409 INTENT_MISMATCH） ----
        r3 = gate.reserve(account, key, _digest(50000))
        rows.append(("R6.3 conflict",
                     "want_http=409, want_error=INTENT_MISMATCH",
                     f"outcome={r3.outcome}（等价语义，命名不同）",
                     r3.outcome == "CONFLICT"))

        print("Boundra Guard × Reciprocal Ruler v0.2.0 夹具互验（R6）\n")
        all_pass = True
        for name, want, got, ok in rows:
            mark = "✔" if ok else "✘"
            print(f"{mark} {name}\n   期望: {want}\n   实测: {got}")
            all_pass &= ok

        # ---- R1–R5 诚实声明 ----
        print("\nR1–R5（SETTLED_OK / COMPENSATED / PENDING_RECONCILIATION /"
              " OVERPAID + credit_delta）不映射：")
        print("  这些是结算后对账层语义，Boundra Gate 的职责止于签名前。")
        print("  层切分与 hwcho310 在 #4198 回复中划的一致——声明而非假装对齐。")

        v = verify_registry(tmp / "crosscheck.registry.jsonl")
        print(f"\n证据链离线验签: {'✔ 通过' if v['ok'] else '✘ 失败'}"
              f"（{v['records']} 条记录，公钥 {v['public_key'][:16]}…）")

        print("\n互验结论:", "✔ R6 三条全部按映射通过" if all_pass
              else "✘ 存在未通过项")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
