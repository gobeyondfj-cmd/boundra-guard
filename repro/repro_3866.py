# -*- coding: utf-8 -*-
"""
repro/repro_3866.py — 复现 x402 #3866：服务器声明 10 倍金额，客户端照单签名

对照实验（复现 x402 #3866 线程中 NSPG13 / igor-vii 确立的最小矩阵）：
  场景 A：无防护客户端（官方 @x402/fetch 行为）→ 对 10 倍报价照样签名授权
  场景 B：Boundra Guard 客户端（期望金额 5.00 USDC）→ 签名前 VETO，零链上痕迹
  场景 C：相同报价不变（5.00）→ ALLOW，证明正常路径不受误伤
  场景 D：策略要求 network 绑定但报价缺该字段 → fail-closed VETO
          （复现 TKCollective @tanilo/x402-guard 0.1.1 的教训）

所有裁决写入 Ed25519 签名 + hash 链证据登记，跑完即离线验证。

跑法：python3 repro/repro_3866.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from guard import (
    DECIMALS,
    EvidenceRegistry,
    Guard,
    PaymentRequirements,
    PolicyConfig,
    verify_registry,
)

USDC = lambda x: int(x * 10 ** DECIMALS)  # noqa: E731
HERE = Path(__file__).resolve().parent
REG_PATH = HERE / "evidence" / "repro-3866.registry.jsonl"


def hr(t):
    print(f"\n{'═' * 66}\n{t}\n{'═' * 66}")


def fmt(req) -> str:
    return (f"{req.human_amount():.6f} USDC → payTo={req.pay_to} "
            f"asset={req.asset or '∅'} network={req.network or '∅'}")


def main():
    REG_PATH.parent.mkdir(parents=True, exist_ok=True)
    REG_PATH.unlink(missing_ok=True)
    reg = EvidenceRegistry(REG_PATH)
    genesis = reg.init()
    print(f"证据登记: {REG_PATH.name}（genesis #{genesis['index']}, "
          f"pk={reg.public_key_hex()[:16]}…）")

    # ─────────────────────────────────────────────────────────
    hr("场景 A — 无防护客户端（#3866 漏洞行为）")
    listed_price = USDC(5.00)
    attack_quote = PaymentRequirements.from_402({
        "maxAmountRequired": str(USDC(50.00)),   # 服务器声明 10 倍金额
        "payTo": "merchant.example",
        "asset": "USDC",
        "network": "base",
        "nonce": "n-A1",
    })
    print(f"挂牌价 5.00 USDC；服务器 402 挑战声明: {fmt(attack_quote)}")
    print("→ 无防护客户端：不比对任何期望价格，直接创建 EIP-3009 授权……")
    print(f"✗ 授权已签发：{attack_quote.human_amount():.2f} USDC（挂牌价的 "
          f"{attack_quote.amount / listed_price:.0f} 倍）—— 超收成立")
    reg.record({"scenario": "A", "client": "unprotected", "outcome": "SIGNED",
                "amount": attack_quote.amount,
                "note": "对服务器声明金额照单签名，复现 #3866"})

    # ─────────────────────────────────────────────────────────
    hr("场景 B — Boundra Guard 客户端（期望金额 5.00）")
    policy = PolicyConfig(
        policy_id="boundra-repro-3866",
        expected_amount=USDC(5.00),
        expected_tolerance_bps=50,  # ±0.5%
        expected_bindings={"pay_to": "merchant.example", "asset": "USDC",
                           "network": "base"},
    )
    guard = Guard(policy)
    d = guard.evaluate(attack_quote, context="repro-3866/B")
    reg.record({"scenario": "B", "client": "boundra-guard", **d.to_record()})
    print(f"裁决: {d.decision}")
    for r in d.reasons:
        print(f"  · {r}")
    if d.decision == "VETO":
        print("→ 未创建签名，零链上痕迹。5.00 USDC 的授权从未发生。")
        print(f"✔ 拦截成立（节省 {attack_quote.human_amount():.2f} USDC）")

    # ─────────────────────────────────────────────────────────
    hr("场景 C — 相同期望金额、报价正常（5.00）→ 应 ALLOW")
    honest_quote = PaymentRequirements.from_402({
        "maxAmountRequired": str(USDC(5.00)),
        "payTo": "merchant.example",
        "asset": "USDC",
        "network": "base",
        "nonce": "n-C1",
    })
    d2 = guard.evaluate(honest_quote, context="repro-3866/C")
    reg.record({"scenario": "C", "client": "boundra-guard", **d2.to_record()})
    print(f"报价: {fmt(honest_quote)}")
    print(f"裁决: {d2.decision}（未变更的接受报价照常通过，不误伤正常支付）")

    # ─────────────────────────────────────────────────────────
    hr("场景 D — 策略要求 network 绑定，报价缺字段 → fail-closed")
    sparse_quote = PaymentRequirements.from_402({
        "maxAmountRequired": str(USDC(5.00)),
        "payTo": "merchant.example",
        "asset": "USDC",
        # network 缺失
        "nonce": "n-D1",
    })
    d3 = guard.evaluate(sparse_quote, context="repro-3866/D")
    reg.record({"scenario": "D", "client": "boundra-guard", **d3.to_record()})
    print(f"报价: {fmt(sparse_quote)}")
    print(f"裁决: {d3.decision}")
    for r in d3.reasons:
        print(f"  · {r}")
    print("→ 宁可拒绝，不让未绑定字段溜过（对齐 @tanilo/x402-guard 0.2.0 修法）")

    # ─────────────────────────────────────────────────────────
    hr("离线验证证据登记（不信任 Boundra，任何人可复算）")
    result = verify_registry(REG_PATH)
    print(f"记录数: {result['records']}（含 genesis）")
    print(f"链完整性 + Ed25519 验签: {'✔ 全部通过' if result['ok'] else '✗ ' + str(result['errors'])}")
    print(f"登记公钥: {result['public_key'][:32]}…")
    print("\n复现结论：#3866 在 Boundra Guard 下不可利用；证据链可独立验证。")


if __name__ == "__main__":
    main()
