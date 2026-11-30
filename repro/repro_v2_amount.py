# -*- coding: utf-8 -*-
"""
repro/repro_v2_amount.py — v2 挑战金额解析 fail-closed 复现
=============================================================

背景（x402 #3866 线程，2026-11-26，bshelby88 生产事故 + NSPG13 确认）：
  v2 挑战的金额在 accepts[].amount，顶层 maxAmountRequired 是 v1 字段。
  朴素解析在 v2 上读到 undefined 并**静默通过**——复现的正是
  "客户端无金额推理"这一类失败。NSPG13 的验收要求：
  缺失/畸形 v2 amount 必须在签名前拒绝，不得落入 undefined 比较；
  v1 fixture 单独保留。

场景（E–I）：
  E  v2 正常报价（accepts[0].amount = 5.00 USDC）→ ALLOW（不误伤）
  F  v2 超收报价（50.00，10 倍）→ P1 VETO
  G  v2 缺 amount 字段 → P0-parse VETO（不静默通过）
  H  v2 amount 非十进制（"0.05" 浮点串）→ P0-parse VETO
  I  v1 兼容（maxAmountRequired 路径仍工作）→ 超收 VETO / 正常 ALLOW

跑法：python3 repro/repro_v2_amount.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from guard import (
    DECIMALS,
    EvidenceRegistry,
    Guard,
    PolicyConfig,
    verify_registry,
)

USDC = lambda x: int(x * 10 ** DECIMALS)  # noqa: E731
HERE = Path(__file__).resolve().parent
REG_PATH = HERE / "evidence" / "repro-v2-amount.registry.jsonl"

POLICY = PolicyConfig(
    policy_id="boundra-repro-v2",
    expected_amount=USDC(5.00),
    expected_tolerance_bps=50,
    expected_bindings={"pay_to": "merchant.example", "asset": "USDC",
                       "network": "base"},
)


def hr(t):
    print(f"\n{'═' * 66}\n{t}\n{'═' * 66}")


def show(tag, d):
    print(f"裁决: {d.decision}  命中: {d.matched_rules}")
    for r in d.reasons:
        print(f"  · {r}")
    return d


def main():
    REG_PATH.parent.mkdir(parents=True, exist_ok=True)
    REG_PATH.unlink(missing_ok=True)
    reg = EvidenceRegistry(REG_PATH)
    reg.init()
    guard = Guard(POLICY)
    print(f"证据登记: {REG_PATH.name}（pk={reg.public_key_hex()[:16]}…）")

    hr("场景 E — v2 正常报价（5.00）→ 应 ALLOW")
    v2_ok = {
        "resource": "https://api.example.com/data",
        "accepts": [{"scheme": "exact", "network": "base",
                     "asset": "USDC", "payTo": "merchant.example",
                     "amount": str(USDC(5.00))}],
    }
    d = show("E", guard.evaluate_402(v2_ok, "repro-v2/E"))
    reg.record({"scenario": "E", **d.to_record()})
    assert d.decision == "ALLOW", f"场景 E 失败：{d.reasons}"
    print("✔ v2 正常路径不误伤")

    hr("场景 F — v2 超收报价（50.00，10 倍）→ P1 VETO")
    v2_attack = dict(v2_ok, accepts=[dict(v2_ok["accepts"][0],
                                          amount=str(USDC(50.00)))])
    d = show("F", guard.evaluate_402(v2_attack, "repro-v2/F"))
    reg.record({"scenario": "F", **d.to_record()})
    assert d.decision == "VETO" and "P1-expectedAmount" in d.matched_rules
    print("✔ v2 超收在签名前被拦，零链上痕迹")

    hr("场景 G — v2 缺 amount 字段 → P0-parse VETO（不得静默通过）")
    v2_missing = {"resource": "https://api.example.com/data",
                  "accepts": [{"scheme": "exact", "network": "base",
                               "asset": "USDC", "payTo": "merchant.example"}]}
    d = show("G", guard.evaluate_402(v2_missing, "repro-v2/G"))
    reg.record({"scenario": "G", **d.to_record()})
    assert d.decision == "VETO" and "P0-parse" in d.matched_rules
    print("✔ 缺金额 = 拒签，而非 undefined 比较放行（bshelby88 事故类）")

    hr("场景 H — v2 amount 非十进制（'0.05'）→ P0-parse VETO")
    v2_float = dict(v2_ok, accepts=[dict(v2_ok["accepts"][0], amount="0.05")])
    d = show("H", guard.evaluate_402(v2_float, "repro-v2/H"))
    reg.record({"scenario": "H", **d.to_record()})
    assert d.decision == "VETO" and "P0-parse" in d.matched_rules
    print("✔ 浮点串金额被拒（最小单位必须是十进制整数串）")

    hr("场景 I — v1 兼容：maxAmountRequired 路径不回归")
    v1_attack = {"maxAmountRequired": str(USDC(50.00)),
                 "payTo": "merchant.example", "asset": "USDC",
                 "network": "base", "nonce": "n-I1"}
    d = show("I-attack", guard.evaluate_402(v1_attack, "repro-v2/I1"))
    reg.record({"scenario": "I-attack", **d.to_record()})
    assert d.decision == "VETO" and "P1-expectedAmount" in d.matched_rules
    v1_ok = dict(v1_attack, maxAmountRequired=str(USDC(5.00)))
    d = show("I-ok", guard.evaluate_402(v1_ok, "repro-v2/I2"))
    reg.record({"scenario": "I-ok", **d.to_record()})
    assert d.decision == "ALLOW"
    print("✔ v1 路径行为不变")

    hr("离线验证证据登记")
    result = verify_registry(REG_PATH)
    print(f"记录数: {result['records']}（含 genesis）")
    print(f"链完整性 + Ed25519 验签: "
          f"{'✔ 全部通过' if result['ok'] else '✗ ' + str(result['errors'])}")
    assert result["ok"]
    print("\n复现结论：v2 金额缺失/畸形 fail-closed（P0-parse），"
          "超收 P1 拦截，v1 兼容不回归——bshelby88 事故类在本实现下不成立。")


if __name__ == "__main__":
    main()
