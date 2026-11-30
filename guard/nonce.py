# -*- coding: utf-8 -*-
"""
guard/nonce.py — Boundra Guard v0.3 · P7 确定性 nonce 派生
==========================================================

思路源自 @paidfor/x402-safe-fetch 0.8.0（2026-11-24，x402 #4367 线程）：
从购买意图确定性派生 EIP-3009 nonce，使"第二个相同签名"在链上
根本无法结算（AuthorizationUsed）——不是拒绝第二次签名，而是让
第二次签名不存在意义。

本实现与 paidfor 方案的工程差异（修正 A10b 误伤）：
  paidfor 直接从"购买意图"派生——同一报价的两次 deliberate 购买
  会派生出同一 nonce，第二次合法购买被链上拒付。
  Boundra 把 purchase_id（购买身份，对齐 #4198 三例矩阵）纳入派生
  输入：同一 purchase 重试 → 同一 nonce（幂等）； deliberate
  第二次购买换 purchase_id → 新 nonce（不受误伤）。

三层纵深（见 strategy/幂等路线评估-2026-11-25.md）：
  P6 门控预留  决定"要不要签"（策略 + 购买身份 + 预算窗口）
  P7 nonce 派生 保证"签了也无法双结"（无状态，状态目录丢失不致命）
  证据登记      保证"事后任何人能复算"（hash 链 + Ed25519）
"""
from __future__ import annotations

import hashlib
import json


def derive_nonce(payer: str, purchase_id: str, intent_digest: str) -> str:
    """从 (payer, purchase_id, intent_digest) 确定性派生 EIP-3009 nonce。

    返回 "0x" + 32 字节 hex（EIP-3009 nonce 为 bytes32）。
    性质：
      - 确定性：同输入永远同一 nonce，无状态、可独立复算；
      - 隔离性：purchase_id 或报价任一字节变化 → 不同 nonce；
      - 无密钥：不依赖任何本地秘密，丢失状态目录不会派生出
        "第二个不同的签名"——重试同购买只得同一 nonce。

    派生输入已按 #4367 绑定清单（minia2auk / zambodotdev，2026-11-27）
    逐字段核对，见 strategy/P7-派生字段对照-4367绑定清单-2026-11-29.md：
      - chain id / token / payee / value 经 intent_digest 绑定（卖方公布）；
      - validBefore 刻意排除——现有客户端按墙钟计算（now+timeout），
        正是 zambodotdev 指出的不可重建字段；除非未来 scheme 钉死
        选择规则（如 validBefore=报价过期时刻），否则不入派生；
      - purchase_id 是购买身份而非本地状态：签名前已由 P6 预留并
        承诺进证据链，区别于计数器/墙钟/重试序号这类"每次签名才
        产生的本地读数"。
    """
    material = json.dumps(
        {"payer": payer, "purchase_id": purchase_id, "intent": intent_digest},
        sort_keys=True, separators=(",", ":")).encode()
    return "0x" + hashlib.sha256(material).hexdigest()


class MockChain:
    """mock 链：AuthorizationUsed 语义。真实 EIP-3009 中，同一
    authorizer 的同一 nonce 只能被使用一次，第二次 transferWithAuthorization
     revert。用于复现脚本中验证"双结窗口在链上也不存在"。"""

    def __init__(self):
        self._used: set[tuple[str, str]] = set()

    def settle(self, authorizer: str, nonce: str) -> bool:
        key = (authorizer.lower(), nonce.lower())
        if key in self._used:
            return False   # AuthorizationUsed：第二笔相同签名无法结算
        self._used.add(key)
        return True
