# -*- coding: utf-8 -*-
"""Boundra Guard — agent 支付签名前的策略引擎 + 可验证证据登记。

v0.1    P1–P5 策略面（expectedAmount / 三元绑定 / 白名单 / 上限 / 注入扫描）
v0.2    P6 幂等控制：(account, purchase_id) 预签名原子预留（对齐 x402 #4198）
v0.2.1  幂等门可挂载证据登记（尝试元组钉入 hash 链）+ records-only 分类器；
        窗口预算原子化（判定与预留同一事务，对照 #3866 run 0031/S6）
v0.3    P7 确定性 nonce 派生：让"第二个相同签名"在链上无法结算
        （吸收 paidfor 0.8.0 思路，纳入 purchase_id 修正 A10b 误伤）
v0.3.1  P0 解析层 fail-closed：v2 挑战 accepts[] 解析，缺失/畸形金额
        一律签名前拒绝（#3866 线程 bshelby88 生产事故类）
v0.3.2  REPLAY return-the-original：重复方命中已结算预留时带回原交易
        引用（"A DENY is a retry trap"，#4198 线程 11-27 共识）
v0.4.0  证据层加固：登记字段写入前冻结为 JCS 安全子集（浮点字符串化、
        ASCII 键、|int| < 2^53），canon() 与 RFC 8785 分歧面归零——
        第三方 TS/Go 验证器复算不再可能分裂；对齐 #4510/PR #4525
        一致性收口的内容寻址前提。旧证据文件不改动（冻结纪律）。
v0.4.1  resource 提升为 PaymentRequirements 一等字段并进入
        requirements_digest——同价不同资源的报价不再派生相同 nonce
        （补齐 #4367 绑定清单的唯一缺口，对照文档：
        strategy/P7-派生字段对照-4367绑定清单-2026-11-29.md §4）。
v0.4.2  resource 身份提取修正（minia2auk 12-02 在 #4198 的实测报告）：
        v2 顶层 resource 是对象而非字符串，str(dict) 是 Python repr
        （插入序、单引号），跨语言复算必裂——现取 resource.url 逐字
        字符串作为身份，键序无关、展示字段（description/iconUrl/tags）
        不入摘要；规范化若有也只能发生在签名前，绑定层不隐式规范化。
v0.4.3  classify_attempts 非裁决带原因（对齐 #4510 / PR #4525
        "first-class non-verdicts with reasons"）：absent 组输出具体
        观察构成，缺元组字段的记录逐条给出诊断；补 WINDOW_EXCEEDED
        计数（此前纯窗口拒绝组的构成不可见）。
v0.4.4  resource.url 边界语义（minia2auk 12-03 钉出）：url 缺失/null
        为缺席，存在但非非空字符串（""/42/false/…）fail-closed 拒签
        （贯通 P0-parse → VETO）；重名键诚实限制入注释——载荷到达时
        已解析（last-wins），字节层去重属上游职责。
"""

from .idempotency import (
    IdempotencyGate,
    ReservationResult,
    intent_digest,
    new_purchase_id,
)
from .nonce import MockChain, derive_nonce
from .policy import (
    DECIMALS,
    Decision,
    Guard,
    PaymentParseError,
    PaymentRequirements,
    PolicyConfig,
)
from .registry import (
    CanonSafetyError,
    EvidenceRegistry,
    freeze_for_canon,
    verify_registry,
)

__version__ = "0.4.4"
__all__ = [
    "DECIMALS",
    "Decision",
    "Guard",
    "PaymentParseError",
    "PaymentRequirements",
    "PolicyConfig",
    "CanonSafetyError",
    "EvidenceRegistry",
    "freeze_for_canon",
    "verify_registry",
    "IdempotencyGate",
    "ReservationResult",
    "intent_digest",
    "new_purchase_id",
    "derive_nonce",
    "MockChain",
    "__version__",
]
