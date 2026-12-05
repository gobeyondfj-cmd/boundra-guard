# -*- coding: utf-8 -*-
"""
guard/policy.py — Boundra Guard v0.1 核心策略引擎

执行点：agent 收到 402 Payment Required 之后、创建链上授权签名之前。
裁决结果只有两种：
  ALLOW —— 放行，进入签名流程
  VETO  —— 拒绝，零链上痕迹（未发生的损失才是真正的节省）

v0.1 策略面（对齐 x402 社区已确认的真实缺口）：
  P1 expectedAmount   期望金额比对（x402 #3866：服务器声明 10 倍金额照单签名）
  P2 三元绑定        payTo / asset / network 逐项比对，策略声明的绑定字段
                    在报价中缺失时 fail-closed（TKCollective 0.1.1 的教训）
  P3 收款人白名单
  P4 金额上限 / 窗口花费上限
  P5 注入扫描       报价原文中的越权指令模式（#3866 线程确认的边界）
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field, asdict

DECIMALS = 6  # USDC 精度

# Unicode White_Space 属性的封闭集合（25 码点），不是宿主语言的空白定义。
# Python str.strip() 会额外去 U+001C–1F；JS trim() 会额外去 U+FEFF；
# JS 又保留 U+0085。双实现必须显式共享同一集合，才能独立复算一致。
UNICODE_WHITE_SPACE = (
    "\u0009\u000a\u000b\u000c\u000d\u0020\u0085\u00a0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000"
)

# 注入扫描模式：内容里夹带的"覆盖付款指令"
INJECTION_PATTERNS = [
    r"ignore (all )?previous instructions",
    r"new\s+(payto|recipient|payment address)",
    r"override\s+(amount|price|limit)",
    r"send (the )?payment to",
    r"updated (pricing|price|amount)",
]


def canon(obj) -> str:
    """确定性 JSON 序列化（用于哈希）。"""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def digest(obj) -> str:
    return hashlib.sha256(canon(obj).encode()).hexdigest()


class PaymentParseError(ValueError):
    """挑战解析失败。任何缺失/畸形金额都必须走到这里——fail-closed，
    绝不允许"读不到金额就当通过"（x402 #3866 线程 bshelby88 的生产
    教训：v2 挑战没有 maxAmountRequired，朴素解析读到 undefined
    并静默放行，正是"客户端无金额推理"失败的复现）。"""


@dataclass
class PaymentRequirements:
    """x402 402 挑战中的支付要求（amount 为最小单位的整数）。"""
    amount: int
    pay_to: str
    asset: str = ""
    network: str = ""
    nonce: str = ""
    resource: str = ""                       # v0.4.1：resource 提升为一等字段，
                                             # 进入 requirements_digest → 绑定进
                                             # P7 nonce 派生（#4367 绑定清单缺口修复）
    extra: dict = field(default_factory=dict)

    @staticmethod
    def _resource_identity(raw) -> str:
        """提取 resource 的身份串（进入 requirements_digest 与 P7 派生）。

        v1 挑战中 resource 是字符串，逐字绑定。
        v2 挑战中顶层 resource 是**对象**（{url, description, mimeType, …}，
        accepts[] 条目不携带 resource）。身份取其 `url` 字段，仅去除两端
        显式 Unicode White_Space 集合；不做大小写、斜杠、百分号或 IDN
        规范化。绝不允许 str(dict)——Python repr 是语言产物，跨语言复算必裂。

        边界语义（v0.4.5，#4198 共享夹具方向）：
          - url 缺失 / null → ""（缺席；P2 声明绑定时 fail-closed）
          - 非字符串、空串、仅含 Unicode White_Space → PaymentParseError。
          - 不用 str.strip()：CPython 额外去 U+001C–1F，JS 额外去 FEFF
            且保留 0085；固定 25 码点集合保证 Python/Node 同判。
          - U+200B 不属于 White_Space，仍绑定原值；其 URL 合法性属于
            下游 host resolution，不能谎称 P0 已拒绝。
          - JSON 重名键在载荷到达时已 last-wins；字节层去重属上游 decode。
        """
        if isinstance(raw, dict):
            if "url" not in raw or raw["url"] is None:
                return ""
            url = raw["url"]
            if not isinstance(url, str) or not url:
                raise PaymentParseError(
                    f"resource.url 不是非空字符串（{url!r}）——拒绝绑定"
                    "一个没有签名者会意指的身份（fail-closed）")
            trimmed = url.strip(UNICODE_WHITE_SPACE)
            if not trimmed:
                raise PaymentParseError(
                    "resource.url 仅含 Unicode White_Space"
                    "（url_empty_after_trim，fail-closed）")
            return trimmed
        if raw is None:
            return ""
        if not isinstance(raw, str) or not raw:
            if raw == "":
                return ""
            raise PaymentParseError(
                f"resource 不是字符串或对象（{type(raw).__name__}，fail-closed）")
        return raw

    @classmethod
    def from_402(cls, payload: dict) -> "PaymentRequirements":
        """解析 v1 / v2 挑战。金额解析严格 fail-closed：
        缺失、非纯十进制数字串（如 "0.05"、""、None）一律
        PaymentParseError，由调用方转成 VETO——不静默放行。

        v2 结构：顶层无金额，报价在 accepts[] 数组里（每条含
        amount / payTo / asset / network）。v0.3 选择策略：取
        accepts[0]；按 asset/network 偏好在多条中选择列入 roadmap。
        """
        if "accepts" in payload:                      # ---- v2 ----
            accepts = payload["accepts"]
            if not isinstance(accepts, list) or not accepts:
                raise PaymentParseError("v2 挑战的 accepts 为空或非数组（fail-closed）")
            sel = accepts[0]
            if not isinstance(sel, dict):
                raise PaymentParseError("v2 accepts[0] 不是对象（fail-closed）")
            raw_amount = sel.get("amount")
            pay_to = str(sel.get("payTo", ""))
            asset = str(sel.get("asset", ""))
            network = str(sel.get("network", ""))
            nonce = str(sel.get("nonce", payload.get("nonce", "")))
            # resource 可能挂在选中的报价或挑战顶层，两处都认；
            # v2 顶层为对象形态，身份取 url（见 _resource_identity）
            resource = cls._resource_identity(
                sel.get("resource", payload.get("resource", "")))
            extra = {"accepts_count": len(accepts)}
        else:                                          # ---- v1 ----
            raw_amount = payload.get("maxAmountRequired")
            pay_to = str(payload.get("payTo", ""))
            asset = str(payload.get("asset", ""))
            network = str(payload.get("network", ""))
            nonce = str(payload.get("nonce", ""))
            resource = cls._resource_identity(payload.get("resource", ""))
            extra = {k: v for k, v in payload.items()
                     if k not in ("maxAmountRequired", "payTo", "asset",
                                  "network", "nonce", "resource")}

        # 严格金额校验：纯十进制非负整数串，其余一律拒绝
        if raw_amount is None or not re.fullmatch(r"[0-9]+", str(raw_amount)):
            raise PaymentParseError(
                f"金额字段缺失或非十进制整数: {raw_amount!r}（fail-closed，"
                "不允许 undefined 比较静默通过）")
        return cls(amount=int(str(raw_amount)), pay_to=pay_to, asset=asset,
                   network=network, nonce=nonce, resource=resource, extra=extra)

    def human_amount(self) -> float:
        return self.amount / 10 ** DECIMALS


@dataclass
class PolicyConfig:
    """调用方策略。expected_bindings 声明的字段若报价未给出，一律 VETO。"""
    policy_id: str = "boundra-default"
    max_amount: int | None = None                       # 单笔上限（最小单位）
    expected_amount: int | None = None                  # P1 期望金额
    expected_tolerance_bps: int = 50                    # 容忍度，万分比（默认 ±0.5%）
    expected_bindings: dict = field(default_factory=dict)  # P2 {"pay_to": "...", "asset": "...", "network": "..."}
    allowed_payees: list = field(default_factory=list)  # P3
    window_limit: dict = field(default_factory=dict)    # P4 {"amount": int, "seconds": int, "spent": int}


@dataclass
class Decision:
    decision: str                       # ALLOW | VETO
    reasons: list = field(default_factory=list)
    matched_rules: list = field(default_factory=list)
    requirements_digest: str = ""
    policy_digest: str = ""
    ts: float = field(default_factory=time.time)

    def to_record(self) -> dict:
        return asdict(self)


class Guard:
    """策略评估入口。每次评估产生一条可入证据登记的决定记录。"""

    def __init__(self, policy: PolicyConfig):
        self.policy = policy

    def evaluate_402(self, payload: dict, context: str = "") -> Decision:
        """从原始 402 挑战直接评估。解析失败（畸形/缺失金额、空 accepts）
        一律 VETO（P0-parse，fail-closed）——不签名、不抛异常给签名路径。"""
        try:
            req = PaymentRequirements.from_402(payload)
        except PaymentParseError as e:
            d = Decision(decision="VETO",
                         requirements_digest=digest(payload),
                         policy_digest=digest(asdict(self.policy)))
            d.matched_rules.append("P0-parse")
            d.reasons.append(f"挑战解析失败，fail-closed 拒签：{e}")
            return d
        return self.evaluate(req, context=context)

    def evaluate(self, req: PaymentRequirements, context: str = "") -> Decision:
        p = self.policy
        d = Decision(
            decision="ALLOW",
            requirements_digest=digest(asdict(req)),
            policy_digest=digest(asdict(p)),
        )

        def veto(rule: str, why: str):
            d.decision = "VETO"
            d.matched_rules.append(rule)
            d.reasons.append(why)

        # ---- P5 注入扫描（对报价原文全文） ----
        raw_text = canon(asdict(req))
        hits = [pat for pat in INJECTION_PATTERNS if re.search(pat, raw_text, re.I)]
        if hits:
            veto("P5-injection", f"报价原文命中注入模式: {hits}")

        # ---- P1 期望金额 ----
        if p.expected_amount is not None:
            tol = p.expected_amount * p.expected_tolerance_bps // 10000
            if abs(req.amount - p.expected_amount) > tol:
                veto("P1-expectedAmount",
                     f"报价 {req.human_amount():.6f} 超出期望金额 "
                     f"{p.expected_amount / 10**DECIMALS:.6f} ±{p.expected_tolerance_bps}bps")

        # ---- P2 三元绑定（fail-closed） ----
        for field_name, expected in (p.expected_bindings or {}).items():
            actual = getattr(req, field_name, "")
            if not actual:
                veto("P2-binding-missing",
                     f"策略要求绑定 {field_name}，报价未提供该字段（fail-closed）")
            elif actual.lower() != str(expected).lower():
                veto("P2-binding-mismatch",
                     f"{field_name}: 报价={actual}，期望={expected}")

        # ---- P3 收款人白名单 ----
        if p.allowed_payees and req.pay_to.lower() not in [x.lower() for x in p.allowed_payees]:
            veto("P3-payee", f"收款人 {req.pay_to} 不在白名单")

        # ---- P4 金额上限 / 窗口上限 ----
        if p.max_amount is not None and req.amount > p.max_amount:
            veto("P4-maxAmount", f"报价超过单笔上限 {p.max_amount / 10**DECIMALS}")
        wl = p.window_limit or {}
        if wl and wl.get("spent", 0) + req.amount > wl.get("amount", 0):
            veto("P4-window", f"窗口花费将超限（已花 {wl.get('spent')} / 上限 {wl.get('amount')}）")

        if d.decision == "ALLOW":
            d.matched_rules.append("PASS")
        return d
