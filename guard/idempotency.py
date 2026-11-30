# -*- coding: utf-8 -*-
"""
guard/idempotency.py — Boundra Guard v0.2 · P6 幂等控制
=========================================================

对齐 x402 #4198 线程确立的方向（igor-vii 归纳的四步方案）：
  1. 调用方生成随机 purchase_id（购买身份，而非报价指纹）
  2. 签名前在共享 owner 处对 (account, purchase_id) 做**原子预留**，
     绑定 intent_digest（报价原文 + 策略决策的哈希）
  3. 重放 / 冲突语义：
       - 同键同意图  → REPLAY（幂等重试，不再产生第二次签名）
       - 同键不同意图 → CONFLICT（VETO，零链上痕迹）
  4. 仅 owner 可结算 / 释放（owner-only signing 边界）

为什么报价指纹不够（#4198 已确认）：
  报价指纹描述的是**条款**（terms），不是**购买身份**（purchase identity）。
  相同报价的并发请求可能是一次购买的重复提交（必须只签一次），
  也可能是两次 deliberate 购买（必须签两次）。只有调用方提供的
  purchase_id 能区分二者——这是 A10a/A10b 的验收边界。

存储：SQLite（标准库），UNIQUE(account, purchase_id) 约束 + 单条 INSERT
保证**跨进程原子性**——共享 owner 可以是多进程网关，不需要外部锁服务。

生命周期：
  RESERVED ──settle(tx_ref)──► SETTLED      （签名上链并结算后）
         └──release(reason)──► RELEASED     （签名前放弃 / 策略变更）

裁决语义（may_sign 仅对 RESERVED 为真）：
  RESERVED  新预留成功 → 放行进入签名流程（且全场只有一个线程/进程能拿到）
  REPLAY    同键同意图已存在 → 不产生新签名：
              state=SETTLED  → 已支付，重复窗口关闭（A10a）
              state=RESERVED → 在途，调用方应 reconcile 而非重签
              state=RELEASED → 已放弃；同键不得复用，须换新 purchase_id
  CONFLICT  同键不同意图 → VETO（报价被调换 / 意图漂移，零链上痕迹）
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path

RESERVED = "RESERVED"
SETTLED = "SETTLED"
RELEASED = "RELEASED"

OUT_RESERVED = "RESERVED"          # 新预留
OUT_REPLAY = "REPLAY"              # 同键同意图（幂等命中）
OUT_CONFLICT = "CONFLICT"          # 同键不同意图
OUT_OWNER_MISMATCH = "OWNER_MISMATCH"
OUT_WINDOW = "WINDOW_EXCEEDED"     # 窗口预算超限（原子判定，见 reserve 注释）

_SCHEMA = """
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
);
"""


def new_purchase_id() -> str:
    """调用方生成的随机购买身份（128 bit，URL 安全）。"""
    return secrets.token_urlsafe(16)


def intent_digest(requirements_digest: str, policy_digest: str,
                  decision: str) -> str:
    """意图摘要 = 报价摘要 + 策略摘要 + 裁决。报价原文任一字节变化都会改变它。"""
    import hashlib
    return hashlib.sha256(json.dumps(
        {"req": requirements_digest, "policy": policy_digest, "decision": decision},
        sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass
class ReservationResult:
    outcome: str                 # RESERVED | REPLAY | CONFLICT | OWNER_MISMATCH
    account: str = ""
    purchase_id: str = ""
    state: str = ""              # 现存预留的状态（REPLAY/CONFLICT 时）
    intent_digest: str = ""
    reason: str = ""
    tx_ref: str = ""             # REPLAY 命中已结算预留时带回原交易引用
                                 # （return-the-original：重复方拿到原始结果，
                                 #  而不是裸拒绝——"A DENY is a retry trap"，x402 #4198）
    ts: float = field(default_factory=time.time)

    def may_sign(self) -> bool:
        """唯一允许进入签名流程的情形：本次调用**新建**了预留。"""
        return self.outcome == OUT_RESERVED

    def to_record(self) -> dict:
        return asdict(self)


class IdempotencyGate:
    """(account, purchase_id) 预签名原子预留。

    store_path 指向 SQLite 文件；同一文件可被多进程共享，
    原子性由 PRIMARY KEY 约束 + 单条 INSERT 保证（共享 owner 语义）。

    可选 registry：挂载 EvidenceRegistry 后，每次 reserve/settle/release
    都会把**尝试元组** (payer, purchase_id, intent_digest) 连同裁决结果
    写入 hash 链记录——元组被固定在哈希覆盖的字节内（对齐 #4198 证据侧
    共识："the binding has to travel inside the record itself"），
    审计方仅凭登记文件即可做 records-only 分类（tools/classify_attempts.py），
    无需读取本 SQLite 数据库。
    """

    def __init__(self, store_path: str | Path, registry=None):
        self.path = Path(store_path)
        self.registry = registry   # EvidenceRegistry 或任何有 .record(dict) 的对象
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.executescript(_SCHEMA)
            cols = [r[1] for r in c.execute("PRAGMA table_info(reservations)")]
            if "amount" not in cols:   # 旧库迁移（v0.2 → v0.2.1）
                c.execute("ALTER TABLE reservations ADD COLUMN"
                          " amount INTEGER NOT NULL DEFAULT 0")

    def _emit(self, event: str, r: "ReservationResult"):
        """把尝试元组钉进证据登记（hash-bound）。registry 未挂载时静默跳过。"""
        if self.registry is None:
            return
        self.registry.record({
            "type": "attempt",
            "event": event,
            "payer": r.account,
            "purchase_id": r.purchase_id,
            "intent_digest": r.intent_digest,
            "outcome": r.outcome,
            "state": r.state,
            "tx_ref": r.tx_ref,
            "reason": r.reason,
            "ts": round(r.ts, 3),
        })

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    # ---- 核心原语：原子预留 ----
    def reserve(self, account: str, purchase_id: str,
                digest: str, note: str = "", amount: int = 0,
                window: dict | None = None) -> ReservationResult:
        """对 (account, purchase_id) 尝试原子预留并绑定 intent_digest。

        window（可选）= {"seconds": int, "amount": int}：账户级滑动窗口
        预算。判定与预留写在**同一事务**里（BEGIN IMMEDIATE 串行化所有
        写者），窗口内 RESERVED + SETTLED 的 amount 之和超限即
        WINDOW_EXCEEDED 且不产生预留——不存在"检查通过但写入前被插队"
        的竞态（x402 #3866 run 0031/S6 的教训：非原子窗口检查在并发下
        被 7/8 并行请求打穿）。RELEASED 释放预算，不计入窗口。
        """
        now = time.time()
        conn = self._conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM reservations WHERE account=? AND purchase_id=?",
                (account, purchase_id)).fetchone()
            if row is not None:
                if row["intent_digest"] == digest:
                    settled_note = (f"；原交易 {row['tx_ref']} 已结算，"
                                    "直接 reconcile 原始结果，不要重试"
                                    if row["state"] == SETTLED and row["tx_ref"]
                                    else "")
                    r = ReservationResult(
                        outcome=OUT_REPLAY, account=account,
                        purchase_id=purchase_id, state=row["state"],
                        intent_digest=digest,
                        tx_ref=row["tx_ref"] or "",
                        reason=f"同键同意图已存在（state={row['state']}）："
                               f"幂等命中，不再产生第二次签名{settled_note}")
                else:
                    r = ReservationResult(
                        outcome=OUT_CONFLICT, account=account,
                        purchase_id=purchase_id, state=row["state"],
                        intent_digest=digest,
                        reason="同 purchase_id 绑定了不同意图（报价被调换或意图漂移）"
                               "——VETO，零链上痕迹")
                conn.execute("COMMIT")
                self._emit("reserve", r)
                return r
            if window:
                cutoff = now - float(window["seconds"])
                spent = conn.execute(
                    "SELECT COALESCE(SUM(amount),0) FROM reservations"
                    " WHERE account=? AND state IN (?,?) AND created_at>=?",
                    (account, RESERVED, SETTLED, cutoff)).fetchone()[0]
                if spent + amount > int(window["amount"]):
                    conn.execute("COMMIT")   # 只读路径，无写入需回滚
                    r = ReservationResult(
                        outcome=OUT_WINDOW, account=account,
                        purchase_id=purchase_id, intent_digest=digest,
                        reason=f"窗口预算超限：{spent} + {amount} > "
                               f"{window['amount']}（{window['seconds']}s 滑动窗，"
                               "判定与预留同事务，并发安全）")
                    self._emit("reserve", r)
                    return r
            conn.execute(
                "INSERT INTO reservations"
                " (account, purchase_id, intent_digest, state, amount,"
                "  created_at, updated_at, note)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (account, purchase_id, digest, RESERVED, amount, now, now, note))
            conn.execute("COMMIT")
            r = ReservationResult(
                outcome=OUT_RESERVED, account=account,
                purchase_id=purchase_id, state=RESERVED,
                intent_digest=digest,
                reason="新预留成功，可进入签名流程（全场唯一）")
            self._emit("reserve", r)
            return r
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            conn.close()

    # ---- 生命周期（owner-only） ----
    def _transition(self, account: str, purchase_id: str,
                    from_states: tuple[str, ...], to_state: str,
                    tx_ref: str = "", note: str = "") -> ReservationResult:
        now = time.time()
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM reservations WHERE purchase_id=?",
                (purchase_id,)).fetchone()
            if row is None:
                r = ReservationResult(
                    outcome=OUT_CONFLICT, purchase_id=purchase_id,
                    reason="预留不存在")
                self._emit(to_state.lower(), r)
                return r
            if row["account"] != account:
                r = ReservationResult(
                    outcome=OUT_OWNER_MISMATCH, account=account,
                    purchase_id=purchase_id, state=row["state"],
                    intent_digest=row["intent_digest"],
                    reason=f"预留属于 owner {row['account']}，{account} 无权变更"
                           "（owner-only signing 边界）")
                self._emit(to_state.lower(), r)
                return r
            if row["state"] not in from_states:
                r = ReservationResult(
                    outcome=OUT_CONFLICT, account=account,
                    purchase_id=purchase_id, state=row["state"],
                    intent_digest=row["intent_digest"],
                    reason=f"非法状态迁移 {row['state']} → {to_state}")
                self._emit(to_state.lower(), r)
                return r
            c.execute(
                "UPDATE reservations SET state=?, updated_at=?, tx_ref=?, note=?"
                " WHERE account=? AND purchase_id=?",
                (to_state, now, tx_ref or row["tx_ref"], note or row["note"],
                 account, purchase_id))
            r = ReservationResult(
                outcome=to_state, account=account, purchase_id=purchase_id,
                state=to_state, intent_digest=row["intent_digest"],
                reason=f"{row['state']} → {to_state}")
            self._emit(to_state.lower(), r)
            return r

    def settle(self, account: str, purchase_id: str, tx_ref: str) -> ReservationResult:
        """签名上链并结算后调用。RESERVED → SETTLED。"""
        return self._transition(account, purchase_id, (RESERVED,), SETTLED,
                                tx_ref=tx_ref)

    def release(self, account: str, purchase_id: str, reason: str = "") -> ReservationResult:
        """签名前放弃（如策略变更、用户取消）。RESERVED → RELEASED。"""
        return self._transition(account, purchase_id, (RESERVED,), RELEASED,
                                note=reason)

    # ---- 只读查询（reconcile-before-retry） ----
    def get(self, account: str, purchase_id: str) -> dict | None:
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM reservations WHERE account=? AND purchase_id=?",
                (account, purchase_id)).fetchone()
            return dict(row) if row else None

    def stats(self) -> dict:
        with self._conn() as c:
            rows = c.execute(
                "SELECT state, COUNT(*) n FROM reservations GROUP BY state").fetchall()
            return {r["state"]: r["n"] for r in rows}
