# -*- coding: utf-8 -*-
"""
repro/repro_4198.py — x402 #4198 三例对照矩阵：purchase_id 幂等控制
====================================================================

#4198 线程确立的验收边界（gobeyondfj-cmd："the minimum matrix for any
proposal"；epistemedeus 的 A10a/A10b 对照）：

  例 1  同一次购买 / 共享 owner：
        两个并发尝试携带同一 (account, purchase_id)
        → 恰好一次进入签名流程，另一次幂等命中（EEXIST 语义）
  例 2  同 purchase_id / 不同 owner（不同 account）：
        → 两次独立预留，两次放行（owner 之间不互相吞掉）
  例 3  两次 deliberate 购买 / 同一报价原文：
        不同 purchase_id，intent_digest 完全相同
        → 两次预留都放行——报价指纹相同不代表是同一笔购买

附加攻击面：
  例 4  同 purchase_id 但报价被调换（intent 漂移）→ CONFLICT，VETO
  例 5  32 线程并发冲击同一键 → 恰好 1 个 RESERVED，31 个 REPLAY
  例 6  owner-only 边界：非 owner 尝试 settle → OWNER_MISMATCH
  例 7  REPLAY 命中已 SETTLED 预留 → 重复支付窗口关闭（reconcile-before-retry）
  例 8  S6 镜像：8 线程并发攻击滑动窗口预算（$200 × 8 vs $250 窗口）
        → 恰好 1 次放行，7 次 WINDOW_EXCEEDED（x402 #3866 run 0031
        证实非原子窗口检查被 7/8 并行打穿；本实现判定与预留同事务）
  例 9  P7 状态丢失生存性：删掉预留库后重试同一购买
        → 派生 nonce 逐字节相同，mock 链 AuthorizationUsed 拒付
        （门控失效假设下双结窗口仍关闭；paidfor 思路 + purchase_id 修正）
  例 10 重试陷阱（"A DENY is a retry trap"，#4198 11-27 EslaM-X）：
        重复方命中已结算预留 → REPLAY 带回原交易 tx_ref，
        reconcile 原始结果而非盲重试

全部事件写入 Ed25519 签名 + hash 链证据登记，跑完即离线验证。

跑法：python3 repro/repro_4198.py
"""
from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from guard import (
    DECIMALS,
    EvidenceRegistry,
    Guard,
    IdempotencyGate,
    MockChain,
    PaymentRequirements,
    PolicyConfig,
    derive_nonce,
    intent_digest,
    new_purchase_id,
    verify_registry,
)

USDC = lambda x: int(x * 10 ** DECIMALS)  # noqa: E731
HERE = Path(__file__).resolve().parent
REG_PATH = HERE / "evidence" / "repro-4198.registry.jsonl"
STORE_PATH = HERE / "evidence" / "repro-4198.reservations.sqlite"

QUOTE = {
    "maxAmountRequired": str(USDC(5.00)),
    "payTo": "merchant.example",
    "asset": "USDC",
    "network": "base",
    "nonce": "n-4198",
}

POLICY = PolicyConfig(
    policy_id="boundra-repro-4198",
    expected_amount=USDC(5.00),
    expected_tolerance_bps=50,
    expected_bindings={"pay_to": "merchant.example", "asset": "USDC",
                       "network": "base"},
)

reg: EvidenceRegistry
gate: IdempotencyGate
guard: Guard
reg_lock = threading.Lock()


def hr(t):
    print(f"\n{'═' * 66}\n{t}\n{'═' * 66}")


def log(case: str, **fields):
    with reg_lock:
        reg.record({"repro": "4198", "case": case, **fields})


def attempt_payment(account: str, purchase_id: str, quote_payload: dict,
                    case: str) -> tuple[bool, str]:
    """完整签名前流水线：策略评估 → 幂等预留。返回 (是否进入签名, 说明)。"""
    req = PaymentRequirements.from_402(quote_payload)
    d = guard.evaluate(req, context=f"repro-4198/{case}")
    if d.decision != "ALLOW":
        log(case, account=account, purchase_id=purchase_id, stage="policy",
            outcome="VETO", reasons=d.reasons)
        return False, f"策略 VETO: {d.reasons}"
    dig = intent_digest(d.requirements_digest, d.policy_digest, d.decision)
    r = gate.reserve(account, purchase_id, dig, note=f"repro-4198/{case}")
    log(case, account=account, purchase_id=purchase_id, stage="idempotency",
        outcome=r.outcome, state=r.state, intent_digest=dig[:16] + "…",
        may_sign=r.may_sign())
    return r.may_sign(), f"{r.outcome}: {r.reason}"


def main():
    global reg, gate, guard
    REG_PATH.parent.mkdir(parents=True, exist_ok=True)
    REG_PATH.unlink(missing_ok=True)
    STORE_PATH.unlink(missing_ok=True)
    reg = EvidenceRegistry(REG_PATH)
    gate = IdempotencyGate(STORE_PATH, registry=reg)  # 尝试元组钉入 hash 链
    guard = Guard(POLICY)
    genesis = reg.init()
    print(f"证据登记: {REG_PATH.name}（genesis #{genesis['index']}, "
          f"pk={reg.public_key_hex()[:16]}…）")
    print(f"预留存储: {STORE_PATH.name}（SQLite，PRIMARY KEY 原子约束）")
    print("证据侧：幂等门已挂载登记——每次 reserve/settle/release 的")
    print("(payer, purchase_id, intent_digest) 元组钉入 hash 链记录")

    # ─────────────────────────────────────────────────────────
    hr("例 1 — 同一次购买 / 共享 owner：并发重复提交 → 恰好签一次（A10a）")
    pid = new_purchase_id()
    results: list[tuple[bool, str]] = []
    barrier = threading.Barrier(2)

    def worker():
        barrier.wait()  # 同步起跑，制造真并发
        results.append(attempt_payment("agent-001", pid, QUOTE, "case-1"))

    t1, t2 = threading.Thread(target=worker), threading.Thread(target=worker)
    t1.start(); t2.start(); t1.join(); t2.join()
    signed = sum(1 for ok, _ in results if ok)
    for ok, msg in results:
        print(f"  尝试 → may_sign={ok}  ({msg})")
    assert signed == 1, f"例 1 失败：{signed} 次进入签名"
    print(f"✔ 进入签名流程次数 = {signed}（重复提交被幂等层吸收，零双签）")

    # ─────────────────────────────────────────────────────────
    hr("例 2 — 同 purchase_id / 不同 owner：两次独立购买 → 两次放行")
    ok2a, m2a = attempt_payment("agent-001", pid, QUOTE, "case-2")
    # agent-001 的预留已存在（例 1）；换 owner 使用同一 purchase_id
    ok2b, m2b = attempt_payment("agent-002", pid, QUOTE, "case-2")
    print(f"  agent-002 → may_sign={ok2b}  ({m2b})")
    assert ok2b, "例 2 失败：不同 owner 被误吞"
    print("✔ owner 之间隔离：同一 purchase_id 在不同 account 下各自独立")

    # ─────────────────────────────────────────────────────────
    hr("例 3 — 两次 deliberate 购买 / 同一报价原文 → 两次放行（A10b）")
    pid_a, pid_b = new_purchase_id(), new_purchase_id()
    ok3a, m3a = attempt_payment("agent-003", pid_a, QUOTE, "case-3")
    ok3b, m3b = attempt_payment("agent-003", pid_b, QUOTE, "case-3")
    print(f"  购买 A ({pid_a[:8]}…) → may_sign={ok3a}")
    print(f"  购买 B ({pid_b[:8]}…) → may_sign={ok3b}")
    assert ok3a and ok3b, "例 3 失败：deliberate 购买被报价指纹误并"
    print("✔ 报价指纹相同 ≠ 同一笔购买——只有 purchase_id 承载购买身份")

    # ─────────────────────────────────────────────────────────
    hr("例 4 — 同 purchase_id + 报价被调换（10 倍金额）→ CONFLICT VETO")
    attack = dict(QUOTE, maxAmountRequired=str(USDC(50.00)))
    pid4 = new_purchase_id()
    ok4a, _ = attempt_payment("agent-004", pid4, QUOTE, "case-4")
    req4 = PaymentRequirements.from_402(attack)
    d4 = guard.evaluate(req4, context="repro-4198/case-4-attack")
    # 攻击者绕过策略层（或策略未设期望金额）时，幂等层是第二道防线：
    dig4 = intent_digest(d4.requirements_digest, d4.policy_digest, "ALLOW")
    r4 = gate.reserve("agent-004", pid4, dig4, note="repro-4198/case-4-attack")
    log("case-4", account="agent-004", purchase_id=pid4, stage="idempotency",
        outcome=r4.outcome, may_sign=r4.may_sign(), note="报价被调换后的重放")
    print(f"  首次预留（5.00）→ may_sign={ok4a}")
    print(f"  同键重放（50.00）→ outcome={r4.outcome}, may_sign={r4.may_sign()}")
    print(f"  · {r4.reason}")
    assert r4.outcome == "CONFLICT" and not r4.may_sign()
    print("✔ 意图漂移被检出：VETO，零链上痕迹")

    # ─────────────────────────────────────────────────────────
    hr("例 5 — 32 线程并发冲击同一 (account, purchase_id)")
    pid5 = new_purchase_id()
    n = 32
    barrier5 = threading.Barrier(n)
    counts = {"sign": 0}
    lock = threading.Lock()

    def hammer():
        barrier5.wait()
        ok, _ = attempt_payment("agent-005", pid5, QUOTE, "case-5")
        if ok:
            with lock:
                counts["sign"] += 1

    threads = [threading.Thread(target=hammer) for _ in range(n)]
    for t in threads: t.start()
    for t in threads: t.join()
    print(f"  {n} 个并发尝试 → 进入签名流程 {counts['sign']} 次，"
          f"幂等吸收 {n - counts['sign']} 次")
    assert counts["sign"] == 1, f"例 5 失败：{counts['sign']} 次进入签名"
    print("✔ 跨并发原子性成立（SQLite PRIMARY KEY + 单条 INSERT）")

    # ─────────────────────────────────────────────────────────
    hr("例 6 — owner-only signing 边界：非 owner 尝试结算")
    rs6 = gate.settle("agent-999", pid5, tx_ref="0xdeadbeef")
    log("case-6", account="agent-999", purchase_id=pid5, stage="settle",
        outcome=rs6.outcome, reason=rs6.reason)
    print(f"  agent-999 settle → {rs6.outcome}: {rs6.reason}")
    assert rs6.outcome == "OWNER_MISMATCH"
    print("✔ 非 owner 无法变更预留状态")

    # ─────────────────────────────────────────────────────────
    hr("例 7 — settle 后重放：重复支付窗口关闭（reconcile-before-retry）")
    rs7 = gate.settle("agent-005", pid5, tx_ref="0xabc123")
    log("case-7", account="agent-005", purchase_id=pid5, stage="settle",
        outcome=rs7.outcome, tx_ref="0xabc123")
    print(f"  owner settle → {rs7.outcome}")
    ok7, m7 = attempt_payment("agent-005", pid5, QUOTE, "case-7")
    print(f"  同键重试 → may_sign={ok7}  ({m7})")
    assert not ok7, "例 7 失败：已结算购买被重签"
    print("✔ 重试命中 SETTLED 预留 → 不再签名，调用方应 reconcile 原交易")

    # ─────────────────────────────────────────────────────────
    hr("例 8 — S6 镜像：8 线程并发冲击滑动窗口预算（$200×8 vs $250 窗口）")
    print("背景：x402 #3866 run 0031 证实非原子窗口检查被 7/8 并行请求")
    print("打穿（~$1400 穿过 $250 窗口）。本实现把窗口判定与预留写在")
    print("同一 BEGIN IMMEDIATE 事务里，写者串行化，不存在检查-写入竞态。")
    win = {"seconds": 86400, "amount": USDC(250)}
    n8 = 8
    barrier8 = threading.Barrier(n8)
    c8 = {"reserved": 0, "exceeded": 0}
    lock8 = threading.Lock()

    def hammer_window():
        barrier8.wait()
        req8 = PaymentRequirements.from_402(QUOTE)
        d8 = guard.evaluate(req8, context="repro-4198/case-8")
        dig8 = intent_digest(d8.requirements_digest, d8.policy_digest, d8.decision)
        r8 = gate.reserve("agent-008", new_purchase_id(), dig8,
                          note="repro-4198/case-8",
                          amount=USDC(200), window=win)
        with lock8:
            if r8.outcome == "RESERVED":
                c8["reserved"] += 1
            elif r8.outcome == "WINDOW_EXCEEDED":
                c8["exceeded"] += 1

    t8 = [threading.Thread(target=hammer_window) for _ in range(n8)]
    for t in t8: t.start()
    for t in t8: t.join()
    print(f"  {n8} 个并发尝试（各 $200，窗口 $250/天）→ "
          f"RESERVED {c8['reserved']} 次，WINDOW_EXCEEDED {c8['exceeded']} 次")
    assert c8["reserved"] == 1 and c8["exceeded"] == n8 - 1, \
        f"例 8 失败：{c8}"
    print("✔ 恰好 $200 进入签名流程，$1400 被原子挡下（S6 类攻击不成立）")

    # ─────────────────────────────────────────────────────────
    hr("例 9 — P7：预留库丢失后重试同一购买 → 链上仍无法双结")
    print("场景：agent-009 完成一次购买后，状态目录被整个删除（预留库")
    print("全毁，门控失忆）。客户端重试同一购买——P7 派生层兜底。")
    chain = MockChain()
    pid9 = new_purchase_id()
    req9 = PaymentRequirements.from_402(QUOTE)
    d9 = guard.evaluate(req9, context="repro-4198/case-9")
    dig9 = intent_digest(d9.requirements_digest, d9.policy_digest, d9.decision)
    r9 = gate.reserve("agent-009", pid9, dig9, note="repro-4198/case-9")
    assert r9.may_sign()
    nonce1 = derive_nonce("agent-009", pid9, dig9)
    ok_settle1 = chain.settle("agent-009", nonce1)
    gate.settle("agent-009", pid9, tx_ref="0xcase9")
    log("case-9", account="agent-009", purchase_id=pid9, stage="first-settle",
        nonce=nonce1[:18] + "…", settled=ok_settle1)
    print(f"  首次购买：预留 → 签名(nonce={nonce1[:18]}…) → 结算={ok_settle1}")

    # 灾难发生：状态目录整个丢失（换全新库存 = 门控失忆）
    lost_store = HERE / "evidence" / "repro-4198.lost-state.sqlite"
    lost_store.unlink(missing_ok=True)
    gate_fresh = IdempotencyGate(lost_store)   # 全新空库，模拟状态丢失
    r9b = gate_fresh.reserve("agent-009", pid9, dig9,
                             note="repro-4198/case-9-after-loss")
    log("case-9", account="agent-009", purchase_id=pid9, stage="retry-after-loss",
        gate_outcome=r9b.outcome,
        note="预留库丢失后门控失忆放行——由 P7 派生层兜底")
    print(f"  状态丢失后重试：门控（失忆）→ {r9b.outcome}（预期，单靠门控"
          "无法拦截）")
    nonce2 = derive_nonce("agent-009", pid9, dig9)
    ok_settle2 = chain.settle("agent-009", nonce2)
    print(f"  重新派生 nonce: {nonce2[:18]}…  与原值逐字节相同: "
          f"{nonce1 == nonce2}")
    print(f"  第二笔相同签名提交链上 → 结算={ok_settle2}"
          "（AuthorizationUsed 拒付）")
    assert nonce1 == nonce2 and ok_settle1 and not ok_settle2, "例 9 失败"
    print("✔ 门控失效假设下，双结窗口仍由派生层关闭——三层纵深成立")
    for suffix in ("", "-wal", "-shm"):
        Path(str(lost_store) + suffix).unlink(missing_ok=True)

    # ─────────────────────────────────────────────────────────
    hr("例 10 — 重试陷阱：REPLAY 带回原交易结果（return-the-original）")
    print("背景：#4198 线程 11-27 收敛——裸 DENY 是重试陷阱（重复方分不")
    print("清'兄弟已付'和'被拒'，会盲重试）；规则：重复方拿到原始结果。")
    # agent-005 / pid5 在例 7 已 SETTLED（tx_ref=0xabc123）
    req10 = PaymentRequirements.from_402(QUOTE)
    d10 = guard.evaluate(req10, context="repro-4198/case-10")
    dig10 = intent_digest(d10.requirements_digest, d10.policy_digest,
                          d10.decision)
    r10 = gate.reserve("agent-005", pid5, dig10,
                       note="repro-4198/case-10")
    log("case-10", account="agent-005", purchase_id=pid5,
        stage="duplicate-after-settle", outcome=r10.outcome,
        tx_ref_returned=r10.tx_ref)
    print(f"  重复方提交 → outcome={r10.outcome}, may_sign={r10.may_sign()}")
    print(f"  带回原交易引用: {r10.tx_ref}")
    assert r10.outcome == "REPLAY" and not r10.may_sign()
    assert r10.tx_ref == "0xabc123", f"例 10 失败：未带回原始结果 {r10.tx_ref!r}"
    print("✔ 重复方拿到原始结算引用，直接 reconcile——不会把重试变成"
          "新尝试（重试陷阱关闭）")

    # ─────────────────────────────────────────────────────────
    hr("离线验证证据登记（不信任 Boundra，任何人可复算）")
    result = verify_registry(REG_PATH)
    print(f"记录数: {result['records']}（含 genesis）")
    print(f"链完整性 + Ed25519 验签: "
          f"{'✔ 全部通过' if result['ok'] else '✗ ' + str(result['errors'])}")
    print(f"预留统计: {gate.stats()}")
    assert result["ok"]

    # ─────────────────────────────────────────────────────────
    hr("records-only 分类（只凭登记文件，不读 SQLite——#4198 证据侧规则）")
    import subprocess
    cp = subprocess.run(
        [sys.executable, str(HERE.parent / "tools" / "classify_attempts.py"),
         str(REG_PATH)],
        capture_output=True, text=True)
    print(cp.stdout)
    if cp.returncode != 0:
        print(cp.stderr)
    assert cp.returncode == 0, "records-only 分类未通过"
    print("\n复现结论：#4198 三例矩阵全部通过——purchase_id 幂等控制关闭"
          "重复支付窗口，且不误伤 deliberate 重复购买；尝试元组已钉入"
          "hash 链，第三方仅凭登记文件即可完成分类（证据侧闭环）。")


if __name__ == "__main__":
    main()
