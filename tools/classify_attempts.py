# -*- coding: utf-8 -*-
"""
tools/classify_attempts.py — records-only 尝试分类器（证据侧验证）
==================================================================

对齐 x402 #4198 证据侧共识（zambodotdev 提出、igor-vii 在 argus-seal-0028
冻结的分类规则）：

  单元 = attempt：一行 = 一次提交尝试，元组
      (payer, purchase_id, intent_digest)
  必须钉在哈希覆盖的字节内（Boundra 证据登记天然满足：payload 全部
  进入 hash 链）；被拒绝的提交也必须携带在记录中。
  判定 = records-only classification：只凭登记文件（不读 SQLite、
  不读任何运营方数据库）对每个 purchase 分类：
      closed    恰好 1 次 RESERVED，其余尝试均为 REPLAY / CONFLICT
                —— 重复签名窗口对该购买关闭
      violation 同一 (payer, purchase_id) 出现 ≥2 次 RESERVED
                —— 窗口未关闭（双签可能）
      absent    记录缺失尝试元组字段 —— 诚实上报"无法分类"，
                绝不用数据库断言冒充记录证据

用法：
  python3 tools/classify_attempts.py <registry.jsonl> [--json]
退出码：0 = 无 violation 且至少一个 closed；1 = 存在 violation 或无数据；2 = 链验证失败
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from guard import verify_registry  # noqa: E402

TUPLE_FIELDS = ("payer", "purchase_id", "intent_digest")


def classify(path: str | Path) -> dict:
    # 第一步：链完整性 + Ed25519 验签（分类的前提是记录本身可信）
    chain = verify_registry(path)
    if not chain["ok"]:
        return {"ok": False, "stage": "chain", "errors": chain["errors"]}

    attempts: list[dict] = []
    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            p = rec.get("payload", {})
            if p.get("type") == "attempt":
                attempts.append(p)

    groups: dict[tuple[str, str], dict] = {}
    absent = 0
    absent_details: list[dict] = []
    for lineno, a in enumerate(attempts, 1):
        missing = [k for k in TUPLE_FIELDS if not a.get(k)]
        if missing:
            absent += 1
            # v0.4.3：非裁决带原因（对齐 #4510 / PR #4525 的
            # "first-class non-verdicts with reasons" 规则）——
            # 缺字段不是 0，也不是 fail，是一条可执行的诊断。
            absent_details.append({
                "attempt_index": lineno,
                "verdict": "absent",
                "reason": f"attempt 记录缺少元组字段 {missing}——"
                          "无法归入任何购买组，如实报告而非按 0 处理",
            })
            continue
        key = (a["payer"], a["purchase_id"])
        g = groups.setdefault(key, {"payer": a["payer"],
                                    "purchase_id": a["purchase_id"],
                                    "reserved": 0, "replay": 0,
                                    "conflict": 0, "owner_mismatch": 0,
                                    "settled": 0, "released": 0,
                                    "window_exceeded": 0})
        oc = a.get("outcome", "")
        if oc == "RESERVED":
            g["reserved"] += 1
        elif oc == "REPLAY":
            g["replay"] += 1
        elif oc == "CONFLICT":
            g["conflict"] += 1
        elif oc == "OWNER_MISMATCH":
            g["owner_mismatch"] += 1
        elif oc == "SETTLED":
            g["settled"] += 1
        elif oc == "RELEASED":
            g["released"] += 1
        elif oc == "WINDOW_EXCEEDED":
            g["window_exceeded"] += 1

    purchases = []
    violations = 0
    closed = 0
    for g in groups.values():
        if g["reserved"] == 1:
            verdict = "closed"
            closed += 1
        elif g["reserved"] > 1:
            verdict = "violation"
            violations += 1
        else:
            verdict = "absent"
        purchases.append({**g, "verdict": verdict})

    # v0.4.3：absent 组补原因（#4510 非裁决带原因）——纯拒绝组不是
    # "没有发生"，而是"记录里没有任何一次 RESERVED"，两者含义完全不同。
    for p in purchases:
        if p["verdict"] == "absent":
            seen = [k for k in ("replay", "conflict", "owner_mismatch",
                                "settled", "released", "window_exceeded") if p[k]]
            p["reason"] = (
                "记录中该 (payer, purchase_id) 组没有任何 RESERVED 尝试"
                f"（仅观察到 {', '.join(seen) or '无'}）——"
                "未发生签名授权；这不是 0 次购买的证明，而是记录内无签名事件")

    ok = violations == 0 and closed > 0
    return {
        "ok": ok,
        "stage": "classify",
        "chain_records": chain["records"],
        "attempt_records": len(attempts),
        "absent_records": absent,
        "absent_record_details": absent_details,
        "purchases": purchases,
        "summary": {
            "closed": closed,
            "violation": violations,
            "absent_groups": sum(1 for p in purchases if p["verdict"] == "absent"),
        },
    }


def main():
    ap = argparse.ArgumentParser(description="records-only 尝试分类（#4198 证据侧）")
    ap.add_argument("registry")
    ap.add_argument("--json", action="store_true", help="输出 JSON 而非人类可读表格")
    args = ap.parse_args()

    r = classify(args.registry)
    if args.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        if r["stage"] == "chain":
            print(f"✗ 证据链验证失败: {r['errors']}")
            sys.exit(2)
        print(f"证据链记录: {r['chain_records']}（验签通过）")
        print(f"尝试记录: {r['attempt_records']}（其中缺元组字段: {r['absent_records']}）")
        print(f"\n{'payer':<12} {'purchase_id':<20} {'RESERVED':>8} {'REPLAY':>7} "
              f"{'CONFLICT':>9} {'SETTLED':>8}  verdict")
        print("─" * 78)
        for p in r["purchases"]:
            print(f"{p['payer']:<12} {p['purchase_id'][:18]:<20} "
                  f"{p['reserved']:>8} {p['replay']:>7} {p['conflict']:>9} "
                  f"{p['settled']:>8}  {p['verdict']}")
            if p["verdict"] == "absent" and p.get("reason"):
                print(f"    └─ reason: {p['reason']}")
        for d in r.get("absent_record_details", []):
            print(f"    └─ 记录级 absent（第 {d['attempt_index']} 条尝试）: "
                  f"{d['reason']}")
        s = r["summary"]
        print(f"\n分类汇总: closed={s['closed']}  violation={s['violation']}  "
              f"absent={s['absent_groups']}")
        print("结论: " + ("✔ 仅凭登记文件即可判定：所有购买恰好一次签名授权，"
                        "重复窗口关闭" if r["ok"]
                        else "✗ 存在双签窗口或可分类购买数为 0"))
    sys.exit(0 if r.get("ok") else (2 if r["stage"] == "chain" else 1))


if __name__ == "__main__":
    main()
