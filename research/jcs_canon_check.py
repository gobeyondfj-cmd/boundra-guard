# -*- coding: utf-8 -*-
"""
research/jcs_canon_check.py — 用 alexar76 的 JCS 子集向量实测 Boundra canon()

背景（x402 #4457 线程）：alexar76 发布 22 例 RFC 8785 规范化向量
（Python/JS/Go 三实现一致），zambodotdev 一手复核通过。
Boundra 证据登记的 canon() 是 Python json.dumps(sort_keys,
ensure_ascii=False, separators=(",", ":"))——与 RFC 8785 是否一致，
决定我们的登记未来能否被 TS/Go 验证器复算。

用法：python3 research/jcs_canon_check.py
输出：research/jcs-canon-report-2026-11-28.md
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "prototype" / "boundra-guard"))

from guard.registry import canon  # noqa: E402

HERE = Path(__file__).resolve().parent
VECTORS = HERE / "jcs-subset-vectors.json"


def our_canon_from_text(input_text: str) -> str:
    """我们管线的真实路径：json.loads → canon()。"""
    return canon(json.loads(input_text))


def main():
    d = json.load(VECTORS.open())
    cases = d["cases"]
    rows = []
    match = diverge = refused_cases = 0
    for c in cases:
        cid = c["id"]
        exp = c["expected"]
        try:
            ours = our_canon_from_text(c["input"])
            ours_sha = hashlib.sha256(ours.encode()).hexdigest()
            err = None
        except Exception as e:  # noqa: BLE001
            ours, ours_sha, err = None, None, f"{type(e).__name__}: {e}"

        if "refused" in exp:
            refused_cases += 1
            # 向量期望拒绝；我们若照常产出，即为分歧（应拒未拒）
            status = "DIVERGE(应拒未拒)" if ours is not None else "MATCH(同拒)"
        else:
            want = exp["canonical"]
            want_sha = exp["sha256"]
            if ours == want and ours_sha == want_sha:
                status = "MATCH"
            else:
                status = "DIVERGE"
        if status == "MATCH" or status == "MATCH(同拒)":
            match += 1
        else:
            diverge += 1
        rows.append({
            "id": cid, "status": status,
            "note": c.get("note", "")[:80],
            "ours_preview": (ours or err or "")[:110],
            "want_preview": (exp.get("canonical") or f"REFUSED({exp.get('code','')})")[:110],
        })

    lines = [
        "# canon() × RFC 8785 向量实测报告",
        "",
        "**日期**：2026-11-28　**向量**：alexar76/mcp-tool-set-digest "
        "vectors/jcs-subset.json（22 例，Python/JS/Go 三实现一致，"
        "zambodotdev 复核）",
        f"**结果**：MATCH {match} / DIVERGE {diverge}（其中期望拒绝类 "
        f"{refused_cases} 例）",
        "",
        "| 用例 | 结果 | 说明 |",
        "|---|---|---|",
    ]
    for r in rows:
        lines.append(f"| {r['id']} | {r['status']} | {r['note']} |")
    lines += ["", "## 分歧详情", ""]
    for r in rows:
        if r["status"].startswith("DIVERGE"):
            lines.append(f"### {r['id']} — {r['status']}")
            lines.append(f"- 我们的输出: `{r['ours_preview']}`")
            lines.append(f"- RFC 8785 期望: `{r['want_preview']}`")
            lines.append("")
    out = HERE / "jcs-canon-report-2026-11-28.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"MATCH {match} / DIVERGE {diverge}（22 例）")
    print(f"报告: {out}")
    for r in rows:
        mark = "✔" if r["status"].startswith("MATCH") else "✗"
        print(f"  {mark} {r['id']}: {r['status']}")


if __name__ == "__main__":
    main()
