# -*- coding: utf-8 -*-
"""
tools/check_jcs_safe.py — JCS 安全子集检查器（v0.4）

背景：canon() 与 RFC 8785 的分歧面有三类（浮点序列化、溢出值、
非 ASCII 键排序）。v0.4 起写入侧用 freeze_for_canon 把载荷冻结进
安全子集；本工具是**验收侧**：扫描登记文件（或任意 JSONL），
逐行报告子集违规——第三方拿我们的文件去对接 RFC 8785 验证器
（#4510 / PR #4525 一致性收口的内容寻址前提）之前，我们先自查。

用法：
  python3 tools/check_jcs_safe.py <registry.jsonl> [...]

退出码：0 = 全部合规；1 = 存在违规。
旧版（v0.2/v0.3）证据文件会报浮点违规——那是 v0.4 存在的原因，
文件本身按冻结纪律永不修改。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

INT_SAFE_MAX = 2 ** 53


def _violations(obj, path: str, out: list[str]):
    if obj is None or isinstance(obj, (str, bool)):
        return
    if isinstance(obj, int):
        if abs(obj) >= INT_SAFE_MAX:
            out.append(f"{path}: 整数超出 2^53 精确范围（应字符串化）")
        return
    if isinstance(obj, float):
        out.append(f"{path}: 浮点字面值 {obj!r}（RFC 8785 序列化分歧面，"
                   "应字符串化）")
        return
    if isinstance(obj, list):
        for i, x in enumerate(obj):
            _violations(x, f"{path}[{i}]", out)
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not k.isascii():
                out.append(f"{path}.{k!r}: 非 ASCII 键（UTF-16 键序分歧面）")
            _violations(v, f"{path}.{k}", out)
        return
    out.append(f"{path}: 非 JSON 类型 {type(obj).__name__}")


def check_file(path: Path) -> list[str]:
    problems: list[str] = []
    with path.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            # 严格解析：拒绝 NaN/Infinity 这类 Python 宽容、RFC 8785 非法的字面量
            try:
                rec = json.loads(line, parse_constant=lambda c: (_ for _ in ()).throw(
                    ValueError(f"非法常量 {c}")))
            except (json.JSONDecodeError, ValueError) as e:
                problems.append(f"行 {lineno}: JSON 解析失败（{e}）")
                continue
            _violations(rec, f"行 {lineno}", problems)
    return problems


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    any_bad = False
    for name in argv[1:]:
        problems = check_file(Path(name))
        if problems:
            any_bad = True
            print(f"✗ {name}: {len(problems)} 处违规")
            for p in problems[:20]:
                print(f"    {p}")
            if len(problems) > 20:
                print(f"    … 其余 {len(problems) - 20} 处略")
        else:
            print(f"✓ {name}: JCS 安全子集合规（RFC 8785 复算无分歧面）")
    return 1 if any_bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
