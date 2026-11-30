# -*- coding: utf-8 -*-
"""
tools/verify_registry.py — Boundra 证据登记离线验证工具

用法：
  python3 tools/verify_registry.py <registry.jsonl>

退出码：0 = 链完整且验签通过；1 = 存在断链/篡改/坏签。
无需 Boundra 的任何密钥或服务，拿到文件即可验证。
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from guard import verify_registry


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    path = Path(sys.argv[1])
    if not path.exists():
        print(f"✗ 文件不存在: {path}")
        return 2
    r = verify_registry(path)
    print(f"文件: {path.name}")
    print(f"记录数: {r['records']}")
    if r["ok"]:
        print(f"✔ 链完整，{r['records']} 条记录全部通过 Ed25519 验签")
        print(f"登记公钥: {r['public_key']}")
        return 0
    print("✗ 验证失败:")
    for e in r["errors"]:
        print(f"  - {e}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
