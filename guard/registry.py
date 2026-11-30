# -*- coding: utf-8 -*-
"""
guard/registry.py — Boundra 证据登记（hash 链 + Ed25519 签名，离线可验）

设计目标（对齐 x402 #4198 确认的缺口）：
  决策绑定不能只存在于运营方数据库——任何人拿到登记文件，
  无需信任 Boundra，即可验证：链未断、记录未被篡改、确由登记密钥签发。

结构：
  record 0  = genesis：登记公钥 + 创建时间
  record n  = {index, prev_hash, created_at, payload, sig}
    body       = sha256(canon({index, prev_hash, created_at, payload}))
    sig        = Ed25519(body)   ← 由登记私钥签署
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


# ---------------------------------------------------------------------------
# v0.4 登记字段规范化（JCS 安全子集）
#
# 背景：canon()（Python json.dumps）与 RFC 8785 在 22 例官方向量上
# 实测 14 MATCH / 8 DIVERGE（research/jcs-canon-report-2026-11-28.md），
# 分歧全部来自：①浮点序列化（repr vs ES Number::toString）、
# ②溢出值（1e400 → Python 产出非法 JSON Infinity）、
# ③非 ASCII 键的排序（UTF-16 单元 vs Unicode 码点）。
# x402 规范级一致性收口提案（#4510 / PR #4525）把内容寻址定义为
# "sha256 over JCS-canonicalized bytes"——第三方用 TS/Go 验证器复算
# 我们的记录时，上述任何一类分歧都会造成裁决分裂。
#
# v0.4 对策（登记字段全字符串化）：写入前把载荷递归冻结为
# JCS 安全子集——叶子只允许 str / bool / None / |int| < 2^53，
# 浮点一律转十进制字符串，键必须纯 ASCII。子集内 Python 与 RFC 8785
# 的序列化逐字节一致，分歧面归零。
#
# 兼容性：旧证据文件（v0.2/v0.3 格式，含浮点 created_at/ts）不改动
# （冻结纪律：已发布文件永不修改）；verify_registry 对两种格式都成立——
# 它从解析后的 JSON 重算 canon，Python 往返是确定性的。
# ---------------------------------------------------------------------------

_INT_SAFE_MAX = 2 ** 53   # RFC 8785 / ECMAScript 精确整数上限


class CanonSafetyError(ValueError):
    """载荷含 JCS 安全子集之外的值（非 ASCII 键等），fail-closed。"""


def freeze_for_canon(obj):
    """递归把对象冻结为 JCS 安全子集（见模块注释）。

    str / bool / None 原样；int 保留（|int| < 2^53，超限转字符串）；
    float 转十进制字符串；dict 键必须纯 ASCII。其余类型一律拒绝。
    """
    if obj is None or isinstance(obj, (str, bool)):
        return obj
    if isinstance(obj, int):
        return obj if abs(obj) < _INT_SAFE_MAX else str(obj)
    if isinstance(obj, float):
        if obj != obj or obj in (float("inf"), float("-inf")):
            raise CanonSafetyError(f"非法浮点值（NaN/Infinity）: {obj!r}")
        return repr(obj)
    if isinstance(obj, (list, tuple)):
        return [freeze_for_canon(x) for x in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if not isinstance(k, str) or not k.isascii():
                raise CanonSafetyError(f"非 ASCII 键（RFC 8785 排序分歧面）: {k!r}")
            out_v = freeze_for_canon(v)
            out[k] = out_v
        return out
    raise CanonSafetyError(f"不支持的对象类型: {type(obj).__name__}（fail-closed）")


class EvidenceRegistry:
    def __init__(self, path: str | Path, private_key: Ed25519PrivateKey | None = None):
        self.path = Path(path)
        self.sk = private_key or Ed25519PrivateKey.generate()
        self.pk_bytes = self.sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        # 进程内线程安全：并发尝试（如 32 线程冲击同一幂等键）同时
        # 记录决策时，保证 hash 链不重复序号、不断链。
        # 注意：跨进程追加仍需外部串行化（单写入者原则）。
        self._lock = threading.Lock()

    # ---- 写入 ----
    def _append(self, payload: dict) -> dict:
        with self._lock:
            prev_hash, index = self._chain_tip()
            rec = {
                "index": index,
                "prev_hash": prev_hash,
                "created_at": repr(round(time.time(), 3)),  # v0.4：浮点字符串化
                "payload": freeze_for_canon(payload),       # v0.4：JCS 安全子集
            }
            body = hashlib.sha256(canon(rec).encode()).digest()
            rec["sig"] = self.sk.sign(body).hex()
            with self.path.open("a", encoding="utf-8") as f:
                f.write(canon(rec) + "\n")
            return rec

    def init(self) -> dict:
        """创建登记文件（genesis）。已存在则报错，避免意外分叉。"""
        if self.path.exists():
            raise RuntimeError(f"registry 已存在: {self.path}")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        return self._append({
            "type": "genesis",
            "algorithm": "ed25519+sha256-chain",
            "canon": "jcs-safe-subset-v1",   # v0.4 格式标记：载荷已冻结为 JCS 安全子集
            "public_key": self.pk_bytes.hex(),
        })

    def record(self, decision: dict) -> dict:
        if not self.path.exists():
            self.init()
        # 自带 type 的载荷（如幂等门的 attempt 记录）按原样入链，
        # 不再套 decision 信封，保证 records-only 工具能按 type 检索。
        payload = decision if "type" in decision else {"type": "decision",
                                                       "decision": decision}
        return self._append(payload)

    def _chain_tip(self) -> tuple[str, int]:
        if not self.path.exists():
            return "0" * 64, 0
        last = None
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        if last is None:
            return "0" * 64, 0
        rec = json.loads(last)
        return hashlib.sha256(canon({k: rec[k] for k in ("index", "prev_hash", "created_at", "payload")}).encode()).hexdigest(), rec["index"] + 1

    def public_key_hex(self) -> str:
        return self.pk_bytes.hex()


# ---- 离线验证（无需私钥，无需信任 Boundra） ----
def verify_registry(path: str | Path) -> dict:
    """返回 {ok, records, errors[]}。任何断链/篡改/坏签都会报出。"""
    path = Path(path)
    errors: list[str] = []
    prev_hash, expect_index, pk = "0" * 64, 0, None
    count = 0
    with path.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                errors.append(f"行 {lineno}: JSON 损坏: {e}")
                continue
            body = hashlib.sha256(canon({k: rec[k] for k in ("index", "prev_hash", "created_at", "payload")}).encode()).digest()
            if rec.get("prev_hash") != prev_hash:
                errors.append(f"行 {lineno}: 断链（prev_hash 不匹配）")
            if rec.get("index") != expect_index:
                errors.append(f"行 {lineno}: 序号跳跃，期望 {expect_index}")
            if pk is None:
                if rec.get("payload", {}).get("type") != "genesis":
                    errors.append(f"行 {lineno}: 首条记录不是 genesis")
                pk = bytes.fromhex(rec["payload"]["public_key"])
            else:
                try:
                    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
                    Ed25519PublicKey.from_public_bytes(pk).verify(bytes.fromhex(rec["sig"]), body)
                except Exception:
                    errors.append(f"行 {lineno}: Ed25519 验签失败（记录被篡改或非登记方签发）")
            prev_hash = hashlib.sha256(canon({k: rec[k] for k in ("index", "prev_hash", "created_at", "payload")}).encode()).hexdigest()
            expect_index += 1
            count += 1
    return {"ok": not errors, "records": count, "errors": errors,
            "public_key": pk.hex() if pk else None}
