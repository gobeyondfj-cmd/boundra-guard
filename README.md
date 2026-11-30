# Boundra Guard v0.4.0

Agent 支付签名前的策略引擎 + 可验证证据登记。
定位详见仓库根目录《Boundra 创业纲领》。

## 它解决什么

Agent 收到 402 支付挑战后、创建链上授权（EIP-3009）签名**之前**，
Boundra Guard 执行策略评估。**VETO 即零链上痕迹**——未发生的损失才是真正的节省。

v0.1 策略面，每一条都对应 x402 生态已确认的真实事件：

| 规则 | 防什么 | 证据 |
|---|---|---|
| P0 解析层 fail-closed（v0.3.1） | v2 挑战金额缺失/畸形被静默放行 | bshelby88 生产事故（#3866，11-26） |
| P1 expectedAmount | 服务器声明 10 倍金额照单签名 | x402 #3866（实测超收） |
| P2 三元绑定 fail-closed | payTo/asset/network 任一项缺失或不符即拒绝 | @tanilo/x402-guard 0.1.1→0.2.0 教训 |
| P3 收款人白名单 | 改收款方 | #3866 注入向量 |
| P4 金额/窗口上限 | 花费失控 | #3866 线程确认的花费上限是唯一防线 |
| P5 注入扫描 | 报价内容夹带越权指令 | #3866 复现中的注入劫持 |
| P6 幂等控制（v0.2） | 相同报价并发双签 / 重复支付 | x402 #4198（三例矩阵验收） |
| P7 确定性 nonce 派生（v0.3） | 状态丢失后门控失忆导致的双结 | paidfor 0.8.0 思路 + purchase_id 修正（#4367 线程） |

## P7 确定性 nonce 派生（v0.3，三层纵深的底层）

`derive_nonce(payer, purchase_id, intent_digest) → bytes32`：
同一购买永远派生同一 EIP-3009 nonce，链上 AuthorizationUsed 使
第二个相同签名无法结算——门控决定"要不要签"，派生保证"签了也
无法双结"，登记保证"事后可复算"。与 paidfor 方案的差异：派生输入
纳入 purchase_id，deliberate 第二次购买（A10b）不受误伤。

```python
from guard import derive_nonce
nonce = derive_nonce(account, purchase_id, dig)   # 无状态，可独立复算
```

## P6 幂等控制（v0.2，对齐 #4198 四步方案）

#4198 已确认：报价指纹描述的是**条款**，不是**购买身份**——只有调用方
提供的 purchase_id 能区分"重复提交"与"deliberate 重复购买"。

- 调用方生成随机 purchase_id；签名前对 `(account, purchase_id)` 做
  **原子预留**并绑定 `intent_digest`（报价摘要 + 策略摘要 + 裁决）。
- 存储用 SQLite（`PRIMARY KEY` + 单条 `INSERT`），跨进程原子，
  共享 owner（多进程网关）无需外部锁服务。
- 语义：`RESERVED`（唯一可签名）/ `REPLAY`（幂等命中，不重签；
  命中已结算预留时**带回原交易引用**——重复方拿到原始结果 reconcile，
  而非裸拒绝后的盲重试，"A DENY is a retry trap"）/
  `CONFLICT`（同键不同意图，VETO）/ `OWNER_MISMATCH`（非 owner 不可变更）。
- 生命周期：`RESERVED → SETTLED / RELEASED`，settle 后重试命中即
  reconcile-before-retry，重复支付窗口关闭。
- 原子窗口预算（v0.2.1）：`reserve(..., amount=…, window={"seconds", "amount"})`
  把窗口判定与预留写在同一 BEGIN IMMEDIATE 事务——检查与承诺原子化，
  并发下不被打穿（对照 x402 #3866 run 0031/S6：非原子窗口 7/8 并行失守）。

```python
from guard import Guard, IdempotencyGate, PaymentRequirements, PolicyConfig
from guard import intent_digest, new_purchase_id

guard = Guard(policy)
gate = IdempotencyGate("reservations.sqlite", registry=reg)   # 共享 owner 存储 + 证据登记

d = guard.evaluate(req)
if d.decision == "ALLOW":
    r = gate.reserve(account, new_purchase_id(),
                     intent_digest(d.requirements_digest,
                                   d.policy_digest, d.decision))
    if r.may_sign(): ...        # 只有新建预留的这一次调用进入签名流程
```

```bash
# 三例对照矩阵（同购买共享 owner / 同键不同 owner / 同报价两次购买）
# + 意图调换攻击 + 32 线程并发冲击 + owner-only 边界，跑完自动离线验证
python3 repro/repro_4198.py
```

## 证据侧闭环（v0.2.1，对齐 #4198 records-only 分类规则）

挂载 registry 后，幂等门把每次尝试的 `(payer, purchase_id, intent_digest)`
元组钉入 hash 链（含被拒绝的 REPLAY / CONFLICT / OWNER_MISMATCH）。
第三方**只凭登记文件**（不读 SQLite、不信运营方数据库）即可完成分类：

```bash
python3 tools/classify_attempts.py <registry.jsonl>
# closed=恰好一次签名授权；violation=双签窗口；absent=记录不足，诚实上报
```

## 证据登记（差异化护城河）

每次裁决写入 append-only 登记：hash 链 + Ed25519 签名。
任何人拿到文件即可离线验证链完整性与签发方身份，**无需信任 Boundra 的数据库**
（对齐 x402 #4198 确认的缺口：绑定不能只存在于运营方数据库）。

**v0.4 证据层加固**：写入前所有字段冻结为 JCS 安全子集
（浮点字符串化、纯 ASCII 键、整数 |n| < 2^53），canon 与 RFC 8785
的分歧面归零——第三方用 TS/Go 验证器复算不会分裂
（对齐 #4510 / PR #4525 一致性收口的内容寻址前提；
分歧实测见 `research/jcs-canon-report-2026-11-28.md`）。

**冻结纪律**：一旦证据文件被对外引用（如发布到 x402 线程或提交
conformance），该文件永不修改；新运行产出新文件。引用时必须给
`digest_value` + `digest_scope`（文件字节 sha256 与链尖哈希分开命名，
这是 #4510 首日实战演练的教训）。

```bash
python3 tools/check_jcs_safe.py <registry.jsonl>
# 退出码 0 = JCS 安全子集合规（RFC 8785 复算无分歧面）
```

```bash
python3 tools/verify_registry.py <registry.jsonl>
# 退出码 0 = 通过；篡改任一字节都会报验签失败 + 断链
```

## 快速开始

```bash
# 复现 x402 #3866 超收场景（4 个对照场景 + 自动离线验证）
python3 repro/repro_3866.py
```

```python
from guard import Guard, PaymentRequirements, PolicyConfig

policy = PolicyConfig(
    expected_amount=5_000_000,                # 5.00 USDC
    expected_tolerance_bps=50,                # ±0.5%
    expected_bindings={"pay_to": "merchant.example",
                      "asset": "USDC", "network": "base"},
)
guard = Guard(policy)
req = PaymentRequirements.from_402(402_payload)
decision = guard.evaluate(req)                # ALLOW | VETO
```

## 目录

```
guard/
  policy.py       策略引擎（P1–P5）
  idempotency.py  P6 幂等控制（v0.2；v0.2.1 证据挂载 + 原子窗口）
  nonce.py        P7 确定性 nonce 派生（v0.3）+ MockChain 验证具
  registry.py     证据登记 + 离线验证（线程安全追加）
repro/
  repro_3866.py  #3866 超收复现（场景 A–D）
  repro_4198.py  #4198 幂等矩阵 + 并发/越权/重放/窗口竞态/状态丢失（例 1–9）
tools/
  verify_registry.py    独立验证工具（链 + 签名）
  classify_attempts.py  records-only 尝试分类器（v0.2.1）
  check_jcs_safe.py     JCS 安全子集检查器（v0.4，RFC 8785 对齐验收）
```

## 已知限制（v0.4）

- ~~canon 与 RFC 8785 存在 8/22 分歧~~ **v0.4 已修复**：写入侧冻结为
  JCS 安全子集，分歧面归零（旧证据文件不改动，新文件全部合规）。

- 签名留痕用 registry 私钥，非调用方私钥；调用方签名绑定在 roadmap（对齐 #4198 四步方案第 4 步的完整形态）。
- 中间件适配层（@x402/fetch / axios 钩子）待开发，当前为独立评估接口 + 幂等门组合调用。
- 预留存储当前为 SQLite 文件；分布式 owner（多实例网关）需换 Postgres 等共享存储，接口不变。

## License

MIT（计划）——核心开源抢采用率，企业版（策略编排台 / 审计报表 / SLA）商业化。
