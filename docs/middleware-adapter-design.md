# Boundra Guard × @x402/fetch 中间件适配层设计（草稿 v1）

**日期**：2026-11-25　**状态**：设计草稿，未实现
**依据**：x402 官方 `docs/advanced-concepts/lifecycle-hooks.mdx`（main 分支，
2026-11-25 读取）+ PR #4404（官方刚补的 policy-check 示例）

---

## 1. 官方钩子面（实测确认的接口）

> **⚠ 2026-11-26 勘误**（#3866 线程 minia2auk/NSPG13 源码核实，当前 main
> `9a4776af`）：`applySpendControls` 在 `onBeforePaymentCreation` **之前**
> 运行（x402Client.ts:545→552）。超过 spendControls 上限的报价在钩子
> 触发前就被过滤，且全部拒绝时抛出的是无差别错误文本。含义：
> - 我们钩子内的 P4 上限仍然有效且更丰富（窗口、幂等、留痕），但
>   "超 cap 报价"这一类的拦截记录会落在 spendControls 层而非钩子层；
> - 好消息：钩子 context 同时携带 `selectedRequirements` 与完整
>   `paymentRequired`（含全部 accepts 数组）——P1 期望金额比对可以
>   覆盖**所有**报价选项，不止被选中的那条；
> - 设计动作：适配层应同时配置 `spendControls`（作为第一道静态闸）
>   与钩子（动态策略），两层各司其职，不重复也不留空档。

客户端钩子（`x402Client`，传输无关）：

| 钩子 | 时机 | 干预方式 |
|---|---|---|
| `onBeforePaymentCreation` | 创建支付 payload **之前** | `return { abort: true, reason }` 取消；reason 以 `Payment creation aborted: <reason>` 透出 |
| `onAfterPaymentCreation` | payload 创建成功后 | 观察用 |
| `onPaymentCreationFailure` | 失败时 | `return { recovered: true, payload }` 提供回退 |
| `onPaymentResponse` | 付费请求完成后 | `return { recovered: true }` 让传输层用新 payload 重试 |

另有 `spendControls`（静态 USD 上限 / 资产白名单，官方定位：静态限额
优先用它，钩子留给动态/交互检查）。PR #4404 新增的官方示例正是
"在 `onBeforePaymentCreation` 里做确定性策略检查"——**官方文档刚把
我们的执行点合法化**，这是适配层落地的最佳时机。

三语签名（已核实）：
- TS：`client.onBeforePaymentCreation(async ({ selectedRequirements }) => …)`
- Python：`client.on_before_payment_creation(fn)`，返回 `AbortResult(reason=…)`
- Go：`client.OnBeforePaymentCreation(func(ctx) (*BeforePaymentCreationResult, error))`

## 2. Boundra 管线 → 钩子的映射

```
onBeforePaymentCreation(context):
    req   = PaymentRequirements.from_402(context.selectedRequirements)
    d     = guard.evaluate(req)                     # P1–P5 策略
    if d.decision == VETO:
        return abort(reason="boundra:" + 结构化原因码)     # 零链上痕迹
    dig   = intent_digest(d.requirements_digest, d.policy_digest, d.decision)
    pid   = purchase_id_source.resolve(context)     # 见 §3
    r     = gate.reserve(account, pid, dig,
                         amount=req.amount, window=policy.window)  # P6+原子窗口
    if not r.may_sign():
        return abort(reason="boundra:" + r.outcome) # REPLAY/CONFLICT/WINDOW_EXCEEDED
    context.state["boundra"] = {pid, dig}           # 传给后续钩子
    # P7 nonce 注入见 §4（钩子本身做不到，需要 scheme 层配合）

onPaymentResponse(context):
    if 成功: gate.settle(account, pid, tx_ref=…)
    else:    reconcile-before-retry（查预留状态；确认未结算才 release）

onPaymentCreationFailure(context):
    gate.release(account, pid, reason="creation_failure")
```

裁决 reason 统一前缀 `boundra:` + 机器可读码（如
`boundra:P1-expectedAmount:quoted=50.00,expected=5.00`），
与官方 reason 透传机制兼容。

## 3. purchase_id 来源策略（适配层唯一的新决策点）

钩子上下文没有天然的"购买身份"，按优先级：

1. **调用方显式提供**（推荐）：`fetch(url, { boundra: { purchaseId } })`
   ——对齐 #4198 方向，deliberate 重复购买由调用方区分（A10b 不误伤）；
2. **调用方提供意图键**：如购物车 ID / 任务 ID，适配层哈希为 purchase_id；
3. **兜底：按 (resource, intent_digest) 自动派生**——同报价同资源视为
   同一购买。注意：这会误伤 deliberate 重复购买（退化为 paidfor 式
   语义），必须在配置里显式开启并文档化警告，默认关闭。

## 4. P7 nonce 注入的诚实工程结论（重要）

`onBeforePaymentCreation` 发生在 payload 创建之前，**nonce 由 scheme
签名器在钩子之后生成**——单靠钩子无法指定 nonce。要落地 P7 需要：

- TS：注册自定义 scheme 包装器（`client.register` 包一层 EVM scheme，
  在签名前用 `derive_nonce` 替换随机 nonce）；
- Python：同理，包装 `x402EVMClient` 的签名路径；
- 降级方案：P7 默认关闭，适配层先交付 P1–P6（钩子里全能做完）；
  P7 作为可选增强随 scheme 包装器单独发布。

这个结论本身可回贴 #4198：钩子的执行点足够早做策略与预留，
但 nonce 控制在 scheme 层——这是接口边界的一手信息。

## 5. 交付形态

```
@boundra/guard (npm, L1 开源)
  ├─ createBoundraHook(policy, store)   → onBeforePaymentCreation 处理器
  ├─ boundraResponseHooks(…)            → settle/release 生命周期
  └─ wrapEvmSchemeWithDerivedNonce(…)   → P7（独立可选）
```

Python 侧即现有 `guard/` 包 + 薄适配（`boundra_hook(client, …)`）。
证据登记与 classify 工具两语共用同一 JSONL 格式。

## 6. 排期建议

| 步 | 内容 | 预估 |
|---|---|---|
| 1 | TS 包骨架 + P1–P6 钩子（对照官方 #4404 示例风格） | 1–2 天 |
| 2 | Python 适配 + 双语言复现脚本对齐 | 1 天 |
| 3 | P7 scheme 包装器（EVM） | 1–2 天，含真实 nonce 路径测试 |
| 4 | npm 发布 v0.3.x + 回贴 #4198/#3866（携带今日全部数据） | 0.5 天 |

**风险**：官方 spendControls 若扩展为体系化策略面（PR #3920 合并后
的演进方向），L1 的差异化就只剩幂等+证据——所以 npm 发布宜早不宜迟。
