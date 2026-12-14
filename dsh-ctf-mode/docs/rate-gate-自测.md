# rate-gate.mjs 自测报告（假响应闭环，**不发任何网络请求**）

- 生成时间：2026-10-18T01:55:06.403Z
- node：v24.20.0（win32/x64）
- 工具版本：rate-gate v1
- 临时目录：`C:\LMSTemp\rategate-selftest-8yxQWU`
- 全部状态文件都在临时目录里，测试结束删掉；**不会碰**真实的 `%TEMP%\dsh-ctf-rategate.json`

## 1 间隔被强制（同进程）

设置 `minIntervalMs=200`，连续 5 次 `wait()` + `note(200,"ok")`，量每次 `wait()` 实际睡了多少：

```js
const gate = makeGate({ kind:'submit', minIntervalMs:200, maxPerRun:40, stateFile:'C:\LMSTemp\rategate-selftest-8yxQWU\t1.json' });
for (let i = 0; i < 5; i++) { const r = await gate.wait(); /* 这里才是真发请求 */ gate.note(200, "ok"); }
```

| 第 n 次 | wait() 返回的 waited | 调用→可发请求 | 醒晚补偿 | 距上次真正可发 |
|---|---|---|---|---|
| 1 | 0ms | 18ms | 0ms | —（首次） |
| 2 | 163ms | 187ms | 21ms | 221ms |
| 3 | 161ms | 195ms | 17ms | 217ms |
| 4 | 162ms | 184ms | 5ms | 205ms |
| 5 | 168ms | 183ms | 2ms | 202ms |

- 第 1 次 `waited` = 0ms（空闲时不该等）⇒ ✅
- 相邻两次「真正可发」的间隔 = 221 / 217 / 205 / 202ms（下限 200ms，判据 ≥195ms）⇒ ✅
- 首尾跨度 845ms ≈ 4 个间隔 = 800ms ⇒ ✅

> `调用→可发请求` 比 `waited` 大是 Windows 上取锁/读写状态文件的 IO 开销。
> `醒晚补偿` 是定时器/GC 抖动导致睡过头时，把 `lastAt` 推到**真实放行时刻**的量 ——
> 没有这一步，10ms 的迟到会从下一次的间隔里被扣掉（那就是真的放出了 189ms 的间隔）。
> 判据看的是「距上次真正可发」，那才是平台实际看到的请求间隔。

→ PASS · 间隔被强制 · 5 次请求全部按 ≥195ms 排开（实测 221/217/205/202ms）

## 2 跨进程生效（今天真正的坑：多个脚本各自 sleep）

**同时**起 3 个独立 node 进程去抢同一个 stateFile，每个都是 `touch`（内部 = `wait()` + `note(200)`），`minIntervalMs=800`。
三者几乎同一时刻启动，如果没有共享状态就会在 100ms 内打满 3 次：

```powershell
node bin/rate-gate.mjs touch --kind submit --min 800 --state <同一个stateFile> --json   # 三个进程同时
```

| 进程 # | 退出码 | wait() 等的 | 醒晚补偿 | 真正可发时刻（epoch ms） | 该进程看到的计数 |
|---|---|---|---|---|---|
| 1 | 0 | 0ms | 0ms | 1792288507336 | 1 |
| 2 | 0 | 772ms | 20ms | 1792288508156 | 2 |
| 3 | 0 | 766ms | 9ms | 1792288508965 | 3 |

- 三个进程都正常退出 ⇒ ✅
- 三个「真正可发」时刻两两相邻差（排序后）= 820 / 809ms（要求 ≥800ms）⇒ ✅
- 按发车顺序看到的计数 = 1 → 2 → 3（要求 1 → 2 → 3：每个进程读到的都是别人写下的数）⇒ ✅

这一步是**关键回归**：老做法是每个脚本自己 `await sleep(1500)`，三个脚本同时开跑 = 1.5s 内 3 次请求，
谁也不知道别人打了多少。现在第二个进程会读到第一个进程写下的 `lastAt` 预支槽，只能排到 800ms 之后。

→ PASS · 跨进程间隔共享 · 子进程读得到别人的 lastAt，计数累加；并发起 3 个也不重叠

## 3 第 41 次被 maxPerRun 硬上限拦

`minIntervalMs=0, maxPerRun=40`，先跑满 40 条成功记账，再试第 41 次：

```js
for (let i = 0; i < 40; i++) { await gate.wait(); gate.note(200, "ok"); }
await gate.wait();   // ← 必须 throw
```

- 40 条跑完后计数 = 40/40，remaining = 0
- 第 41 次 `wait()` ⇒ ✅ 抛 RateGateLimitError（code=RATEGATE_LIMIT）reason=maxPerRun:40>=40
- 另一个进程 `check` 同一 stateFile ⇒ ✅ 退出码 3（被拦）

→ PASS · maxPerRun 硬上限 · 第 41 次抛错，且跨进程同样被拦

## 4 HTTP 500 立刻熔断（并且跨进程持久）

```js
gate.note(500, "<html>Internal Server Error</html>");   // ← 必须立刻 throw
await gate.wait();                                        // ← 之后一次都不许发
```

- 第一次 500 ⇒ ✅ 抛 RateGateTrippedError reason=status:500
- 之后的 `wait()` ⇒ ✅ 抛 RateGateTrippedError（一次都不放行）
- 新起的进程读同一 stateFile ⇒ ✅ 退出码 2（跨进程熔断）
- 熔断详情落盘：{"reason":"status:500","at":"2026-10-18T01:55:10.319Z","status":500,"bodySample":"<html>Internal Server Error</html>"}

→ PASS · 500 立刻熔断 · 首次 500 即熔断，且熔断状态跨进程可见

## 5 正文字样：限流要熔断，普通判错不许熔断

| 正文（截断） | 期望 | 实测 | 说明 |
|---|---|---|---|
| `Download limit exceeded` | 熔断 | 熔断 (body:Download limit exceeded) | 附件下载被限 ✅ |
| `{"error":"Too Many Requests! Wait for 60s"}` | 熔断 | 熔断 (body:Too Many Requests) | SUSCTF 平台的纯文本 429 回显 ✅ |
| `操作过于频繁，请稍后再试` | 熔断 | 熔断 (body:频繁) | 中文风控 ✅ |
| `提交失败：该账号提交受限` | 熔断 | 熔断 (body:受限) | 中文风控 ✅ |
| `{"detail":"回答错误，请重新作答！"}` | 放行 | 放行 | 工业互联网平台的普通判错（394 那 379 条就是它） ✅ |
| `{"detail":"已答对题目不能重复提交"}` | 放行 | 放行 | 答对后重复提交的状态回显 ✅ |
| `{"detail":"提交成功!"}` | 放行 | 放行 | 成功回显（**≠ 判对**，要回查 is_correct） ✅ |

→ PASS · 正文限流字样 · 限流字样熔断；「回答错误」等普通回绝不误伤

## 6 非白名单 5xx：连续 3 次才熔断

`504` 不在「立刻熔断」名单里（名单 = 429/500/502/503），靠「连续 3 次 5xx」兜底：

- 三次 504 的结果：1:放行 → 2:放行 → 3:熔断(status:504 x3(连续 5xx))
- 判据：前两次不熔断（可能只是网关抖动），第三次熔断 ⇒ ✅

→ PASS · 连续 5xx 三次熔断 · 504×3 触发，前两次容忍

## 7 `reset` 把熔断清掉（确认平台已恢复后才有资格用）

- reset 前：tripped=true，count=2
- reset 后：tripped=false，count=0，stateFile=C:\LMSTemp\rategate-selftest-8yxQWU\t4.json
- reset 后 `wait()` ⇒ ✅ 重新放行

→ PASS · reset 生效 · 熔断与计数一起清零

## 8 CLI 子命令实测（`status` / `check` / `touch` / `reset`，真起子进程跑命令行）

上面 7 节走的是库接口。这里真起 node 子进程跑 CLI，确认参数解析与退出码：

```powershell
node bin\rate-gate.mjs status|check|touch|reset --state <临时状态文件>
```

`status（空状态）` → **exit=0**

```text
状态文件: C:\LMSTemp\rategate-selftest-8yxQWU\cli.json
最后更新: 2026-10-18T01:55:10.711Z
（还没有任何计数：这个闸从未被用过，或刚 reset 过）
```

`check --kind submit（未熔断 ⇒ 放行）` → **exit=0**

```text
[submit] 已计 0/40，间隔 1500ms，上次 从未
[✓] 放行：等待 0ms（槽位 2026-10-18T01:55:10.835Z），本轮 0/40
```

`check --kind submit --no-sleep（只体检不占槽）` → **exit=0**

```text
[submit] 已计 0/40，间隔 1500ms，上次 106ms 前
[✓] 放行：等待 1379ms（槽位 2026-10-18T01:55:12.335Z），本轮 0/40
```

`touch --kind download（占一次下载额度）` → **exit=0**

```text
[✓] 放行：等待 0ms（槽位 2026-10-18T01:55:11.085Z），本轮 1/40
```

`status（submit / download 各记各的）` → **exit=0**

```text
状态文件: C:\LMSTemp\rategate-selftest-8yxQWU\cli.json
最后更新: 2026-10-18T01:55:11.105Z
kind      count  last            tripped
submit        0  2026-10-18T01:55:10.835Z  no
download      1  2026-10-18T01:55:11.086Z  no
```

`reset --kind download` → **exit=0**

```text
[✓] 已清空 download @ C:\LMSTemp\rategate-selftest-8yxQWU\cli.json
```

`status --json` → **exit=0**

```text
{
 "stateFile": "C:\\LMSTemp\\rategate-selftest-8yxQWU\\cli.json",
 "updatedAt": "2026-10-18T01:55:11.337Z",
 "kinds": {
  "submit": {
   "count": 0,
   "lastAt": 1792288510835,
   "consecutive5xx": 0,
   "tripped": null,
   "updatedAt": "2026-10-18T01:55:10.835Z"
  }
 }
}
```

`check --kind submit（熔断态 ⇒ 必须 exit 2）` → **exit=2**

```text
[submit] 已计 1/40，间隔 1500ms，上次 79ms 前
{
 "kind": "submit",
 "tripped": {
  "reason": "status:500",
  "at": "2026-10-18T01:55:11.460Z",
  "status": 500,
  "bodySample": "Internal Server Error"
 }
}
[✗] 已熔断，拒绝放行。先 status/reset，并确认平台侧状态。
```

`reset（收尾）` → **exit=0**

```text
[✓] 已清空 ALL @ C:\LMSTemp\rategate-selftest-8yxQWU\cli.json
```

- 退出码序列 = 0, 0, 0, 0, 0, 0, 0, 2, 0（期望 0, 0, 0, 0, 0, 0, 0, 2, 0：0 正常 / 2 熔断）⇒ ✅
- `check` 的退出码可以直接进 shell 判断：`node bin\rate-gate.mjs check --kind submit || echo "别交了"`

→ PASS · CLI 子命令 · status/check/touch/reset 退出码符合约定（含熔断时 exit 2）

## 9 锁不会被偷：死锁才清、活锁只等、释放验 token

2026-10-18 在这台机器上实测确认的三个缺陷（都不在旧的自测覆盖里）：

1. `note()` 用默认 `staleMs=10000`，而 `wait()` 持锁可睡 `max(10000, 3*min+5000)`；
   min≥3.3s 时持锁进程在锁里睡过 10s，就被别的进程判过期删锁，两个进程一起进临界区（间隔失守）；
2. 释放不校验持有者：A 的 `finally` 可能删掉 B 刚抢到的锁（ABA）；
3. 8 秒拿不到锁就**无条件 unlink** 重试，最多 5 次：活锁也能删，而 `wait()` 睡 8s 以上是正常现象。

现在：staleMs 由 minIntervalMs 推导且**全入口一致**；清锁前先问 `pid` 活没活；清锁先 rename 再核对内容；释放前读回比对 token。

### 9.1 持锁进程已死 ⇒ 锁被当残留清掉（不卡死）

- 伪造残留锁（pid=4194304 已不存在，mtime=刚刚）⇒ ✅ 立刻抢占成功，耗时 21ms
- 跑完后锁文件 ✅ 已正常释放
- 老格式 `pid iso` 也能解析（升级前残留的锁）⇒ ✅ pid=424242

→ PASS · 残留锁（死 pid）可清 · 死 pid 锁 21ms 内清掉并跑完

### 9.2 持锁进程还活着 ⇒ 锁多老都不许清，只许等 + 明确报错

伪造一把「持锁者 = 本进程（活着）、mtime = 120s 前」的锁，再用 `minIntervalMs=12000` 的闸去 `note()`（>8s 强删阈值）：

- `note()` 结果 ⇒ ✅ 抛错（不再盲删）
- 报错内容 ⇒ ✅ 明确指名 pid 仍存活
   `[rate-gate] 拿不到锁 C:\LMSTemp\rategate-selftest-8yxQWU\t9b.json.lock：持锁者 pid=6360 仍存活（已等 912ms，staleMs=41000ms）。按规矩不清理活锁 —— 等它跑完，或先确认那个 pid 真的死了（任务管理器/Stop-Process）。`
- 锁文件内容 ⇒ ✅ 原封不动（token 还是 holder-alive）
- 状态文件 ⇒ ✅ 没被写（确认没进临界区）
- 等待 913ms 后放弃（硬上限 900ms）
- 同一时刻 `readGateState()`（＝CLI `status`）⇒ ✅ 仍读到快照，耗时 263ms（不该被活锁拖住）

→ PASS · 活锁不被清 · 持锁者活着就只等不删，超时报错；status 仍可读

### 9.3 释放要验 token：A 的 finally 不许删掉 B 的锁（ABA）

- A 持锁（token-A）后，B 用 token-B 释放 ⇒ ✅ 拒绝删除
- 锁还在且仍是 A 的 ⇒ ✅
- A 用 token-A 释放 ⇒ ✅ 删除成功

→ PASS · 释放验 token（ABA） · 非持有者删不掉锁，持有者能删

### 9.4 三进程同时 `wait()`：真实间隔仍 ≥ minIntervalMs

`minIntervalMs=8500`（故意设在旧的「8 秒强删」阈值之上）：三个进程几乎同时启动，
如果后来者把前者正在 `sleep` 的锁当死锁删掉，第三个就会和前两个挤在同一时刻发车。

| 进程 # | 退出码 | wait() 等的 | 真正可发时刻 |
|---|---|---|---|
| 1 | 0 | 8467ms | 1792288529976 |
| 2 | 0 | 0ms | 1792288512942 |
| 3 | 0 | 8450ms | 1792288521454 |

- 三个进程都正常退出 ⇒ ✅
- 排序后相邻间隔 = 8512 / 8522ms（下限 8500ms，判据 ≥8495ms）⇒ ✅
- 锁文件残留 ⇒ ✅ 无

→ PASS · 并发 wait 间隔仍 ≥ minIntervalMs · min=8500 三进程实测 8512/8522ms

## 结论

| # | 验收项 | 结果 |
|---|---|---|
| 1 | 间隔被强制 | ✅ PASS |
| 2 | 跨进程间隔共享 | ✅ PASS |
| 3 | maxPerRun 硬上限 | ✅ PASS |
| 4 | 500 立刻熔断 | ✅ PASS |
| 5 | 正文限流字样 | ✅ PASS |
| 6 | 连续 5xx 三次熔断 | ✅ PASS |
| 7 | reset 生效 | ✅ PASS |
| 8 | CLI 子命令 | ✅ PASS |
| 9 | 残留锁（死 pid）可清 | ✅ PASS |
| 10 | 活锁不被清 | ✅ PASS |
| 11 | 释放验 token（ABA） | ✅ PASS |
| 12 | 并发 wait 间隔仍 ≥ minIntervalMs | ✅ PASS |

**全部通过**：间隔被强制、跨进程共享一套计数、maxPerRun 第 41 次必拦、500 立刻熔断且跨进程持久、限流字样识别不误伤「回答错误」、连续 5xx 兜底、reset 可恢复、锁不会被偷（死锁才清 / 活锁只等 / 释放验 token）。

### 复跑方式

```powershell
node bin\rate-gate.mjs selftest                        # 控制台看结果
node bin\rate-gate.mjs selftest --md-out docs\rate-gate-自测.md   # 重新生成本文件
```

（本报告由 `node bin/rate-gate.mjs selftest --md-out` 自动生成，表格里的数字是本次实跑值。）
