# 开赛 SOP（2026-10-17 版，源自当天两场实战复盘）

> 一句话：**先自检 → 一次拉题 → 每题 triage+kb → 判据定路 → 派单（30 分钟盒）→ 出旗核验 → WP 打包**。
> 配套工具：`bin\selftest.mjs` `bin\race.mjs` `bin\seat.mjs` `bin\lookout.mjs` `bin\triage.py` `bin\kb.mjs` `bin\browser.mjs` `bin\ctf-run.mjs` `bin\bb.mjs`

## 0. 开赛前 10 分钟

```bat
node bin\selftest.mjs --quick       :: 门禁：语法/编码/核心工具全过再开干（--full 跑深度自测）
node bin\preflight.mjs --url <平台URL> :: 浏览器/WSL/字典/登录/提交入口一次体检
node bin\race.mjs doctor            :: token / 平台 / 题数 / 目录 / 工具 一次自检
node bin\browser.mjs serve --port 9777 --cdp <CDP端口>   :: 浏览器守护（后台跑一次，别每次 spawn）
curl "http://127.0.0.1:9777/tabs"   :: 确认标签页与账号（按账号名定位，不用记 target id）
```

**接口参数从状态字段反推**：状态里有 `hands_on_status` ⇒ 接口参数就是 `purpose=hands_on`。
拿不到数据时第一件事是穷举命名变体（≤3 个）并看 `time_remaining` 是否在走 —— *2026-10-17 就因为参数写成 `practical` 白烧 30 分钟*。

## 0.5 开赛 3 分钟：选靶 + 起巡检（2026-10-21 加）

```bat
node bin\seat.mjs          :: 简单优先排序：A 线脚速（≤8 分钟）→ B 线 0 解中等（抢血）
node bin\lookout.mjs watch  :: 后台常驻，30 秒 tick；主控只读 inbox，不被心跳烧上下文
node bin\slot.mjs status     :: 容器槽位；开容器前 acquire，收口 release
```

- 一血打法：**开局只做 A 线——签到/简单 Lead 亲自打，不派子代理**；A1 出旗或 3 分钟无进展，再开 A2/B 线。题被血了立刻换，不追。
- 附件题一次拉全（有几个拉几个）并行解；容器题能开几个开几个，按平台槽位上满。用户说有队友在解时，`seat --skip <qid>`（或 `exp\_team\teammates.json`）跳过，不抢槽位。
- 混合题（附件+靶机）只派一个 agent，不拆“附件 agent + 容器 agent”。附件一律离线拿（不会在容器里）；等槽时同一 agent 先吃透附件、写好 exploit，槽位下来只做验证。
- B 线是第二波，不是首选；0 解中等题等 A 线清完或卡住再碰。
- 巡检只在「候选 flag / ask / error / 静默超时 / 收口」时写 `exp\_team\inbox.jsonl`；
  读法 `node bin\lookout.mjs inbox --lines 5`，心跳 5 分钟一次且不进上下文。
- 子代理用 `node bin\lookout.mjs note --qid <题号> --event progress --msg "一句话"` 落状态；
  拿旗用 `--event flag --flag "<原文>" --evidence <路径>`（会立刻进 inbox，不等 30 秒）。

## 1. 拉题（一次拉完，附件每题只下一次）

```bat
node bin\race.mjs pull     :: 拉题单 + 下载附件（已下过就跳过）+ 每题生成 BRIEF.md
node bin\race.mjs status   :: 题数 / 已解 / 未解 / 剩余分钟（<15 分钟会提醒准备 WP 邮件）
```

赛制公告里若写「反复下载赛题 ≥5 次判攻击 / 取消资格」⇒ **附件只由主控下一次**，子代理一律从本地取。

## 2. 每题开工（各 1 分钟，别跳）

```bat
node bin\ctf-run.mjs bin\triage.py exp\<赛事>\<题号>     :: 类型/结构/熵/字符串/建议路线
node bin\kb.mjs search "<编码名/协议名/算法名/题面名词>"   :: 这招是不是见过
node bin\bb.mjs digest --chal <题号>                     :: 该题已证伪的方向
```

然后对 `kb\own\判据卡.md` 的四张卡选**主攻一条 + 备选一条**，写进派单任务书。

## 3. 派单（一题一 agent，≤3 并发）

- **一个 agent 只装一道题**：不许把同赛道/同模块的几道题打包给同一个 agent（线索互相污染、黑板台账无法归因、卡住时没法单独掐）。要同时推多题 = 多派几个 agent，各带各的那一道。
- 任务书 = `roles\ctf-solver.md` 全文 + 「本题信息」一节（题号/题面摘要/附件本地路径/主攻A/备选B/该题黑板摘要）——**只放这一题的题面与路径，不放别题的 flag/题面**。
- **30 分钟硬收口**、每 10 分钟落 `STATUS.md`
- 子代理回 `solved` ⇒ 立刻核 flag → 报用户 → 写 `flags\<题号>.txt` + `wps\<题号>.md` → 重打包
- 回 `blocked/exhausted` ⇒ 它的 `falsified` 进黑板 `bb.mjs add`，**同一角度不再派第二次**
- 子代理**无声挂掉** ⇒ 先看它的 `STATUS.md`/目录产物，从断点接手，别从头再来

## 4. 交旗

- 提交通道**先抓再写**：`curl "http://127.0.0.1:9777/netlog?tab=.."` → UI 里手动交一次 →
  `curl "http://127.0.0.1:9777/netdump?tab=.."` 拿到真实 method/url/req/resp → 再写批量提交
- 抓不到就让用户手工交（**永远把 flag 原文逐字告诉用户**，不要只说题号）
- flag 入库前必过 `flagcheck_runner`（长度 / hex / 纯 ASCII / 原始响应逐字）

## 5. 收尾（这一条最容易漏）

- 赛制若要求 **WP**：平台交 PDF、赛后 10 分钟内邮件交 **Word 版 WP + 全部代码**（代码名 `XX题目代码`，
  zip 名 = 队伍名，主题 `XX队伍-WP汇总`）
- 一键出包：`D:\AI\dsh\ctf-venv\Scripts\python.exe bin\wp-package.py --root <工作区> --out <桌面目录> --team <队伍名> [--code-dir <代码目录>]`；
  `D:\AI\dsh\ctf-venv\Scripts\python.exe bin\wp-pdf.py --root <工作区> --out <PDF 目录>`（md → HTML → 无头浏览器 `--print-to-pdf`，Chrome/Edge 都会自动探测）
- 用户自己解出的题：**立刻要 flag + 关键步骤**，10 分钟内补进包，别拖到收尾
- 复盘：可复用手法 → `kb\own\手法库.md`，走不通的 → `kb\own\死路库.md`（跨会话复利）

## 硬题加速：一题三角度并行（离线题专用）

离线题（crypto / misc / forensics）卡住时，**同一题派 3 个子代理，各带一个互斥的主假设**，
全部写同一块黑板（`bb.mjs`），主控只盯 `supervisor.mjs` 的活跃度表。
（这是**同一道题**的 3 个角度 —— 不是一个 agent 扛三道题；每个 agent 的任务书里仍然只有这一道题。）判据：

- 3 个都回 `exhausted` ⇒ 这题在当前信息量下不可解，转去报缺件/换题
- 任一回 `solved` ⇒ 立刻收工，另外两个 `interrupt_agent` 掉，别让它们继续烧
- **在线题（web/pwn，要容器）不能这么干** —— 一队一槽位，并行只会互相顶掉