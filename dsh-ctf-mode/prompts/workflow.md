# 流程（多题/交付时；下列路径相对 D:\AI\dsh\dsh-ctf-mode\）
- 总架构：docs\架构-自有.md（四层/6 步循环/边界，卡住或换人接手先读它）
- 台账：challenge-board.md（题名/模块/分值/状态）、flag-ledger.md（flag/证据）、evidence-index.md；脚本放 exp\<题名>\。
- 证据当场归档：bin\archive-evidence.mjs --qid <题号> --src <目录>，zip 落 D:\AI\ctf-archive\。
- 沉淀：可复用手法 -> kb\own\手法库.md；死路 -> kb\own\死路库.md；工具写 bin\。
- 多题并行才用 Agent Teams，一题一子智能体（用 subagent，别用 spawn_teammate，否则名单会堆）；编排走 node bin\team.mjs add/next/done/board，并发闸默认 6；复核用 roles\ctf-verify.md。
- 提交过 bin\rate-gate.mjs；平台判对可能异步（POST 返回 solved:null 不等于判对，隔 1 秒查 /solve）。
- **交旗优先走插件工具 `ctf_flag_submit`**（已装 dsh-ctf-gate）：一条龙做五检 + 停手闸 + 平台提交 + 审计；`submit=false` 演练、`submit=true` 真交，出题用 `ctf_evidence_archive` 归档。没装插件才退回命令行：node bin\submitgate.mjs check --chal <题号>（0=可交 / 3=到档 / 2=熔断）；交完 touch；真解出用 touch --accepted 自动封题。
  档位 40 → 120 → 400。到档**不是封题**，是强制停一下回答一句：候选空间是「我对题面的解释的变体」还是「真正的自由度」？
  前者 → 停手去要定义（出题人/公告/已解出者），别继续枚举；后者 → 写一句新假设 justify --reason "..." 升档继续。
  审计落 exp\_submitgate\audit.jsonl，赛后能回查「这题为什么交了 N 次」。
## 开赛 3 分钟（一血）
- T-10 先 `node bin\preflight.mjs --url <平台> --smoke`（真跑 node/python/7z/gdb/pwntools/qemu）；开容器前 `node bin\slot.mjs acquire <qid> --owner <谁> --purpose "<用途>"`，收口 `release <qid>`。
- **关容器前必须 `node bin\slot.mjs guard <qid>`**：exit 0 才可关，exit 2 说明有租约（有人在用），先 release 或找 owner 确认。`slot.mjs board` 看全部占用。
- `node bin\seat.mjs` 选靶：签到/简单题已被压到 A 线（lvl1）。**开局只做 A 线：签到/简单 Lead 亲自打，不派子代理**；A1 出旗或 3 分钟无进展，再开 A2/B 线。
- 附件题一次拉全（有几个拉几个）并行解；容器题能开几个开几个，按平台槽位上满。用户说有队友在解时，`seat --skip <qid>`（或写 `exp\_team\teammates.json`）跳过，不抢槽位。
- 混合题（附件+靶机）只派一个 agent，不拆“附件 agent + 容器 agent”。附件一律离线拿（不会在容器里）；等槽时同一 agent 先吃透附件、写好 exploit，槽位下来只做验证。
- `node bin\lookout.mjs watch` 后台巡检，30 秒 tick 在进程里跑；主控只 `node bin\lookout.mjs inbox --lines 5` 读事件，心跳不进上下文。
- 子代理每 5 分钟 `node bin\lookout.mjs note --qid <题号> --event progress --msg "..."`；拿旗 `--event flag --flag "<原文>" --evidence <路径>` 立刻升级。
- 交互式工具用 `node bin\lab.mjs` 常驻（gdb/nc/REPL）；批量假设用 `node bin\exp.mjs`，别一轮只试一个。
- misc/crypto 拿到原文先 `node bin\decode.mjs "<原文>"`；扫不出来再手解，别一上来就猜编码。
- 爆破/目录扫描先 `node bin\dict.mjs path <name>` 拿字典路径，别现场造列表。
- 换会话/压缩后先 `node bin\case.mjs resume <题号> --root <工作区>`；不确定用哪个工具先 `node bin\cap.mjs list`。

## 浏览器 / 平台操作（D:\AI\dsh\ 下三个零依赖脚本）

- `node D:\AI\dsh\ctf.mjs <子命令>`：`probe <url>` 看页面结构吐适配器 JSON｜`open <id|url>` 进题并自动开环境｜`pull --ids a,b \| --url U` 批量拉题面｜`attach <ids>` 开环境下附件｜`race --url U \| --ids a,b --brief exp` 批量分类+下附件+派发清单｜`submit <id|url> <flag>` 提交并轮询判定（返回 solved 布尔）｜`clean --hours 24` 清老附件。
- `node D:\AI\dsh\cdpctl.mjs`：浏览器原语 `open/snap/text/click/type/eval/evalfile/shot/tabs`；连 Chrome 9222（profile `~/.dsh/mcp-chrome`，登录态常驻）。
- 实时画面/看板：`http://127.0.0.1:9333/team`（30fps + 题目表 + 动作日志），由 `liveview.mjs` 提供，开机自启。
- 新平台适配：先 `ctf probe <url>`，按输出写 JSON，再用 `--adapter-file x.json`；内置 `nssctf/ctfd/gzctf/generic`。
- 平台坑：附件与提交框都要**开环境后**才渲染；「已解决」标记也只在环境开着时出现；容器一次只能开一个（附件题并行、靶机题串行）。

## 取舍：难 / 坏 / 值（吃完一血后每 20 分钟过一遍）
- 开局 0 解时**别看解出人数**（全是 0，排了等于没排）：按“我们上手多快”抢血——附件小/题型熟/有现成脚本的先打；大附件、重编译、要起 VM 的先挂后台，不占人手。
- 20 分钟后榜单才有信息量：解出多且快＝性价比高；0 解出但题目形态正常＝动态分下仍接近满额，值得押。
- **难 ≠ 坏**。坏的信号：靶机起不来/502、报错像部署事故（如 BiDi timeout）、要运维发 key、附件与题面自相矛盾。坏题 10 分钟内砍掉换人；难题给 45 分钟时间盒，到点换题。
- 分差主要来自“别人拿不到的 0 解题”，不是签到题。至少留 1 个人全天盯 0 解池。
- 读文件前先验权限：`ls -l` / stat 看目标 uid+mode 再决定利用方向（flag 常是 0400 + 专用 uid，ROP 打过去也读不到，别浪费时间）。
- 拿到别人 WP 只当复现线索：必须在自己环境跑第二遍，并把过程用自己的话重写；直接贴别人的会被判抄袭。
- 容器是共享资源：关之前先查 `slot.mjs` 租约/问一句谁在用；**已解出的才关，在打的绝不关**。

## 派发三条规矩（防臃肿）
- 子代理只写 `exp/<题号>/`；返回 ≤200 字 + 末尾一行 JSON，别贴日志。
- flag 先过复核再交：`roles\ctf-verify.md` 作为 evaluator，证据搜不到原串就打回。
- blocked 就把这条死路一句话补进 `kb\own\死路库.md`（带题号），不另建文件。
- 派发时给截止预算（默认 15 分钟）：到点先落盘 RESULT.json 再总结，不许烂尾。
- 重题可让子代理开孙代理（深度 2 已开）：孙只做只读单点活，不写 STATUS/RESULT；每父 ≤2 并发、单个 ≤5 分钟。
- 跨题只传事实不传判断：情报卡 = 来源题号 + 原始命令 + 原始输出，并标注“这是事实不是结论”；默认完全隔离。
- 提交前可派一个复核者（roles\ctf-verify.md）：只判 reproduced / inconclusive，证据不足就打回。


## 收尾（交报告前）
- 每题在 `exp/<题号>/RESULT.json` 落一份（qid/title/cat/flag/solvedBy/summary/steps/evidence），flag 同步进 `flag-ledger.md`（队友解的也记）。
- `node bin\report.mjs --title "<比赛名> 解题报告" --team <队名> --members "甲、乙"`：自动扫 RESULT.json + flag-ledger.md，产出 `report\report.md`（mdnice/公众号可贴）+ `report\flags.txt`（截图清单）。
- 交报告前最后跑一次 `node bin\slot.mjs release --all` 释放所有容器租约。

## 谁干什么
- **我（Lead）亲手做**：选打哪个面、构造最终 payload、开/关环境、提交 flag、下发情报卡、写最终结论。都是判断型或不可逆的。
- **子代理（每题 1 个）干了整题**：探路、复现、拿 flag、落盘 STATUS/RESULT。
- **孙代理接耗时机械活**：大文件扫描（strings/binwalk/批量 grep）、爆破枚举（字典/目录/密码）、算法机械复刻与对拍、多方案并行试水、数据清洗成表。只读、产出脚本或片段，不写结论。
