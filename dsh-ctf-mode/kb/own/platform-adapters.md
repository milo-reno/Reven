# 平台适配表（提交 / 题单 / 附件下载 / WP 要求）

> 目的：今天（2026-10-17）在两个平台上摸索接口和风控口径，烧掉了大量请求额度与一次「附件是否动态」的验证机会。
> 这张表把这些东西**固化下来**，下次开赛不再现场猜端点、不再拿真平台当探针。
>
> **证据等级标注**（本表每个格子都带）：
> - `【实测】` = 今天有原始回显/日志/脚本落盘可佐证（来源见文末「证据来源」）
> - `【待验证】` = 没抓到真请求，属推断；**用之前必须先抓一次真流量确认**，别照着猜的东西打平台
>
> 任何与表冲突的现场观察，以现场为准，并回来改这张表。

---

## 1 平台适配总表

| 平台 | 根地址 | token 取法 | 题单端点 | 提交端点 | 提交 body | 判对字段 | 提交后的坑 | 下载策略 | WP 要求 |
|---|---|---|---|---|---|---|---|---|---|
| **工业互联网**（赛事任务平台） | `https://60.205.235.22:50000`【实测】 | 浏览器登录后把 `Authorization: Bearer <token>` 的 token 落盘到 `exp\_browser\.token`；所有请求带 `Authorization: Bearer <token>`；证书自签 ⇒ 客户端要 `rejectUnauthorized:false`【实测】 | `GET /v1/competition/get_questions?purpose=hands_on`【实测】<br>**不是 `purpose=practical`**：`hands_on` 才是赛题清单，拿 `practical` 当题单会跑空/拿到不是赛题的东西（今天误用过一次） | `POST /v1/competition/submission`【实测】<br>（`POST /v1/competition/hands_on_submission` → **404**，别再用） | `{"question_id":<int>,"answer":"flag{...}"}`【实测】 | ❌ **不能看 `detail`**：`{"detail":"提交成功!"}` 只表示请求被受理（394 反例：提交成功但 `is_correct=false`）<br>✅ 判对必须**回查题单**里该题的 `is_correct`（`get_questions` 回来的字段），必要时再看 `score`【实测】 | ① 答对后**重复提交**返回「已答对题目不能重复提交」（状态错误，不是限流）【实测】<br>② **答错不锁题**：可以继续改答案重交【实测】<br>③ 连续提交约 **700 次**后 `get_questions` 开始返 **HTTP 500**（`notice/list` 端点仍正常）⇒ 是平台侧风控/限流，不是我的代码错；出现 500 立刻停手【实测】<br>④ `annexes_path` **每次请求都变**，但内容相同 ⇒ **不能拿路径变化当「附件被换了」的判据**【实测】 | 附件**只下一次**：要解这题时才下，落盘后算 sha256 写台账<br>判断「赛方是否换过附件」用**只读**接口（`get_questions` 里的 `question_annexes_name` / `question_annexes_path` / 大小）比对，**不重下**<br>赛事公告：单一选手 ID **反复下载 ≥5 次**判攻击行为 ⇒ 自动禁访 + 取消资格【公告】<br>下载走 `bin\rate-gate.mjs --kind download`（建议 `--min 2000 --max 10`） | WP 工具链：`exp\_browser\wps\<qid>.md` 正文 → `scripts\build_wp_package.py` 出 docx（`scripts\md2pdf_wp.py` 出 PDF）【实测工具存在】<br>正文要求：**逐字回显 + 每个证据文件的 sha256/大小清单**（赛方是否强制提交未核实【待验证】） |
| **SUSCTF**（`ctf.seusus.com`，game 9） | `https://ctf.seusus.com`【实测】 | 浏览器页面上：`JSON.parse(localStorage.account).token`；落盘到 `exp\mcp-browser\.token`，请求带 `Authorization: Bearer <token>`【实测】<br>偷懒做法：在页面上下文里 `fetch()`，浏览器自动带站内凭据【实测】 | `GET /api/game/9/challenge`【实测】<br>辅助只读端点：`/api/game/9/solve`（已解/得分）、`/api/game/9/notice`、`/api/game/9/challenge/<cid>/env`（容器元信息，如 `{"tag":...,"port":8080,"app_protocol":"http"}`）【实测】 | 【待验证】今天**没抓到**原始提交请求。<br>候选形状：`POST /api/game/9/challenge/<cid>/submit`（**先 netlog 抓一次真提交再固化，不许枚举端点**）<br>（前车之鉴：`bin\submit.mjs` 的头注释记着「枚举 20+ 个提交端点全 404，最后只能让用户手工交 14 次」） | 【待验证】预计 `{"flag":"..."}` 或表单 `flag=...`；抓到再说 | 【待验证】平台是排行/动态计分制（`score_rule{initial,minimum,decay}`），交对后 `/api/game/9/solve` 里该题记录 `score` 会变 | ① 限流回显是**纯文本**：`Too Many Requests! Wait for Ns` ⇒ 直接 `JSON.parse` 会炸，**一律先当文本收，判断前缀再解析**，并退避重试【实测】<br>② **一题一槽位**：`GET /api/game/9/challenge/<cid>/instance` 拿实例，用完主动 `DELETE`；`instance` 有时回 **403 permission denied**（token 无该端点权限，改为向主控要 traffic token）【实测】<br>③ **官方会下线坏题**：题单里消失就是下线了，别以为是自己权限丢了【实测】<br>④ 容器流量隧道：`wss://ctf.seusus.com/api/traffic/<traffic>?port=<port>`；隧道 ≈1.4 s/请求，`--threads 8` 跑到约 400 请求后成片 `429` ⇒ 请求数要当预算花，**1–2 并发 + 串行探测**【实测】 | 附件走平台 `/file` 端点；**不重复拉**（同工业互联网纪律）<br>坏题/下线题的附件别硬凑：先看题单是否还在<br>容器类题的「下载」= 开实例，同样有槽位与并发限制（一题一槽、用完 DELETE）<br>下载走 `bin\rate-gate.mjs --kind download` | WP 自留交付物：`kb\own\WPs\SUSCTF2026_<qid>_<name>_WP.md`（btfly 格式：题面逐字 + 步骤 + **原始回显附录** + 证据文件 sha256 清单）【实测：已有 10+ 篇按此格式】<br>平台本身只收 flag，不收 WP【实测】 |
| CTFd 类（**参考，未实测**，仅当平台是 CTFd 时套用） | 目标站根 | Settings → Access Tokens 生成，请求头 `Authorization: Token <t>` | `GET /api/v1/challenges` | `POST /api/v1/challenges/attempt` | `{"challenge_id":<int>,"submission":"flag{...}"}` | `data.status == "correct"` | 403 常见原因是「赛未开始」或邮箱未验证（先看 `/api/v1/users/me` 的 `verified`） | 附件在 `GET /api/v1/challenges/<id>` 的 `files` 里，只下一次 | 自留 |

---

## 2 提交前自检 5 条（每一条都对应今天真实烧掉的额度）

1. **端点是抓来的，不是猜的。**
   提交端点/body 必须与浏览器里**那一次真实提交**逐字一致（netlog/netdump 抓包 → 存 spec → 复现）。
   今天枚举 20+ 端点全 404、以及把 `hands_on_submission` 当端点，都是「猜」的代价。

2. **flag 逐字节核对，格式按题面。**
   长度、大小写前缀（`flag{}` / `susctf{}` / `SUSCTF{}`）、末尾换行是否属于 flag、有没有不可见字符 —— 一律用
   `bin\flagcheck_runner.py "<flag>" --blob <证据文件> --content-length N` 核一遍再交。
   题面写「小写前缀」就交小写（SUSCTF 280 就吃过这个）。

3. **先问自己「这题是不是已经答对过」。**
   工业互联网答对后重复提交会回「已答对题目不能重复提交」——这条无意义的请求也是在消耗风控额度；
   提交前先 `get_questions` 回查 `is_correct`（或 SUSCTF 的 `/api/game/9/solve`）。

4. **提交走跨进程限速闸，且这轮还有余额。**
   ```powershell
   node bin\rate-gate.mjs check  --kind submit            # 没熔断、还有余额才继续
   node bin\rate-gate.mjs status                          # 看别人的进程已经打了多少
   node bin\rate-gate.mjs touch  --kind submit            # 只占一次额度（联调用）
   ```
   默认 `minIntervalMs=1500 / maxPerRun=40`。**同一场里所有脚本共用同一个 stateFile**，这才是「跨进程」的意义所在
   —— 今天多个脚本各自 `sleep` 才是把平台打到 500 的根因。

5. **提交后回查判对字段，并立刻落盘 + 归档。**
   - 工业互联网：`{"detail":"提交成功!"}` ≠ 判对，必须回查 `is_correct`。
   - 原始响应**原样**存成文件（别用 PowerShell 的 `>` / `Tee-Object`，那写出来是 **UTF-16LE**；
     用 `node`/`python` 自己写 UTF-8）。
   - 收工前 `node bin\archive-evidence.mjs --qid <题号> --src <证据目录> --out <工作区外的归档根>`
     —— 今天赛后工作区被清空，`exp/seusus-ctf/` 整个消失，5 篇 WP 的证据只能标「源记录未保留」。

---

## 3 下载纪律（附件的预算比提交更紧）

1. **一次下载、落盘、算 sha256、写台账。**
   下完立刻 `sha256` + 大小记进 `evidence-index.md`；附件本体别删、别改、别在本地重命名（WP 要引用它的哈希）。
2. **判断「附件有没有被换」用只读接口，不重下。**
   工业互联网：比对 `get_questions` 里的 `question_annexes_name` / 大小；
   ⚠ `annexes_path` **每次都变**（今天实测），**它不能当选件判据**。
3. **硬红线：反复下载 ≥5 次 = 平台公告里的「攻击行为」**（自动禁止访问 + 取消参赛资格）。
   为验「附件是不是动态的」而重复整包下载，是今天最不该花的一次预算 —— 那次之后拿到 `Download limit exceeded`，
   而这个假设本来用只读接口就能证伪。
4. **允许第二次下载的唯一情形**：证据 sha256 与台账不符（真下载损坏），或赛方明确公告换件。
   这种「重下」必须记进台账：`第 N 次下载 / 原因 / 当时的 sha256`。
5. **下载也过闸**：`makeGate({kind:'download', minIntervalMs:2000, maxPerRun:10})`
   —— 下载额度比提交额度小一个量级，间隔要更大、上限要更小。
6. **下完就归档**：`bin\archive-evidence.mjs`，归档根**放在工作区外面**（工作区会被清空，这已经发生过一次）。

---

## 4 没有文档时，怎么确认一个新平台的端点（今天总结的次序）

1. 浏览器开调试端口 → 抓**真实操作**的请求（`bin\netlog.js` / `netdump`），比枚举端点快一个数量级，也不伤平台。
2. 存成 spec（`bin\submit.mjs save`）→ 之后批量重放，flag 位标 `{{FLAG}}`、题号标 `{{QID}}`。
3. 只读端点先摸清：题单、公告、题解状态、赛制设置 —— 这些一般不限流，能用来做「不花钱的判据」。
4. 提交类端点**第一次动用就用真实 flag**，同时把原始响应落盘。
5. 一旦出现 `429 / 500 / 502 / 503`、`Download limit exceeded`、`Too Many Requests`、中文的「频繁/限制/受限」，
   **立刻停手**并写进 `kb\own\死路库.md`（今天的 500 就是连续 700 次提交换来的）。

---

## 证据来源（本表 `【实测】` 的依据）

- 工业互联网：`bin\race.mjs`（`BASE`、`?purpose=hands_on`、`Authorization: Bearer`、证书 `rejectUnauthorized:false`）、
  `kb\own\死路库.md`（`hands_on_submission` 404 → 真端点 `/v1/competition/submission`；`{"detail":"提交成功!"}` 不算判对，
  394 反例 `is_correct=false`；连续 ~700 次提交后 `get_questions` 500；附件 5 次下载红线）、
  `kb\own\手法库.md`（`annexes_path` 每次变但内容相同、只读比对判换件）。
- SUSCTF：`kb\own\开赛清单.md`（`GET /api/game/9/instance` 一题一槽）、
  `docs\browser-cdp-howto.md`（`localStorage.account.token`、限流回纯文本 `Too Many Requests! Wait for Ns`、页面上下文 `fetch` 继承登录态）、
  `kb\own\WPs\btfly\*`（`/api/game/9/challenge`、`/env`、`/solve`、`instance` 403、`wss://…/api/traffic/<t>?port=` 隧道 ≈1.4s/请求 + 400 请求后 429、平台下线坏题）。
- 今天新增的工具：`bin\rate-gate.mjs`（跨进程限速闸，自测见 `docs\rate-gate-自测.md`）、
  `bin\archive-evidence.mjs`（证据归档，自测见 `docs\archive-evidence-自测.md`）。

> 维护约定：**只写有回显/日志支撑的内容**；推断一律标 `【待验证】`，抓到真流量后立刻回填并把标注改成 `【实测】`。
