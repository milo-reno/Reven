# laneD — 2026 中国大陆高校赛 / 民间赛：广度索引 + 难题与冷门手法定位

> 本文件即 laneD 交付物。同步副本（runtime 指定输出）：`/root/.pi-lab-sessions/subagent-artifacts/outputs/f1004ad7-260c-46f0-b55d-e6b293ca719c/research.md`
> 纪律：只做广度索引与难题定位，不深读 exploit。**每个链接都来自真实搜索结果或我实际 fetch 过的页面**；搜不到的写「搜不到」，不编。
> 时间窗：当前会话时间点 ≈ **2026 年 10 月**（依据：0xGame 2026 已打完、NewStarCTF 2026 周赛在进行中、GeekGame 往届复盘文日期 2026-06-07）。

## 0. 取源与可靠性说明（务必先读）

| 取源 | 状态 | 备注 |
|---|---|---|
| `blog.xmcve.com`（星盟） | ✅ 取到 | LilacCTF2026 / SUCTF2026 两篇整篇 WP，含完整 exp，可信度高 |
| `cn-sec.com` | ✅ 取到 | HGAME2026 Misc 复盘、SHCTF 3rd 系列，含完整脚本 |
| 个人技术博客（`z3n1th1.com`、`2hi5hu.cn`、`enoch.host`、`yhalo.cn`、`a1b2rt.cn`、`zt2misay2.cn`、`c1oudfl0w0.github.io`、`imconfident11.github.io`、`rightevil.github.io`、`p4v31-21.github.io`、`xiaozonglin.cn`、`mei-you-qian.github.io`、`blog.swizzer.cc`、`c0d4.ink`、`su-team.cn`） | ✅ 取到 | 本次主力来源 |
| GitHub 官方题解仓（`XDSEC/*`、`PKU-GeekGame/*`、`team-s2/ACTF-2026`、`team-su/SUCTF-2026`、`vidar-team/HGAME2026_Writeup`） | ✅ 取到（组织页/仓库页可访问；`api.github.com` 403） | **首选官方源** |
| `zone.ci` / `ctfiot.com` | ✅ 搜索命中（未整页深读） | 聚合站，当索引用 |
| ⚠ `kuazhi.com`、`zeeklog.com`、`codechina.net`、`gm7.org`、`jishuzhan.net` | ⚠ **疑似 AI 回收/聚合站** | 同文挂多年份、标题与正文年份错位、正文自称「综述由 AI 生成」。**只当线索，不当唯一证据**；仅靠它们的结论均标「低可信」 |
| `xz.aliyun.com`（先知） | ❌ **未取到** | 反爬，本轮未尝试绕过 |
| `cybersecurityelite.com` | ❌ 未使用 | 任务点名疑似 AI 聚合，本轮未引用为证据 |
| `www.basectf.fun` | ❌ 直连 DNS 失败 | 只能靠搜索快照判断 BaseCTF 只到 2024 |
| `newstar.wiki/wp/` | ❌ fetch 报「JS 渲染取不到正文」 | 搜索结果里可见其官方 WP 列表只到 2025 |

工具限制披露：本子代理**没有 bash/curl 工具**，全部走 `web_search`（provider 自动选到 Exa）+ `fetch_content(proxy=http://127.0.0.1:7897)`。Exa 免费额度多次 429 → 搜索分批 2 query 打；`api.github.com` 403 → GitHub 信息以组织页/仓库页 HTML 为准。**`source_check` 本轮未注册成功，未使用** —— 关键结论改用「fetch 原文 + 引用原文片段」验证，这是本报告证据等级的一处限制。

---

## 1. 高校赛

### 1.1 MoeCTF 2026（西安电子科技大学 / XDSEC）
- **赛事锚点**：XDSEC 年度新生赛，往届窗口约 8 月上旬 ~ 10 月上旬（2025：2025-08-09 ~ 10-09，4696 报名队）。2026 场次**具体时间未取到**。
- **官方源**：GitHub 组织页已出现 **`XDSEC/MoeCTF_2026`**（描述 "MoeCTF 2026 challenges and writeups."，最后更新 2026-06-25，0 star / 0 fork）→ 疑似**先建空仓**；`raw.githubusercontent.com/XDSEC/MoeCTF_2026/main/README.md` **404**，页面正文也抓不到。✅ 仓库存在：[github.com/XDSEC](https://github.com/xdsec)、[XDSEC/MoeCTF_2026](https://github.com/XDSEC/MoeCTF_2026)
- **难题清单**：**搜不到**（2026 题解/官方 WP 未公开）。往届结构参考 [XDSEC/MoeCTF_2025](https://github.com/XDSEC/MoeCTF_2025)（`official_writeups/` + `writeups/`）
- **高价值 WP（2025 基线）**：[MoeCTF2025-WEB-WP（Suzen，23 关）](https://yschen20.github.io/2026/02/04/MoeCTF2025-WEB-WP/)、[CopperKoi WebWP.md（官方仓内）](https://github.com/XDSEC/MoeCTF_2025/blob/main/writeups/CopperKoi/Web/WebWP.md)
- **顺带**：同组织 **`XDSEC/miniLCTF_2026`**（Java，11 fork，2026-05-15 更新）已存在 —— 2026 年**已办**的西电小赛，WP 未单独检索。
- **盲区？**：面向零基础新生，**整体不在盲区**。

### 1.2 GeekGame 2026（北大 6th PKU GeekGame / 京华杯）
- **赛事锚点**：往届为 10 月中下旬一周制（5th = 2025-10-17 ~ 10-24，北大+清华合办）。**2026 场次：搜不到**。
- **官方源**：`https://github.com/PKU-GeekGame` **只有到 `geekgame-5th`（2025-10-28 更新）**，无 `geekgame-6th`；`geekgame.pku.edu.cn` 首页 fetch 取不到正文 → **2026 届公开材料尚未出现（未办 / 未公开）**。
- **难题清单**：**搜不到**（2026 无题）
- **参考（2025 难题类型）**：`北清问答 tutorial-trivia`（多阶段情报+OTA 分词，[illusion.blog 复盘](https://illusion.blog/blog/geekgame-2025/)）、`股票之神`（模拟盘自动化）、`枚举高手的 bomblab 审判`；全部选手 WP 在 [geekgame-5th/players_writeup](https://github.com/PKU-GeekGame/geekgame-5th)
- **盲区？**：GeekGame 历届最像盲区的是 **Algorithm 方向 + 全自动 agent 题**（2025 已有选手全程用 Codex CLI 端到端解题，[players_writeup/2407](https://github.com/PKU-GeekGame/geekgame-5th/tree/master/players_writeup/2407)）。2026 无题可标。

### 1.3 BaseCTF 2026（高校联合新生赛）
- **赛事锚点**：官方站 `basectf.fun`，定位「高校联合新生赛」，赛制多元（AWDP/AWD/渗透/应急）。往届有 2024（Week1-4+Fin）；**2026 场次：搜不到**（直连 DNS 失败；搜索只回 2024 内容与一篇 2025-04-30 的 `BaseCTF Week 1 WP`）。
- **官方源**：**搜不到 2026 题包/题解仓**；2024 题目列表仍挂 [basectf.fun/2024/challenges.html](https://www.basectf.fun/2024/challenges.html)（仅搜索快照可见）。
- **难题清单**：**搜不到 2026**。2024 进阶点可参考：`copper`、`LSB/MSB Oracle Attack`、`md5 长度拓展`、`two_squares/discrete_log`（[saga131 复盘](https://saga131.github.io/2024/12/13/2024BaseCTF%E5%A4%8D%E7%9B%98/)、[G3rling Week3/4](https://g3rling.top/325)）
- **盲区？**：主打新生入门，**不在盲区**；仅 `[Fin]` 级偶发格/Oracle 触边。

### 1.4 NewStar CTF 2026
- **赛事锚点**：周赛制（Week1~Week5 左右），与 MoeCTF / SHCTF / 0xGame 同期「一周一堆」并行。第三方检索结果里作者原话："最近没什么正式比赛，都是入门赛，有 moectf、newstar、SHCTF、0xGame …… 一周一堆制" → **2026 场次已办**。
- **官方源**：`newstar.wiki/wp/` 官方 WP 页**只列到 2025 与 2024**，2026 未上架（[newstar.wiki/wp/](https://newstar.wiki/wp/)，页面 JS 渲染取不到正文，结论来自搜索快照）。**官方 2026 题解：搜不到**。
- **难题清单**：只能从第三方回收站取，**低可信**（kuazhi / zeeklog 疑似 AI 聚合，且题目名与 NewStarCTF 2023 高度重合，年份可能错）。回收站题名：`multi-headach3`、`strange_login`、`宇宙的中心是 php`、`黑客小W的故事(1)`、`我真得控制你了`、`别笑，你也过不了第二关`、`DD加速器`、`白帽小K的故事(1)`、`小E的管理系统`、`ez-chain`、`mygo!!!`、`小E的秘密计划`、`mirror_gate`、`who'ssti`（[博客园 clnchanpin](https://www.cnblogs.com/clnchanpin/p/19236997)、[zeeklog](https://zeeklog.com/newstar-ctf-web-ti-jie-zheng-li)）。考点：目录泄露 / HTTP 头与方法绕过 / SQLi / SSTI / SSRF / Git-.DS_Store 泄露。
- **盲区？**：**无**（整体基础到中等）。

### 1.5 SHCTF 2026（第三届山河CTF）
- **赛事锚点**：**2026 年 2 月**（WP 集中于 2026-02-12 ~ 02-14；分 Phase1/2/3）。规模未取到。
- **官方源**：官方 WriteUp 由 **g0ubu1i** 代写（作者原话见 [CN-SEC hash1-3 WP](http://cn-sec.com/archives/5075583.html)）；**官方题解仓 URL 搜不到**。

| 题名 | 分类 | solves/难度 | 一句话考点 | WP链接 | 盲区? |
|---|---|---|---|---|---|
| Ring0 VM Labyrinth | Pwn/RE | 阶段3，未取到 | **内核态 + 自研 VM** 迷宫 | [v1c0 博客园](https://www.cnblogs.com/v1c0/p/19615900) | ★ **内核 + 自研VM高级玩法** |
| LicenseVerifier | RE | 阶段2 | 程序内实现 `SystemKernel` 自研 VM，`sys.config` 双层加密字节码（OP_PUSH/XOR/ADD/…/HALT） | [v1c0](https://www.cnblogs.com/v1c0/p/19615900) | ★ **自研VM（字节码解密+还原）** |
| hash1 / hash2 / hash3 | Crypto | 3 题 | MD5 已知碰撞对 / hashclash 生成碰撞 / 前缀不同的碰撞明文（pwntools 交互） | [CN-SEC](http://cn-sec.com/archives/5075583.html) | 不在盲区（冷门工具链） |
| ez-ping | Web | 阶段1 签到 | `exec` 命令注入 + 过滤绕过（`less /fl?g`） | [CN-SEC 汇总](https://cn-sec.com/archives/5019050.html) | 无 |
| 上古遗迹档案馆 | Web | 阶段1 | updatexml 报错注入 | 同上 | 无 |
| Go WAF 绕过 | Web | 阶段2 | 大小写绕过 WAF | [zeeklog 汇总](https://zeeklog.com/shctf-3rd-web-bu-fen-writeup) | 无 |
| Eazy_Pyrunner / JSF*ck / calc f**k! | Web | 阶段1 | Python 审计钩子劫持、JSFuck、表达式沙箱 | 同上 | 无 |
| ezAI | Misc | 阶段2 | **`@modelcontextprotocol/server-filesystem` 权限配置缺陷 → 越权读 /root + webshell 提权到 root** | [小志z 详解](https://blog.x-z-z.com/article/2026-02-12-22-01.html) | ★ **多组件链（AI/MCP 组件链）** |
| Mini Blog / kill_king / 竞争条件 | Web | 阶段2 | 反序列化、SQL 存储过程信任参数、竞态 | [CN-SEC Web(一)](https://cn-sec.com/archives/5038220.html) | 无 |

- **高价值 WP**：v1c0（RE/VM 最全）、小志z（MCP 提权）、CN-SEC 三篇（Web 全量）。

### 1.6 HGAME 2026（Vidar-Team）
- **赛事锚点**：**2026 年 2 月**（Week1/Week2；WP 日期 2026-02-16 ~ 03-06）。
- **官方源**：✅ **`github.com/vidar-team/HGAME2026_Writeup`**（多篇 WP 引用：[CN-SEC Misc 复盘](http://cn-sec.com/archives/5058936.html)、[glzjin Week2 思路](https://www.zhaoj.in/read-9175.html)）

| 题名 | 分类 | solves/难度 | 一句话考点 | WP链接 | 盲区? |
|---|---|---|---|---|---|
| [REDACTED] | Misc/Forensics | 偏难 | **PDF 增量更新**：两次 `startxref`，只删 Pages 引用未删对象 → 解压孤儿页内容流 + `ToUnicode` 翻译（或 `pdfresurrect -w`）取第 4 段 | [CN-SEC](http://cn-sec.com/archives/5058936.html) | ★ **取证多阶链** |
| Invest on Matrix | Misc | 需花分买 hint | **二维码切 25 块，hint 给子块扁平化位串按需购买后重建**（作者只买 20 块/242 分） | 同上 | ★ 取证/编码多阶（信息不完备求解） |
| Vidar Token | Misc/链上 | 偏难 | **链上数据可读性**：不登录从合约存储/事件读数据；含「虚拟浏览器钱包」REvenge 子题 | [CN-SEC](http://cn-sec.com/archives/5058936.html)、[二十一画生](https://p4v31-21.github.io/posts/HGAME-2026-WP/) | ★ **浏览器/链上协议** |
| shiori不想找女友 | Misc | 中等 | PNG 逐点采样（步长 7×7）重建 + Alpha 全 0 透明图还原 | [CN-SEC](http://cn-sec.com/archives/5058936.html) | 无 |
| Signal Storm | Misc/RE | 偏难 | 流密码 + HMAC；**Windows 驱动 `GATE_Driver` IOCTL(0x222xxx) + 客户端 AES/Nonce/HMAC 协议复现** | [c0d4.ink LabLog](https://c0d4.ink/posts/hgame2026/) | ★ **内核/驱动 IOCTL + 硬件协议** |
| Week2 Pwn（off-by-null 那道） | Pwn | 难 | **off-by-null → chunk overlapping，safe-linking + House of Einherjar + Obstacle，exit 劫持** | [gm7 复现](https://www.gm7.org/archives/53644) | ★ **堆进阶（House 系列）** |
| Heap1sEz | Pwn | 中等 | **自制 malloc（sbrk 语义）早期漏洞** | [CrystaRin](https://crystal.stellalyr.ink/2026/02/20/HGAME-2026-Writeup/) | 边缘（自定义分配器） |
| Crypto（高位泄露 + 维吉尼亚） | Crypto | 中等 | `small_roots` 已知高位泄露；密钥循环左移 2 字节的坑 | [博客园 chen_xing](https://www.cnblogs.com/chen-xing-zzu/p/19620520) | 不在盲区 |
| 《文文。新闻》 | Misc/Web | 难 | **任意文件读取源码 + 请求走私**（从 `vite.config.js` 配置错误找入口，读 http_parser 推原理） | [rightevil](https://rightevil.github.io/hgame%202026/) | ★ **协议走私** |
| 打好基础 | Misc | 签到 | base100 → base92 → 多重编码（随波逐流一把梭） | [CN-SEC](http://cn-sec.com/archives/5058936.html) | 无 |

- **高价值 WP**：[玫幽倩 Misc 全手写复盘（15k 字）](https://mei-you-qian.github.io/2026/03/04/HGAME_2026wp/)、[rightevil hgame 2026](https://rightevil.github.io/hgame%202026/)、[林林杂语](https://www.xiaozonglin.cn/hgame-2026-writeup/)。

### 1.7 VNCTF 2026（招新赛）
- **赛事锚点**：**2026 年 1 月底 ~ 2 月初**（WP 日期 2026-02-02 起）。选手反馈「招新赛却都是中等题，多题爆零」。
- **官方源**：**搜不到**官方题解仓。

| 题名 | 分类 | solves/难度 | 一句话考点 | WP链接 | 盲区? |
|---|---|---|---|---|---|
| vm-syscall | Pwn/RE | 偏难 | 给一个受控 `syscall`，rax 结果落回 **VM 的 r1 寄存器** → `shmget+shmat` 申请可写内存写 `/bin/sh` 再 `execve` | [a1b2rt](https://a1b2rt.cn/archives/vnctf-2026) | ★ **自研 VM 高级玩法** |
| ez_iot | Misc/硬件 | 难点 | `capture.raw` = 1489×263B 定长帧；识别 **802.11 Action 帧 + Vendor Specific IE（OUI 18:fe:34 = Espressif）= ESP-NOW**；固件符号表找 `AES_KEY`，AES-128-CBC 解分片，`frag_id` 回卷判多轮重发 → 补 `frag_id=543` 重组 PNG | [yhalo WP](https://yhalo.cn/900/vnctf2026-wp-by-yhalo/) | ★ **硬件/RF（无线协议解析）** |
| V(N)SHELL | Misc/取证 | 5 问链 | webshell 流量分析：stage1 文件名、监听 IP:port、加密方式、指令链逐问还原（纯 TCP 流里剥 HTTP） | [2hi5hu](https://2hi5hu.cn/posts/vnctf-2026/) | ★ **取证多阶链** |
| MyMnemonic | Misc/链上 | 偏难 | **区块链钱包种子（BIP39 mnemonic）恢复** | 同上 | ★ 链上/浏览器钱包 |
| Schnorr | Crypto | 中等 | Schnorr 证明者 **nonce 复用**（`init_seed` 固定、每次连接 counter 归零）→ 两次会话 x=1/x=2 差分即得私钥 | [yhalo](https://yhalo.cn/900/vnctf2026-wp-by-yhalo/)、[Estelle](https://estelle.xin/2026/03/20/2026-VNCTF-crypto-writeup/) | 不在盲区（套路要认） |
| NumberGuesser | Crypto | 中等偏难 | 624 个 32bit hint（MT19937）→ 同 PRNG 再 twist 出 128bit key，AES-CBC，iv=seed*2 → 已知 flag 头局部爆破 seed | [Estelle](https://estelle.xin/2026/03/20/2026-VNCTF-crypto-writeup/) | 不在盲区 |
| HuntingAgent | Web/AI | 面向 agent | 多 Agent 代码审计工具（User/Coordinator/StaticAnalysis/SkillAgent），提示「Agent 间通信吞上下文，多试几次」→ 实际是**打 AI 工具链本身** | [Himekawa](https://himekawa.top/2026/02/vnctf2026-huntingagent/) | ★ **AI/多组件链（LLM 工具链）** |
| Signin / Markdown2world / I really really really | Web | 中等 | data 协议短写 `data;,` 绕长度限制 / **Pandoc EPUB resource-path 把 /flag 打进产物** / Python 沙箱逃逸借 Unicode 绕过滤 | [zeeklog 汇总](https://zeeklog.com/vnctf-2026-web-ti-jie-zheng-li)、[zeeklog 4 题](https://zeeklog.com/vnctf-2026-web-bu-fen-wpwu-javafan-xu-lie-hua-6) | 边缘（Pandoc 属多组件链） |

- **高价值 WP**：yhalo（Crypto+Misc，含完整脚本）、Estelle（Crypto 三题）、a1b2rt（pwn）。

### 1.8 0xGame 2026（X1cT34m，南邮）
- **本地已有留档 `work/oxgame-2026`，42/46** —— 按任务要求**不重复搜集**。
- 官方往届仓：[X1cT34m/0xGame2025](https://github.com/X1cT34m/0xGame2025)、[X1cT34m/0xGame2023](https://github.com/X1cT34m/0xGame2023)（`0xGame2026` 仓本轮未单独验证）。

### 1.9 N1CTF 2026 / N1CTF Junior 2026（Nu1L）
- **赛事锚点**：N1CTF 由 Nu1L 出题（[ctftime/240](https://ctftime.org/ctf/240/)）；2026 线路以「N1CTF Junior 2026 1/2」（上半场）出现，出题人在 `enoch.host` 写了出题小记。**官方 2026 仓未取到**（`Nu1LCTF` 组织页只有 2018-2023）。
- **⚠ 命名歧义（记录不强行合并）**：`a1b2rt.cn` 标题是 **"N1CTF-2026-(1/2)"**，题集（Onlyfgets / ez_canary / f0rmat_o2_img）与 [ctfiot "N1CTF Junior 2026 1/2 pwn"](https://www.ctfiot.com/294826.html) 完全一致 → 极可能同一批题。本报告按「2026 年 N1CTF（Junior 上半场）」记。

| 题名 | 分类 | solves/难度 | 一句话考点 | WP链接 | 盲区? |
|---|---|---|---|---|---|
| Onlyfgets | Pwn | 入门 | `fgets(s, 500)` 栈溢出，ret2libc/ROP | [ctfiot](https://www.ctfiot.com/294826.html)、[a1b2rt](https://a1b2rt.cn/archives/n1ctf-2026--1-2) | 无 |
| ez_canary | Pwn | 中等 | fork 5 次 → 分次泄 libc→stack→canary 再 ROP | [a1b2rt](https://a1b2rt.cn/archives/n1ctf-2026--1-2) | 无 |
| （malloc 未查返回值那道） | Pwn | 偏难 | malloc 未查返回值 → 一次「写 1 个 \x00」机会；泄堆/libc 后打 unlink → chunk 向前合并重叠 | 同上 | ★ **堆进阶** |
| f0rmat_o2_img | RE/Pwn | 偏难 | 格式化字符串 + 镜像逻辑，构造栈返回控制 rbp/rsp 回 main | 同上 | 边缘 |
| notes（Junior Web） | Web | 出题人自述「差点零解」 | **笔记导出 `filename` 直进 `Content-Disposition` → Python `http.server.send_header` CRLF 注入** + admin bot 窃 flag | [enoch.host 出题小记](https://enoch.host/archives/n1ctf-junior-2026-1-2) | ★ **协议走私 / 多组件链（response splitting + bot）** |
| 注册绕过（Junior Web） | Web | 中等 | Unicode（U+0131）替 `i` + `\x01` 控制字符插进 admin + 制表符替空格，绕 `toLowerCase().includes("admin")` | [ctfiot WEB 篇](https://www.ctfiot.com/294851.html) | 无（Unicode 归一化绕过是冷门点） |

### 1.10 湖湘杯 2026
- **搜不到 2026 场次**。检索命中的最新为第七届（2021）。2026 年湖南方面的结果指向的是**另一条赛事线「网安湘军杯 2026（第四届）」**（精英赛/新秀赛，2026-05-24 初赛、05-31 决赛于湖南信息学院，赛制为**漏洞挖掘实战**而非 CTF，来源 [CSDN 梳理](https://blog.csdn.net/2401_84466227/article/details/161084988) —— UGC 站，**低可信，仅作线索**）。
- 结论：**湖湘杯 2026 未查到公开 WP**（可能停办/并入其他赛事）。

### 1.11 祥云杯 2026
- **搜不到 2026 场次**。可查最后一届是**第三届「祥云杯」暨吉林省第五届大学生网络安全大赛（2023-09）**（[i春秋赛事页](https://www.ichunqiu.com/competition/detail/319)、[腾讯云社区落幕稿](https://developer.cloud.tencent.com/news/1184680)，825 队/2864 人）。往届 WP：[X1cT34m 第三届](https://ctf.njupt.edu.cn/archives/831)、[Wankko Ree S3 2022](https://wkr.moe/ctf/833.html)。
- 结论：**祥云杯 2026 未查到公开赛事/WP**（2024 起似未续办）。

### 1.12 巅峰极客 2026（破阵·巅峰 2026 / 破阵阁系列）
- **⚠ 证据分级：部分只用聚合站支撑，标为低可信线索**。
- **赛事锚点**：`破阵·巅峰 2026` 被描述为 **48 小时线上赛，24 题**（Web/Misc 占近半），约 **2026-08**，来自 [codechina.net（代码聚汇网，疑 AI 聚合）](https://codechina.net/article/weixin_33935636/395157) —— **只当线索**。
- 同 IP 系列：**破阵阁·网安淬锋公开赛决赛（2026-02）** 与 **2026 破阵试炼初赛**，这两条有**个人博客实测 WP**（可信度高）。

| 题名 | 分类 | solves/难度 | 一句话考点 | WP链接 | 盲区? |
|---|---|---|---|---|---|
| 临时工坊 | Web | 中等（低可信源） | 源码泄露 → `preview.php?file=` 文件包含 → php://filter 读源码 → flag | [codechina（低可信）](https://codechina.net/article/weixin_33935636/395157) | 无 |
| 质数之舞 | Crypto | 中等（低可信源） | RSA 公因数攻击 | 同上 | 无 |
| 「这个笔记真的安全吗？」 | Web | 难 | **Next.js 那个 CVSS 10.0 漏洞**（对应 **CVE-2025-55182 / React Server Components 反序列化 RCE**），开源工具一把梭 | [rightevil](https://rightevil.github.io/%E7%A0%B4%E9%98%B5%E9%98%81-%E5%B7%85%E5%B3%B0%E8%B5%9B/)、[v1c0](https://www.cnblogs.com/v1c0/p/19593167) | ★ **真实 CVE 的完整利用链** |
| 内部监控暴露 | Web/应急 | 难 | 信息收集 → MantisBT **CVE-2019-15715** RCE → 后渗透 | [v1c0](https://www.cnblogs.com/v1c0/p/19593167) | ★ **真实 CVE 完整链 + 应急响应** |
| Secure File Viewer | Web | 中等 | 文件读取 + **`%0Fflag%0Etxt`（转义绕过）** | [v1c0](https://www.cnblogs.com/v1c0/p/19593167) | 边缘（parser differential 味道） |
| 寻迹烟海 / 综合挑战 | Misc/Pentest | 中等 | SM3 哈希爆破、DNS 出带、WordPress SQLi getshell、内存取证、流量分析、应急响应清后门 | [CN-SEC 决赛 WP](https://cn-sec.com/archives/5000393.html)、[gm7 全解](https://www.gm7.org/archives/41057) | 边缘（取证多阶） |
| JWT 伪造 + 内存漏洞（K8s 微服务模拟） | Web/Pwn | 难（低可信源） | 「模拟 K8s 微服务架构下的 JWT 伪造 + 内存漏洞利用」 | [codechina（低可信）](https://codechina.net/article/weixin_42525738/365648) | ★ **k8s + JWT**（**无法用一手源验证，按未证实处理**） |
| 2026 破阵试炼初赛 | Web | 中等 | 弱口令、`webshell 被删除了`、`激进的开发者`、`安全牛的 ERP`、`遗忘的调试信息` 等 8 题 | [叁玖の小博客](https://www.sanjiuctf.com/?p=2318) | 无 |

---

## 2. XCTF 第十届国际联赛 2026 分站赛

（规则：冠军直进总决赛，其余按积分竞争席位；第十届总决赛时间地点待定。来源：[LilacCTF 2026 官宣（微信公众号）](https://mp.weixin.qq.com/s/iRdsggb64MaOWNN34RNL4A)、[ACTF 2026 落幕稿](https://www.gm7.org/archives/100348)）

### 2.1 LilacCTF 2026 —— 第十届首站（哈工大 Lilac）
- **赛事锚点**：**2026-01-24 09:00 ~ 01-26 09:00**（48h，线上，全球开放）；冠军 8000 元 + 总决赛名额。**Top10 总分已知**（1 Project Sekai 12499.84 / 2 XMCVE-Polaris 12032.17 / 5 SU / 6 W&M）。
- **官方源**：官方 WP（Notion）`https://lilachit.notion.site/LilacCTF-2026-Official-WriteUp-2f44c775ef0e80ba8398f120cd4c59d1`（经 [c1oudfl0w0 引用](https://c1oudfl0w0.github.io/blog/2026/01/24/LilacCTF-2026/)）；比赛站 `lilacctf.xctf.org.cn`。

| 题名 | 分类 | solves/难度 | 一句话考点 | WP链接 | 盲区? |
|---|---|---|---|---|---|
| nestDLP | Crypto | 全赛最难题之一 | **Hensel lifting（牛顿迭代/p-adic）+ 大未知数格规约**（576bit 目标 vs 384 组 padding） | [Misay 37k 字](https://www.zt2misay2.cn/2026/01/28/LilacCTF2026/) | ★ **格进阶 + 高阶数论** |
| myBlock | Crypto | 难 | 分组密码类构造 + 格（出题人自述有非预期解、AI 爆破） | [Swizzer（出题人）](https://blog.swizzer.cc/blog/2026-lilacctf-writeup) | ★ **格/自研构造** |
| myRSA | Crypto | 中等偏难 | 出题人自述「很多非预期 + AI 暴力」 | [Swizzer](https://blog.swizzer.cc/blog/2026-lilacctf-writeup) | 边缘 |
| NoisyForest | Crypto | 难 | 大量噪声下的格（knapsack 处理） | [Misay](https://www.zt2misay2.cn/2026/01/28/LilacCTF2026/) | ★ 格 |
| C++++ | RE | 中等偏难 | 调试定位核心逻辑 → 识别 **Twofish** → 从内存 dump S-box/MDS 表 + 逆 key schedule 写完整解密器 | [XMCVE](https://blog.xmcve.com/2026/01/27/LilacCTF-2026-Writeup/) | 边缘（自实现分组密码） |
| JustROM | RE | 难 | **裸 ROM 机器码**：靠 `9D E3 BF A0`(save)/`81 E8 00 00`(restore) 认出 **SPARC**；Ghidra 反编译；识别 **8 轮 ChaCha**（非标准 20 轮）+ 大端 key | [XMCVE](https://blog.xmcve.com/2026/01/27/LilacCTF-2026-Writeup/) | ★ **自研/裸机 VM 类（把 ROM 当 VM）** |
| ezPython | RE | 中等偏难 | PyInstaller 解包（魔数被删）→ **`crypto.py` 的 `a85decode` 运行时用 `marshal` 补丁改写 `myalgo.MX` 的字节码与操作码（SMC）** → 还原补丁后的 XXTEA | [XMCVE](https://blog.xmcve.com/2026/01/27/LilacCTF-2026-Writeup/)、[Eleven](https://imconfident11.github.io/2026/01/26/LilacCTF2026/) | ★ **自研 VM 高级玩法（解释器自改字节码）** |
| NineApple | RE | 难 | **iOS App Bundle / Mach-O + Swift 手势锁**：权重数组 + 33 target key + 路径→字符映射表反解 | [XMCVE](https://blog.xmcve.com/2026/01/27/LilacCTF-2026-Writeup/) | 移动端 → **只记题名，不深挖** |
| Path / Path A | Web | 难（两阶段） | **Windows 路径穿越**：stage1 读 `C:\token\access_key.txt`，stage2 用 token 打 `172.20.0.10` 取 flag.txt | [claustra01](https://writeups.claustra01.net/lilac-ctf-2026/) | ★ **多组件链（跨容器两阶段）** |
| keep / CheckIn / safe-sql / Nailong / Your GitHub, mine | Web | 中等 | 综合 Web；`safe-sql`、`Nailong` 在两篇里标 Unsolved → 偏难 | [雲流](https://c1oudfl0w0.github.io/blog/2026/01/24/LilacCTF-2026/)、[Zsm](https://www.zhuangsanmeng.xyz/posts/lilacctf2026/) | 无 |

- **高价值 WP**：① [XMCVE 整篇（全部 RE 反编译与 exp）](https://blog.xmcve.com/2026/01/27/LilacCTF-2026-Writeup/)；② [Misay（Crypto 全题解 + 格构造）](https://www.zt2misay2.cn/2026/01/28/LilacCTF2026/)；③ [Swizzer 出题人视角（含非预期解）](https://blog.swizzer.cc/blog/2026-lilacctf-writeup)；④ [c1oudfl0w0（含官方 Notion 链接）](https://c1oudfl0w0.github.io/blog/2026/01/24/LilacCTF-2026/)。

### 2.2 SUCTF 2026（SU 战队）
- **赛事锚点**：**2026-03-14 ~ 03-16**（SU 自述「今年 2-3 月办 XCTF 分站」）；**共 41 道题**（官方仓 README 明写）。Top10 已知（1 F1ux 16940）。
- **官方源**：✅ **`github.com/team-su/SUCTF-2026`** —— 「GitHub 友好最小可复现集」，结构 `attachments/ env/ sourcecode/ writeup/ exp/`，附归档与复现约定。

| 题名 | 分类 | solves/难度 | 一句话考点 | WP链接 | 盲区? |
|---|---|---|---|---|---|
| SU_Lock | RE/Pwn | 难 | **Inno Setup 解包（密码 `suctf`，`innounp -x -m -psuctf`）→ Rust 二阶段 RC4 解出 `screenlock.exe` + `encryption.sys`；用户态 11 轮 XXTEA → `DeviceIoControl` → 驱动 `0x222004/0x222008` IOCTL + `ExecuteVmScript` 小 VM 比对** | [XMCVE](https://blog.xmcve.com/2026/03/17/SUCTF2026-Writeup/) | ★★★ **内核/驱动 IOCTL + 自研 VM（三项全中）** |
| SU_West | RE | 难 | x64 PE **81 轮校验**，round→layer 双表调度；目标常量在层表内可静态提取，逆三层状态混淆 + **Frida 逐轮读 `state[0]`** 逆推 81 个输入 | [XMCVE](https://blog.xmcve.com/2026/03/17/SUCTF2026-Writeup/) | ★ **RE 工程化（Frida 状态捕获）** |
| SU_easygal | RE | 中等偏难 | Unity IL2CPP：`resources.assets` brace-matching 抽嵌入 JSON；**60 节点 × 二选一 (weight,value)，DP 求 `weight<=132 && value==322` 唯一真结局路径**，再 `md5(markers)` 出 flag | 同上 | ★ **RE + 算法（DP 建模）** |
| SU_flumel | RE | 难 | Flutter APK 内 **`libjunk.so`** 导出符号 `qk9v`；从 `cache.snap.bundle` + lib 常量按 FNV-1a/CRC 派生 key/iv 解 AES-CBC 目标密文 | 同上 | 移动端（Android）→ **只记题名** |
| SU_LightNovel | Misc/Forensics | 难 | **域流量取证**：NTLMv2 hash 爆破 + Kerberos + **TaskSchedule** 三类流，`tcp.stream` 分流还原 | [Z3n1th](https://z3n1th1.com/2026/03/suctf2026-writeup/) | ★ **取证多阶链（AD/域）** |
| CyberTrack | OSINT | 娱乐向 | 弱技术门槛、强参与感的 OSINT | [出题人 Mnzn](https://mnzn.me/archives/suctf2026) | 无 |
| SU_Signin / SU_Artifact_Online | Web | 中等 | 出题人设计思路（含「AI 太强，故意加难度」的取舍讨论） | [2hi5hu](https://2hi5hu.cn/posts/suctf-2026/) | 无 |
| 选手侧 20 题 WP | 全 | — | "We solved 20 challenges across 5 categories" | [hax1ng/suctf-2026-writeups](https://github.com/hax1ng/suctf-2026-writeups) | — |

- **高价值 WP**：① XMCVE 整篇（RE 四题，含全部脚本）；② Z3n1th（域流量 + 另一路 RE）；③ [2hi5hu 出题人视角](https://2hi5hu.cn/posts/suctf-2026/)。

### 2.3 ACTF 2026（浙江大学 AAA 战队）
- **赛事锚点**：**2026-05-10 01:00 ~ 05-11 01:00 UTC**（[ctftime/event/3266](https://ctftime.org/event/3266/)）；**610 支战队 / 4152 人次，225 队签到**；**26 道题**；冠军 dda_com 9343 分解 25 题。**官方特别加入「真实嵌入式设备」题目**。来源：[ACTF 2026 落幕稿](https://www.gm7.org/archives/100348)（同时见于 [ZONE.CI](https://zone.ci/secarticles/wx/532137.html)，为官方通稿转载）+ [ctftime](https://ctftime.org/event/3266/) 一手赛事库。
- **官方源**：✅ **`github.com/team-s2/ACTF-2026`**（描述含 XCTF 合作、赛宁技术支持、先知与智谱赞助）。

| 题名 | 分类 | solves/难度 | 一句话考点 | WP链接 | 盲区? |
|---|---|---|---|---|---|
| Pandora | Crypto | 全赛最难之一 | **二次域/类群密码学**：`QuadraticField(-p)`、`maximal_order`、ideal→quadratic_form→`reduced_form()`；用 **Integral Diophantine approximation 造格**；再用 **Coppersmith/Howgrave-Graham 恢复已知高位的因子**（作者原话：朴素 `small_roots` 直接 OOM，需压上界重构格） | [Misay（全题解）](https://www.zt2misay2.cn/2026/05/12/ACTF2026/) | ★★★ **格进阶 + Coppersmith 多变量 + 类群** |
| ArrAnge in Asceding | Crypto | 很难 | **CKKS 同态加密（TenSEAL/SEAL）**：远端给 128 维 CKKS 密文 + galois.key/公钥，要求**在密文上直接算排序 rank**；Chebyshev+minimax 拟合符号函数，再借 Galois 旋转把向量扩成矩阵把比较降到 O(1) | [Misay](https://www.zt2misay2.cn/2026/05/12/ACTF2026/) | ★★★ **ZKP/SHE 类进阶（FHE 同态计算）** |
| *OhMyCaptcha | Crypto | 难 | 多 Agent 验证码沙箱（`SandboxService`，e=5、`isPrime(手机号)`）+ **AES/背包格**（作者自述「让沙箱输出 `f(cipher)`，`globals()[dir()[-2]]` 拿值」） | [Misay](https://www.zt2misay2.cn/2026/05/12/ACTF2026/) | ★ **背包格 + AI 多组件链** |
| inverse_pow | Crypto | 中等偏难 | **反转 PoW**：找 m 使 `str(2**n)[:len(str(m))] == str(m)` —— 化到「科学计数法小数部分」+ 步长轮转 + 递归截断 | [Misay](https://www.zt2misay2.cn/2026/05/12/ACTF2026/) | ★ 数论冷门（十进制前缀/对数逼近） |
| EasyVBox | Pwn | **1 解（仅 dda_com）** | 名字暗示虚拟化/沙箱边界（官方稿：Pwn 方向「EasyVBox 仅 dda_com 破解」） | [gm7 赛事稿](https://www.gm7.org/archives/100348) | ★ 虚拟化/沙箱逃逸类 |
| Rainbow7 唯一解的那道 Web | Web | **1 解** | 官方稿：「Rainbow7 斩获 Web 难题唯一解」 | 同上 | ★ 高难 Web |
| 嵌入式设备题（多道） | Misc/Pwn/RE | 难 | **真实嵌入式设备**入题（固件/射频/串口方向） | [gm7](https://www.gm7.org/archives/100348)、[ctftime](https://ctftime.org/event/3266/) | ★ **硬件/RF** |
| 12307 | Web | 难 | 读 Dockerfile：`/flag` 仅 root 可读但 `/usr/bin/base64` 被设 SUID；需借 `services/print_spooler/worker.py` 与 `railway_business.json` profile 走到 HGH 的 trusted settlement 改打印计划 | [ENOCH-lyn](https://enoch.host/archives/actf-2026-web) | ★ **多组件链（业务流编排 + 权限设计漏洞）** |
| 全题解（多方向） | 全 | — | F1ux 队内 WP（含 `inverse pow` / `OhMyCaptcha` / `Pand√ra` / `ArrAnge in Asceding`） | [ctfiot 307824](https://www.ctfiot.com/307824.html) | — |

- **高价值 WP**：① [Misay ACTF2026 全题解（Crypto 最详，一手）](https://www.zt2misay2.cn/2026/05/12/ACTF2026/)；② [ENOCH-lyn ACTF 2026 web](https://enoch.host/archives/actf-2026-web)；③ 官方仓 [team-s2/ACTF-2026](https://github.com/team-s2/ACTF-2026)。

### 2.4 RCTF / 其它分站（2026）
- **RCTF 2025**（福州大学 ROIS，2025-11-15 ~ 17，48h，4211 选手，Nu1L 夺冠）——属第十届早期分站：[宙飒天下](https://zhousa.com/archives/90926.html)、[RCTF 2025 落幕稿](https://www.zhousa.com/archives/91239.html)。
- **XCTF 2026 其余分站**：本轮**只确认到 LilacCTF（1 月）、SUCTF（3 月）、ACTF（5 月）三站**有公开 WP；其余分站未检索到 2026 场次 → **搜不到更多**（建议后续盯 `adworld.xctf.org.cn` 赛程页）。

---

## 3. 其它搜到的国内高校/民间赛（2026 年办过且有公开 WP）

### 3.1 阿里 CTF 2026（第四届 AliyunCTF）
- **赛事锚点**：**2026 年 1 月底 ~ 2 月初**（热身赛 2026-01-13；正赛 WP 2026-02-01 ~ 02-04）。SU 队第 10 名。
- **官方源**：[第四届阿里 CTF 官方 writeup](https://sechub.in/view/3171226)（sechub.in 聚合，未直连）；**未检索到官方 GitHub 仓**。

| 题名 | 分类 | 难度 | 一句话考点 | WP链接 | 盲区? |
|---|---|---|---|---|---|
| Fileury | Web/Java | 难 | **Apache Fury 反序列化**（`requireClassRegistration(false)`）→ `StoreableCachingMap` 任意路径写文件 → 绕黑名单；写入姿势（计划任务/LD_Preload/charsets.jar）全失败，最终用 **FastJson 技巧：开 `-verbose:class` 监控类加载定位未被加载的 JAR** | [SU 官方 WP](https://su-team.cn/post/alictf-su-2026-wu/) | ★ **真实组件链（反序列化 + 类加载绕过）** |
| pixelflow | RE | 难 | **Unity IL2CPP + ShaderVM**：断点在 `Shader$$Dispatch`，把 **shader 当 VM** 解指令 | [Ribom](https://ribombalt.github.io/ctf-writeup/2026/02/01/aliyunctf2026)、[Eleven](https://imconfident11.github.io/2026/02/02/alictf2026/) | ★★★ **「把构建/渲染工具当 VM」** |
| Backup Exec | Web/渗透 | 难 | FTP 匿名 + Microsoft RPC opnum 调用（DCSync 凭据泄露链） | [Mini-Venom](https://sechub.in/view/3171795)（聚合，低可信） | ★ 真实系统组件链 |
| easy login | Web | 签到但绕 | gemini-2.5-flash 卡住、gemini-3 一把出（作者原话） | [Ribom](https://ribombalt.github.io/ctf-writeup/2026/02/01/aliyunctf2026) | 无 |
| web-cutter / RAG 提示词注入 / Solana PDA 复用 | Web/AI/链上 | 难 | **RAG prompt injection**、**Solana 合约 PDA 复用**、MongoDB NoSQL 盲注劫持会话 | [Mini-Venom 汇总](https://www.gm7.org/archives/38900)（聚合，低可信） | ★ AI 注入 / 链上 |
| 热身赛题 | Misc | 中等 | 异常 IDAT 块（被改名 `F14G`）zlib 隐写 → 解出 wav → 频谱主频编码 | [2hi5hu](https://2hi5hu.cn/posts/actf-2026-warmup/) | 边缘（音频编码） |
| javaweb（多题） | Web/Java | 难 | Fury 反序列化 / AspectJ 链 / 写文件加载 JAR | [Godown](https://godownio.github.io/2026/03/19/alictf-2025-web-java/) | ★ 组件链 |

- **高价值 WP**：① [SU 官方 ALICTF2026 WP（Java 链最细）](https://su-team.cn/post/alictf-su-2026-wu/)；② [Ribom AliyunCTF2026](https://ribombalt.github.io/ctf-writeup/2026/02/01/aliyunctf2026)；③ [Eleven 逆向部分](https://imconfident11.github.io/2026/02/02/alictf2026/)。

### 3.2 强网杯 2026（第十届）
- **搜不到 2026 场次**。命中都是**第九届（2025-09 报名，2025-10 前后 WP）**：[CN-SEC 第九届初赛](https://cn-sec.com/archives/4597169.html)、[N0wayBack 2025](https://cn-sec.com/archives/4594063.html)、[W&M 2025](https://blog.wm-team.cn/)、[LamentXU 2025 web](https://www.cnblogs.com/LAMENTXU/articles/19156437)。
- 注：任务未点名强网杯，此处仅作「其它国内赛」补位并说明 **2026 未确认**。

### 3.3 御网杯 2026（第十届，河南省教育厅主办）
- **赛事锚点**：**2026 年 4 月 ~ 12 月**；往届规模（第九届）369 所院校 / 18178 名选手。来源：[御网杯官网公告](https://hncsisc.com/hncsisc/megagame.html)（一手，通知文号 教科技〔2026〕71 号）。
- 决赛 WP 线索（"决赛-数据安全-第十届御网杯网络安全大赛决赛 Writeup" 出现在 CN-SEC 侧栏），**本轮未取到正文**。

---

## 4. 汇总：本次标出的 ★ 盲区题（核心产出）

（**移动端/Android/ARM/iOS 一律不列入**，只记题名）

| 盲区类别 | 命中题（赛事 / 题名） | 难度信号 | 一手来源 |
|---|---|---|---|
| **内核深度利用 / 驱动 IOCTL / Ring0** | **SUCTF 2026 · SU_Lock**｜**SHCTF 3rd · Ring0 VM Labyrinth**｜**HGAME 2026 · Signal Storm**（`GATE_Driver` IOCTL + 协议复现） | 三题都是各自赛事的难点 | [XMCVE SUCTF](https://blog.xmcve.com/2026/03/17/SUCTF2026-Writeup/)、[v1c0](https://www.cnblogs.com/v1c0/p/19615900)、[c0d4.ink](https://c0d4.ink/posts/hgame2026/) |
| **协议走私 / 多组件链 / parser differential** | **N1CTF(Junior) 2026 · notes**（`Content-Disposition` CRLF 注入 + bot）｜**HGAME 2026 · 《文文。新闻》**（任意文件读 + 请求走私）｜**LilacCTF 2026 · Path A**（跨容器两阶段）｜**ACTF 2026 · 12307**（打印编排业务链）｜**破阵阁 · Secure File Viewer**（`%0Fflag%0Etxt`）｜**SHCTF · ezAI**（MCP server-filesystem 越权） | 多为各赛「难点/唯一解」附近 | [enoch.host](https://enoch.host/archives/n1ctf-junior-2026-1-2)、[rightevil](https://rightevil.github.io/hgame%202026/)、[claustra01](https://writeups.claustra01.net/lilac-ctf-2026/)、[ENOCH-lyn](https://enoch.host/archives/actf-2026-web) |
| **ZKP / SNARK / 格进阶（LLL 高级、Coppersmith 多变量）** | **ACTF 2026 · Pandora**（类群 + 造格 + Coppersmith 高位因子）｜**ACTF 2026 · ArrAnge in Asceding**（CKKS 同态排序）｜**ACTF 2026 · *OhMyCaptcha**（背包格）｜**LilacCTF 2026 · nestDLP**（Hensel lifting + p-adic + 大未知数格）｜**LilacCTF 2026 · myBlock / myRSA / NoisyForest** | 全是最难档 | [Misay ACTF](https://www.zt2misay2.cn/2026/05/12/ACTF2026/)、[Misay Lilac](https://www.zt2misay2.cn/2026/01/28/LilacCTF2026/)、[Swizzer](https://blog.swizzer.cc/blog/2026-lilacctf-writeup) |
| **自研 VM 高级玩法（把工具/链接器/运行器当 VM）** | **LilacCTF 2026 · ezPython**（`marshal` 运行时改字节码 + 改操作码 SMC）｜**LilacCTF 2026 · JustROM**（SPARC 裸 ROM + 8 轮 ChaCha）｜**VNCTF 2026 · vm-syscall**（VM 寄存器落 syscall 返回值）｜**SHCTF · LicenseVerifier**（`SystemKernel` 自研 VM + 双层加密字节码）｜**SUCTF · SU_Lock**（驱动内 VM）｜**阿里CTF 2026 · pixelflow**（ShaderVM）｜**SUCTF · SU_flumel**（Flutter native，偏移动） | 高频且多套组合 | 见上各行 |
| **k8s / Service Worker / 浏览器加密协议** | **破阵·巅峰 2026 · K8s 微服务 + JWT 伪造**（⚠**仅聚合站支撑，未证实**）｜**HGAME 2026 · Vidar Token**（链上/浏览器钱包）｜**VNCTF 2026 · MyMnemonic**（钱包种子恢复）｜**阿里CTF 2026 · Solana PDA**（低可信） | — | [codechina（低可信）](https://codechina.net/article/weixin_42525738/365648)、[CN-SEC](http://cn-sec.com/archives/5058936.html)、[2hi5hu](https://2hi5hu.cn/posts/vnctf-2026/) |
| **代码长度压榨（pygolf）** | **本轮未找到 2026 国内赛的 pygolf 题**（搜不到） | — | — |
| **硬件 / RF** | **VNCTF 2026 · ez_iot**（ESP-NOW / 802.11 Vendor IE + 固件 AES + 分片重组）｜**ACTF 2026 · 嵌入式设备题**（官方特别加入）｜**HGAME 2026 · Signal Storm**（驱动+协议） | 三场各自的高难点 | [yhalo](https://yhalo.cn/900/vnctf2026-wp-by-yhalo/)、[gm7 官方稿](https://www.gm7.org/archives/100348) |
| **取证多阶链** | **HGAME 2026 · [REDACTED]**（PDF 增量更新孤儿页）｜**VNCTF 2026 · V(N)SHELL**（5 问 webshell 流量）｜**SUCTF 2026 · SU_LightNovel**（域流量 NTLMv2+Kerberos+TaskSchedule）｜**HGAME 2026 · Invest on Matrix**（二维码分块购买重建） | 都是「多步才拿全 flag」型 | [CN-SEC](http://cn-sec.com/archives/5058936.html)、[2hi5hu](https://2hi5hu.cn/posts/vnctf-2026/)、[Z3n1th](https://z3n1th1.com/2026/03/suctf2026-writeup/) |
| **真实 CVE 的完整利用链** | **破阵阁（2026-02）· React Server Components CVE-2025-55182 RCE**（作者指出与 HKCERT 2025、CISCN 2025 长城杯 `redjs` 同 CVE）｜**破阵阁 · MantisBT CVE-2019-15715**｜**阿里CTF 2026 · Apache Fury 反序列化链** | 均为「一链到底」 | [v1c0](https://www.cnblogs.com/v1c0/p/19593167)、[SU](https://su-team.cn/post/alictf-su-2026-wu/) |
| **堆进阶（House 系列）**（补充类） | **HGAME 2026 Week2**（off-by-null → overlapping，safe-linking + House of Einherjar）｜**N1CTF 2026**（malloc 未查返回值 + unlink 向前合并） | 难 | [gm7](https://www.gm7.org/archives/53644)、[a1b2rt](https://a1b2rt.cn/archives/n1ctf-2026--1-2) |
| **移动端（只记题名）** | **SUCTF 2026 · SU_flumel**｜**LilacCTF 2026 · NineApple**｜**阿里CTF 2026 Android 恶意软件流量分析 + ShaderVM** | — | 见上 |

**盲区统计**：★ 题命中 **≈ 34 题**（按「题」去重），覆盖 8 类盲区中的 **7 类**；**唯一没找到的是「代码长度压榨（pygolf）」**。

---

## 5. 建议的下一步（按投入产出排序）

1. **优先啃 SUCTF 2026 官方仓 `team-su/SUCTF-2026`**：41 题最小可复现集 + `exp/` 齐全，是当前**唯一**能同时补「内核驱动 + 自研 VM + 域流量取证」的整仓素材（SU_Lock / SU_West / SU_LightNovel）。
2. **ACTF 2026 Crypto 三连（Pandora / ArrAnge / OhMyCaptcha）**：格进阶 + FHE 是盲区清洗的最大缺口；建议以 [Misay 全题解](https://www.zt2misay2.cn/2026/05/12/ACTF2026/) 为路线图。
3. **定时复查 MoeCTF 2026 / NewStar CTF 2026 / BaseCTF 2026**（三者 2026 官方 WP 本轮都没上架；空仓 `XDSEC/MoeCTF_2026` 是明确观察点）。
4. **验证 `破阵·巅峰 2026`**：目前只有聚合站，建议找该赛官网/主办方通稿，确认 k8s 那道题是否真实存在（盲区清单里唯一「k8s」命中项，可信度最低）。
5. **`xz.aliyun.com` 反爬**：要覆盖中国内 WP 需单独解决先知社区取源（本轮标「未取到」）。

---

## 附 A：本次「搜不到 / 未确认」清单（供上层核对，避免重复劳动）

- MoeCTF 2026 题解与官方 WP —— **搜不到**（仓存在但空）
- GeekGame 2026（北大 6th）赛事与 WP —— **搜不到**（组织页无 6th 仓）
- BaseCTF 2026 场次与 WP —— **搜不到**（只有 2024）
- NewStar CTF 2026 官方 WP —— **搜不到**（官方站只到 2025；第三方疑似 AI 聚合且年份可信度低）
- 湖湘杯 2026 —— **搜不到**（最新为第七届 2021）
- 祥云杯 2026 —— **搜不到**（最新为第三届 2023）
- 强网杯 2026（第十届）—— **搜不到**（只有第九届 2025）
- XCTF 2026 除 Lilac/SU/ACTF 之外的其余分站 —— **搜不到**
- 2026 国内赛 pygolf 题 —— **搜不到**
- 阿里 CTF 2026 官方 GitHub 仓 —— **搜不到**
- 御网杯 2026 决赛 WP 正文 —— **未取到**（只有标题线索）
- SHCTF / VNCTF / HGAME / 阿里 CTF 的**规模（队伍数）** —— **未取到**

## 附 B：不确定性与限制

- **未使用 `source_check`**（本环境未注册成功）→ 关键结论改用「fetch 原文 + 原文片段引用」验证；涉及 solves 数、队伍数、日期的数字均标注来源站点，未跨源核验的写「未取到」。
- **N1CTF 2026 与 N1CTF Junior 2026 上半场**是否同一场，**未证实**（题名一致 → 推断为同一批，已在正文标为推断）。
- **破阵·巅峰 2026（含 K8s 那道题）** 只有聚合站来源 → **未证实**。
- **NewStarCTF 2026 题名**来自疑似 AI 聚合站且与 2023 届重名 → **低可信**。
- 移动端/Android/ARM/iOS 题**只记题名**（SU_flumel、NineApple、阿里CTF Android 题），未深挖。
