# laneB — 2026 下半年 + 国内重点赛事搜集（广度索引）

> 生成：2026-10-06 ｜ 范围：操作者指定 17 场 ｜ 性质：**广度索引，不深读**
> 纪律：链接均来自「实测抓取」或「GitHub 搜索结果」；无来源的一律写「搜不到 / 未找到」，不编。

---

## 0. 证据来源与完整度

**实测路径**（本次 session 已落盘，可复查）：
- ctftime API：`work/wp-2026/raw/ctftime/api_2026H2.json`、`api_2026full.json`、`api_2025.json`
  （★ 任务给的 event id 全错：`/event/1077`=3kCTF-2020、`/event/95`=SIGINT CTF 2013。
  本文件用的是 **ctftime API 按赛事名实测出的真实 id**，见每场「ctftime」行。）
- ctftime 事件页 / tasks 页：`work/wp-2026/raw/ctftime/<场>_<id>_ev.html`、`_tasks.html`
- GitHub 搜索/仓库结果：`work/wp-2026/raw/gh/*.json`；官方 README：`work/wp-2026/raw/readmes/*`

**完整度分级**：

| 场次 | 官方源 | 解题数/难度 | 说明 |
|---|---|---|---|
| R3CTF 2026 | ✅ 已实测 | ✅ **完整解出矩阵**(RANK.md) | 最佳 |
| COMPFEST CTF 2026 | ⚠️ 无官方仓库 | ✅ **逐题 points+solves**(WP 仓库) | 佳 |
| D^3CTF 2026 | ✅ 官方 WP 仓库 | ✅ 逐题 points(ctftime) | 佳 |
| CSAW Quals 2026 | ✅ 官方仓库 | ✅ 官方难度标注(challenge-info) | 佳 |
| UIUCTF 2026 | ⚠️ 2026 未发布(404) | ❌ 无解出数 | 有 WP |
| L3akCTF 2026 | ✅ 官方仓库 | ❌ 无解出数(README 无) | 有 WP |
| jailCTF 2026 | ⚠️ 未找到官方仓库 | ❌ 无解出数 | 有冠军级 WP |
| ASIS Quals 2026 | ⚠️ 未找到官方仓库 | ❌ 无解出数 | 有 WP |
| SunshineCTF 2026 | ⚠️ 未找到官方仓库 | ❌ 无解出数(ctftime 无 points) | 有 WP |
| Pointer Overflow 2026 | ⚠️ 未找到官方仓库 | ❌ 无解出数 | 有 WP（长周期，进行中） |
| Codegate Finals 2026 | ❌ 搜不到 | ❌ 搜不到 | 几乎无公开物 |
| TFC CTF 2026 | ⚠️ 2026 未发布 | ❌ 搜不到 | WP 搜不到 |
| DefCamp D-CTF 2026 Quals | ❌ 搜不到 | ❌ 搜不到 | 基本无公开物 |
| PatriotCTF 2026 | ❌ **ctftime 2026 无此赛事** | ❌ 未找到 | 只找到 2025 |
| Securinets Quals 2026 | 🔒 未开赛 | — | 附 2025 名单 |
| HITCON CTF 2026 | 🔒 未开赛 | — | 附 2025 参考 |
| Hack.lu CTF 2026 | 🔒 未开赛 | — | 附 2025 名单+points |

> 未跑完的：PatriotCTF 未在 ctftime 2026 全年列表出现（323 场里 grep 无）；HITCON/Hack.lu/Securinets 只做了往届。其它 16 场均已实测。

---

## 1. R3CTF 2026 【国内·重点】

- **锚点**：2026-07-04 02:00 → 07-06 02:00 UTC ｜ ctftime 权重 **35.95** ｜ **424 队** ｜ Jeopardy（线上）
- **ctftime**：https://ctftime.org/event/3149/
- **官网**：https://ctf2026.r3kapig.com/
- **官方源**：✅ https://github.com/r3kapig/r3ctf-2026 （34 题 build/deploy 源码）
  - ★ `RANK.md` = 最终 top-50 + **逐题解出矩阵**；`CHALLENGE.md` = 题面/镜像/端口/资源清单

**难题清单**（解出数取自官方 `RANK.md`「solves among top 50」）：

| 题名 | 分类 | 解出数 | 一句话考点 |
|---|---|---|---|
| MineMaze | misc | **0** | 官图未上线/无人解出 |
| P1gROXY | web/proxy | 2 | 代理类 Web |
| rECp1cG | crypto | 2 | 椭圆曲线 |
| teRRibleRing | crypto | 2 | Ring-LWE（SageMath 离线） |
| someday | pwn | 2 | Windows QEMU/KVM 实例 |
| tap2pwn | pwn | 2 | Onetap v3 JS 引擎 RCE |
| Security Usage Intelligence | pwn | 4 | iOS pwn（Nebula 赞助，限时 3min） |
| r3chat | pwn | 6 | 信任伙伴 / 无点击利用 |
| r3reach | misc | 6 | 时间穿越型杂项 |
| NetShare | web/k8s | 8 | 每队一个 kind 集群 |
| definitely-not-a-web-chal | web | 8 | 名字骗人的 Web |
| Time Capsule | forensics | 8 | 取证/隐写链 |

**高价值 WP**：
- https://github.com/hax1ng/r3ctf-2026-writeups —— **季军**（17 题，含 rECp1cG/Whisper/r3chat/NetShare 全文利用；注：它写日期 3–5 July，与 ctftime 7/4–6 略差）
- https://github.com/r3kapig/r3ctf-2026 各题 `<chal>/solution/`（官方）
- https://github.com/r3kapig/writeup （r3kapig 通用 WP 库，188★）

---

## 2. L3akCTF 2026

- **锚点**：2026-07-31 18:00 → 08-02 18:00 UTC ｜ 权重 **34.47** ｜ **710 队** ｜ Jeopardy
  - ⚠️ 任务清单写的「7/10–12」与 ctftime 实测（7/31–8/2）不符，以 ctftime 为准
- **ctftime**：https://ctftime.org/event/3061/
- **官网**：https://ctf.l3ak.team/
- **官方源**：✅ https://github.com/L3AK-TEAM/L3akCTF2026-public （**78 题**，8 分类：crypto/forensics/hardware-rf/misc/osint/pwn/rev/web）
  - 每题 `README.md`（作者+题面）+ `solution/README.md`；★ **README 不含 solves/difficulty**（实测）

**难题清单**：❌ **官方未公布解出数**（README 无该字段，ctftime tasks 页也只有题名+points=500 无 solves）
- 可参考的挑战名（来自官方仓库）：crypto `Keysmith / spn / 1+1=3 / csc265`；pwn `supervisor / piet / piet2 / lattia-vm-1/2 / rudimentary-calculator / bosh`；web `catvault(0day) / squid / zebda / ml-platform / l3aky-canvas`

**高价值 WP**：
- https://github.com/CyberAchille/L3akCTF-2026-writeups
- https://github.com/akyms/L3AKCTF-2026-WRITE-UP
- https://github.com/L3AK-TEAM/L3akCTF2026-public （官方 solution/ 目录）

---

## 3. Codegate CTF 2026 Finals

- **锚点**：2026-07-23 01:00 → 07-24 01:00 UTC ｜ 权重 **0.00** ｜ 队伍数：ctftime 未显示 ｜ Jeopardy
- **ctftime**：https://ctftime.org/event/3292/
- **官网**：https://codegate.org/ （General 组队 / Junior 个人）
- **官方源**：❌ **搜不到**（GitHub `codegate 2026` / codegate org 均 0 结果）
- **难题清单**：❌ 搜不到（ctftime tasks 页空）
- **高价值 WP**：❌ 搜不到（公开 WP 检索无 2026 结果；往届见下）
- 往届参考：Codegate CTF 2025 Preliminary（ctftime event 2706，权重 54.0，271 队）—— 公开 WP 亦未找到

---

## 4. D^3CTF 2026 【国内·重点】

- **锚点**：2026-07-25 12:00 → 07-26 12:00 UTC ｜ 权重 **69.22** ｜ **214 队** ｜ Jeopardy
- **ctftime**：https://ctftime.org/event/3201/
- **官网**：https://d3c.tf/ （UESTC + 西电 + 杭电 联办，第 7 届）
- **官方源**：✅ https://github.com/D-3CTF/D3CTF-2026-Official-Writeup （EN/CN 双版本 PDF，列 14 题作者）

**难题清单**（points 取自 ctftime tasks 页，分越高越难）：

| 题名 | 分类 | points | 一句话考点 |
|---|---|---|---|
| D3LLVM | rev | 1000 | OLLVM 混淆 Android + 加密 MNN 模型 |
| Ghost Zero | web | 909 | 自定义浏览器加密协议 + JWT/加密/SQLi 链 |
| d3kbus-revenge | pwn | 776 | 内核消息总线 CRC32C 4 字节写 → LPE（加强版） |
| d3kbus | pwn | 661 | 同上原题 |
| Scope Drift | web | 632 | Service Worker 作用域混淆 |
| dddɘw | web | （未列） | PHP 文件读 → CNEXT (CVE-2024-2961) RCE |
| PRISM's end BLACKBOX | misc | （未列） | 5×5×5 魔方，服务端每轮秘密重连动作名 |
| D3HFERP | crypto | 123 | HFERP 多变量后量子，直接/Gröbner 攻击 |
| PacMan | rev | 300 | iOS .ipa，Ghidra 逆出通关路径 |

**高价值 WP**：
- https://github.com/D-3CTF/D3CTF-2026-Official-Writeup （官方）
- https://github.com/hax1ng/d3ctf-2026-writeups （10 题，含 flag + 完整脚本）
- https://github.com/MoriartyPuth-Labs/D3CTF-Writeups

---

## 5. jailCTF 2026

- **锚点**：2026-07-24 20:00 → 07-27 20:00 UTC ｜ 权重 **0** ｜ 队伍数：未显示 ｜ Jeopardy（sandbox escape 专题）
- **ctftime**：https://ctftime.org/event/3286/
- **官网**：https://ctf.pyjail.club/
- **官方源**：❌ 未找到官方挑战仓库（`pyjailclub` org = Not Found）
- **难题清单**：❌ 官方未公布解出数。可参考题名（来自 WP 仓库）：pyjail `flagjail / hashjail / void2 / blindness v2 / pycrossword`；pwn `glass(UAF) / my first unpickler`；misc `jq / fire / one pickle / rust asylum`

**高价值 WP**：
- https://github.com/hax1ng/jailctf-2026-writeups （11 题全文，含 void2 的 CPython 3.14 编译器 bug 利用）

---

## 6. UIUCTF 2026 【重点】

- **锚点**：2026-08-08 00:00 → 08-10 00:00 UTC ｜ 权重 **69.35** ｜ **548 队** ｜ Jeopardy
- **ctftime**：https://ctftime.org/event/3148/
- **官网**：https://uiuc.tf/ （SIGPwny / UIUC）
- **官方源**：⚠️ **2026 挑战仓库未发布**（实测 `sigpwny/UIUCTF-2026-Public` = 404；org 仓库列表里无）
  - 2025 版命名规律：https://github.com/sigpwny/UIUCTF-2025-Public
- **难题清单**：❌ 无解出数（ctftime tasks 页只有题名）。题名（ctftime + WP）：`D-Side / Proof / smaller-jail / Something Handmade / Firefly: Complete Combustion / Silver Wolf: Hacker's Bane / Sparxie: Vanishing Encore / GODMODE//999 / Veil of Evernight / cavefilepaths / explore-the-cave / Rune Decryptor / Nabi AI`

**高价值 WP**：
- https://github.com/hax1ng/uiuctf-2026-writeups —— **第 6 名**（11 题；含 Silver Wolf = CVE-2026-52910 内核 UAF、Sparxie Lua-in-WASM UAF、Firefly Lua 5.5 字节码）
- https://github.com/TechDudie/uiuctf2026
- https://github.com/kristoferUA/UIUCTF2026-Positive-Thinking-writeup ／ `UIUCTF2026-Rune-Decryptor-writeup`

---

## 7. COMPFEST CTF 2026 【印尼·重点】

- **锚点**：2026-08-29 00:00 → 08-30 00:00 UTC（与 ASIS/BHMEA 撞车，延长至 48h）｜ 权重 **96.0** ｜ **497 队** ｜ Jeopardy
- **ctftime**：https://ctftime.org/event/3290/
- **平台**：https://mirror-ctf.compfest.id/ （COMPFEST18 / 印尼大学）
- **官方源**：❌ 未找到官方挑战仓库
- **难题清单**（points+solves 取自冠军 WP 仓库，可信）：

| 题名 | 分类 | 解出数 | 一句话考点 |
|---|---|---|---|
| The Timekeeper's Paradox | blockchain | **0** | 代理存储碰撞 + 预言机价格操纵 |
| BlockJail | blockchain | **0** | 合约逃逸 |
| NacreVault | crypto | **0** | 三进制秘密 → 格约化/CVP |
| The Apex Affair | forensics | **0** | AD1 磁盘镜像 + 内存转储全链路入侵重建 |
| menfess | pwn | **0** | AArch64 Linux 内核利用（伪造 subprocess_info） |
| The Matrix | pwn | **0** | MIPS 盲打 + 手写 shellcode |
| TapTap | web | **0** | — |
| IT'S ME, BURHAN! | rev | **1** | Java 终端，口令「藏在公会自身」 |
| redis-cli 0-day | pwn | 19 | redis-cli 0day |
| Intern | forensics | 14 | — |

**高价值 WP**：
- https://github.com/hax1ng/compfest-ctf-2026 —— **冠军**（Team W4llz，15 题，含逐题 points+solves）
- https://github.com/AegisCTFTeam/2026-CompfestCTF
- https://github.com/teamxorcistorg/COMPFEST18-CTF
- https://github.com/kristoferUA/COMPFEST-CTF-2026-writeups

---

## 8. ASIS CTF Quals 2026 【重点】

- **锚点**：2026-08-29 14:00 → 08-30 14:00 UTC ｜ 权重 **90.53** ｜ **608 队** ｜ Jeopardy
  （本届与 Iran Olympics CTF 合并；top3 全球/top7 伊朗 → 德黑兰线下决赛）
- **ctftime**：https://ctftime.org/event/3033/
- **官网**：https://asisctf.com/
- **官方源**：❌ 未找到官方挑战仓库（ctftime tasks 页空）
- **难题清单**：❌ 官方未公布解出数。可参考（来自 28 题 WP）：rev `NEON RE:GENESIS`（14MB AArch64 游戏 + 自定义卡带 VM + 3 层 AES-GCM）、web `Profile`（GSMA SGP.22 eSIM 配置服务器）、web `2048`（Tomcat Tribes 反序列化 CVE-2026-34486）、hardware `Silent Carrier`（DMR/AMBE 语音 + 摩斯）、web `The Lottery Race`、crypto `Headache / Sultan`

**高价值 WP**：
- https://github.com/hax1ng/ASIS-CTF-Quals-2026 （**28 题**全文+脚本，覆盖最全）
- https://github.com/magichrist/ASIS-CTF-2026 （archive + AI 辅助 WP）
- https://github.com/Abdelkad3r/ASIS-CTF-Quals-2026

---

## 9. TFC CTF 2026 【重点】

- **锚点**：2026-09-05 10:00 → 09-06 10:00 UTC ｜ 权重 **77.08** ｜ **504 队** ｜ Jeopardy（The Few Chosen 第 6 届）
- **ctftime**：https://ctftime.org/event/3344/
- **官网**：https://ctf.thefewchosen.com/
- **官方源**：⚠️ **2026 未发布**（`thefewchosen` org 仅有 `tfcctf-2025-challs`、`tfcctf-2024-challs`）
- **难题清单**：❌ 搜不到（ctftime tasks 空；GitHub 无 2026 WP 仓库）
- **高价值 WP**：❌ 搜不到
- 往届参考：https://github.com/thefewchosen/tfcctf-2025-challs （2025 官方挑战）

---

## 10. PatriotCTF 2026

- **锚点**：❌ **ctftime 2026 全年 323 场 API 列表里无此赛事**（grep `patriot` 无命中）→ **未找到 2026 官方/ctftime 记录**
  （任务清单标 9/11–13；9/11 当天 ctftime 上是 K17 CTF / CAT CTF）
- **官方源**：❌ 未找到 2026
- **难题清单**：❌ 搜不到
- **高价值 WP**：❌ 无 2026
- 往届（2025）：ctftime event 2850（2025-11-21，权重 42.42）；WP 仓库：https://github.com/mondocar/PatriotCTF-2025 、https://github.com/BharathHonnappa/PatriotCTF-2025-Writeup

---

## 11. CSAW CTF Qualification Round 2026 【重点】

- **锚点**：2026-09-18 16:00 → 09-20 16:00 UTC ｜ 权重 **10.93** ｜ **504 队** ｜ Jeopardy（入门向，本科学生）
- **ctftime**：https://ctftime.org/event/3355/
- **官网**：https://ctf.csaw.io/
- **官方源**：✅ https://github.com/osirislab/CSAW-CTF-2026-Quals-Public （7 分类，公开挑战源码 + `challenge-info.md`）

**难题清单**（难度为**官方 challenge-info.md 标注**，非解出数）：

| 题名 | 分类 | 官方难度 | 一句话考点 |
|---|---|---|---|
| hells-bells | pwn | **Hard** | glibc 2.31，已拆除 charge 悬垂指针 |
| ghost-in-the-machine | forensics | **Hard** | 封锁网络内同形信标外联 |
| autobahn | rev | **Hard** | 自解密 flag checker |
| machine-head | rev | **Hard** | 自定义字节码 VM 校验 |
| hemispheres | forensics | Medium–Hard | 同一文件既是 PNG 又是口令保护 |
| diamond-dogs | pwn | Medium–Hard | use-after-free 夺 bark 处理函数 → shell |
| secret-treaties | crypto | Medium | 子集和类「抗量子」方案，低密度格 LLL 攻击 |
| schrodingers-backup | forensics | Easy–Medium | 恢复文件修改顺序历史 |

**高价值 WP**：
- https://github.com/davidhne/csaw2026-writeup （官方挑战 PoC）
- https://github.com/BiboCat/CSAW-CTF-Qualifications-2026 （WP + 本地复现环境）

---

## 12. DefCamp Capture the Flag (D-CTF) 2026 Quals 【重点】

- **锚点**：2026-09-18 10:00 → 09-20 10:00 UTC ｜ 权重 **69.75** ｜ **372 队** ｜ Jeopardy
- **ctftime**：https://ctftime.org/event/3392/
- **平台**：https://dctf26-quals.cyber-edu.co/ （CEE 最大安全赛）
- **官方源**：❌ 搜不到（无官方挑战仓库）
- **难题清单**：❌ 搜不到（ctftime tasks 空）
- **高价值 WP**：❌ 搜不到
- 往届（2025）：ctftime event 2866（权重 50.0，342 队）—— 公开 WP 亦未找到

---

## 13. SunshineCTF 2026

- **锚点**：2026-09-26 14:00 → 09-28 14:00 UTC ｜ 权重 **51.63** ｜ **758 队** ｜ Jeopardy（Hack@UCF / BSides Orlando，第 11 届）
- **ctftime**：https://ctftime.org/event/3399/
- **官网**：https://sunshinectf.org/
- **官方源**：⚠️ 未找到 2026 官方挑战仓库（HackUCF org 无 2026 版）
- **难题清单**：❌ 无解出数（ctftime 列 37 题名但无 points/solves）。题名参考：`Vecnet / Safe House / Code Breaker / SiteCheck / RoboCall / Cache Money / CookieCorp / Homemaker / IntMod / ghost in the thread 1–4 / Planetary Probe / Print Print Revolution / Mad Libs / Total Recall / FlameOn / Groundhog Day / NAS coal / Get rotated, man! / Ishq FM 104.8? / A Hardy Mystery / Layers of Secrets`

**高价值 WP**：
- https://github.com/Kinsoro/SunshineCTF-2026-Writeups
- https://github.com/Zero0ne013/SunshineCTF_Writeups
- https://github.com/secmaro/Groundhog-Day-SunshineCTF-2026 ／ `secmaro/CookieCorp-SunshineCTF-2026`
- https://github.com/NguyenLeAnhTuan07/SunShineCTF2026_pwn_NguyenLeAnhTuan07 （pwn 专项）

---

## 14. Pointer Overflow CTF 2026

- **锚点**：2026-09-27 14:00 → **12-06 14:00 UTC**（超长周期，**仍在进行中**）｜ 权重 **0** ｜ 队伍数：未显示 ｜ Jeopardy（UWSP，面向新手/教学）
- **ctftime**：https://ctftime.org/event/3020/
- **官网**：https://pointeroverflowctf.com/
- **官方源**：❌ 未找到官方挑战仓库
- **难题清单**：❌ 官方未公布（赛事未结束，无 scoreboard）。可参考已公开 WP 题名：web `The Shape of Query`（GraphQL BOLA/IDOR）、exploit `Read Me My Fortune`（Python 格式化字符串注入）、crypto `Letters Never Sent`、forensics `Everything Left Open`（Firefox 取证）、rev `EXCAVATION`、stego `The Invisible Text`

**高价值 WP**：
- https://github.com/Kinsoro/pointeroverflowctf-Writeups-2026 （唯一 2026 WP 库，按分类组织）

---

## 15. Securinets CTF Quals 2026 🔒 未开赛

- **锚点**：2026-10-17 09:00 → 10-18 21:00 UTC ｜ 权重 **85.12** ｜ **90 队**（ctftime「interested teams」预报名数，非实赛）｜ Jeopardy
  - 说明：top10 全球 + top5 北非 → 突尼斯线下决赛
- **ctftime**：https://ctftime.org/event/3364/
- **官网**：https://ctf.securinets.tn/ （Securinets INSAT）
- **官方源**：❌ 未找到（无 org/仓库）
- **2026 内容**：⏳ **未开赛，无**

**往届 WP 参考（2025，ctftime event 2884，权重 70.5，557 队）**：
- ❌ 未找到公开 2025 WP 仓库
- ctftime 2025 tasks 页可见题名（无 points）：`mouse / cancers / zip++ / spell manager / push pull pops(+-revenge) / md7 / XTaSy / V-tables / Sukunahikona / Silent Visitor / S3cret5 / Recovery / R3V_An4th3M / Puzzle / Lost File / G4M3 / Fl1pper Zer0 / Fl0pper Zer1 / Exclusive / Easy Jail / Discord / C0d3_Fu5 / BR34K_0F_STACK`

---

## 16. HITCON CTF 2026 🔒 未开赛

- **锚点**：2026-10-23 14:00 → 10-25 14:00 UTC ｜ 权重 **91.16** ｜ **87 队**（预报名数）｜ Jeopardy（高难）
- **ctftime**：https://ctftime.org/event/3340/
- **官网**：https://ctf2026.hitcon.org/
- **官方源**：官网仓库 ✅ https://github.com/hitconctf/ctf2026.hitcon.org （**挑战仓库未发布**，往届亦少见独立 chall 仓库）
- **2026 内容**：⏳ **未开赛，无**

**往届 WP 参考（2025，ctftime event 2783，权重 100.0，717 队）**：
- https://github.com/DeFiHackLabs/hitcon-ctf-2025-writeup （blockchain 方向）
- 官网仓库：https://github.com/hitconctf/ctf2025.hitcon.org

---

## 17. Hack.lu CTF 2026 🔒 未开赛

- **锚点**：2026-10-23 18:00 → 10-25 18:00 UTC ｜ 权重 **94.74** ｜ **80 队**（预报名数）｜ Jeopardy（FluxFingers / 波鸿鲁尔大学，第 16 届）
- **ctftime**：https://ctftime.org/event/3207/
- **官网**：https://flu.xxx/
- **官方源**：组织方 WP 库 ✅ https://github.com/FluxFingers/writeups （2026 挑战仓库未发布）
- **2026 内容**：⏳ **未开赛，无**

**往届 WP 参考（2025，ctftime event 2842，权重 98.02，299 队）** —— ctftime 有 8 题带 points：
- `LOKALTAL` | windows-kernel | **500**（最难，仅 1 WP）
- `CUSTÖMER SUPPÖRT` | misc | 103
- `MÅRQUEE` | web xss | 86（3 WP）
- `SYNDRÖM DECÖD` | crypto | 82
- `CÖDEBULLAR` | misc | 71 ／ `ZIGBÄKVÄM` | misc | 68 ／ `GISSNINGSLEK` | misc | 64 ／ `MÄNUAL`
- WP：https://github.com/FluxFingers/writeups

---

## 附：跨场解析出的「高价值 WP 仓库」总表（可直接克隆）

| 仓库 | 赛事 | 战绩 |
|---|---|---|
| https://github.com/hax1ng/r3ctf-2026-writeups | R3CTF 2026 | 季军（17 题） |
| https://github.com/hax1ng/compfest-ctf-2026 | COMPFEST 2026 | **冠军**（15 题，带 points+solves） |
| https://github.com/hax1ng/uiuctf-2026-writeups | UIUCTF 2026 | 第 6 名（11 题） |
| https://github.com/hax1ng/d3ctf-2026-writeups | D^3CTF 2026 | 10 题 |
| https://github.com/hax1ng/ASIS-CTF-Quals-2026 | ASIS Quals 2026 | 28 题 |
| https://github.com/hax1ng/jailctf-2026-writeups | jailCTF 2026 | 11 题 |
| https://github.com/Kinsoro/pointeroverflowctf-Writeups-2026 | POCTF 2026 | 长周期 |
| https://github.com/Kinsoro/SunshineCTF-2026-Writeups | SunshineCTF 2026 | — |
| https://github.com/r3kapig/r3ctf-2026 | R3CTF 2026 | 官方源码+解出矩阵 |
| https://github.com/D-3CTF/D3CTF-2026-Official-Writeup | D^3CTF 2026 | 官方 WP |
| https://github.com/osirislab/CSAW-CTF-2026-Quals-Public | CSAW Quals 2026 | 官方源码 |
| https://github.com/L3AK-TEAM/L3akCTF2026-public | L3akCTF 2026 | 官方源码 |
| https://github.com/FluxFingers/writeups | Hack.lu（历届） | 组织方 WP 库 |

---

*说明：本文件为广度索引，难题「解出数」字段中，标「❌ 官方未公布/搜不到」= 该赛未公开逐题 solves，切勿臆造；R3CTF 与 COMPFEST 两场为实测精确值，CSAW 为官方难度标注，D^3CTF 为 ctftime points 序。*
