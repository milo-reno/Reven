# laneC — 国内重点赛事 WP 与难题清单（2026）

> 采集日期：2026-10-06（依据现场检索时间）。
> 纪律：每条链接来自搜索结果或实际抓取；**GitHub 直连在本机失败**（见文末「检索局限」），
> 仓库 URL 均来自第三方站点引用或搜索结果标题，未逐仓 fetch 校验。
> 任务给定的 ctftime 编号与实测编号不一致，已在对应条目注明。
> 只索引/定位，不展开 exploit 细节。

---

## 1. NCTF 2026

- **锚点**：2026-04-04 01:00 UTC → 04-05 13:00 UTC（线上 Jeopardy）；主办 X1cT34m / 南京邮电大学；官方站 `https://nctf.x1ct34m.com/games/2`；ctftime `event/3206`。规模：24 题（一篇文章称 GPT-5.4 单 AI 解 22/24）。
- **官方源**：任务给定 `github.com/X1cT34m/NCTF2026` —— **未直接确认**：X1cT34m 组织页可见的仓为 NCTF2022 / NCTF2023 / 0xGame2020-2024 / Writeup，**未见 NCTF2026**（截至检索）。官方历史题解汇总：`github.com/X1cT34m/Writeup`。
- **难题清单**（WP 中出现、无 solves 数）：

| 题名 | 分类 | solves/难度 | 一句话考点 | WP |
|---|---|---|---|---|
| Hook My Secret | Android/RE | 三关递进 | JNI native 自定义字节流加密→解出 AES key，再解 CBC（iv 取自建库脚本） | [l0serqianxia](https://l0serqianxia.github.io/blog/2026/04/05/nctf2026-personal-wp/) |
| No My Bank! | RE/Game | — | Godot 游戏 + 同目录 DLL 运行时解密到 %TEMP%；TLS 回调改指令、TEA + 魔改 base64 混淆 | [l0serqianxia](https://l0serqianxia.github.io/blog/2026/04/05/nctf2026-personal-wp/) |
| N-RustPICA | Web | — | 模板状态迁移越权（`/api/admin/templates/review-flow` 直接打内部条目） | [Mini-Venom @ cn-sec](https://cn-sec.com/archives/5156775.html) |
| Hard_RSA | Crypto | — | RSA 私钥恢复 | [Mini-Venom](https://cn-sec.com/archives/5156775.html) / [whale-tw](http://blog.whale-tw.com/2026/04/06/2026-nctf/) |
| VM Encryptor | RE/Misc | — | 自研 VM 解释器逆向 + 自定义 base64 解密 | [Mini-Venom](https://cn-sec.com/archives/5156775.html) |
| RNG GAME / revenge | Misc | — | Python srand 取绝对值特性（输入 `-seed`） | [whale-tw](http://blog.whale-tw.com/2026/04/06/2026-nctf/) |
| Encryption | Crypto→Pwn 混合 | — | 无 lib 的 `libcipher.so` IDA 逆向，BOF + Win Function 拿 shell | [whale-tw](http://blog.whale-tw.com/2026/04/06/2026-nctf/) |

- **高价值 WP**：1) [NCTF2026个人题解（千夏）](https://l0serqianxia.github.io/blog/2026/04/05/nctf2026-personal-wp/) 2) [whale-tw NCTF 2026 Writeup（Crypto 破台）](http://blog.whale-tw.com/2026/04/06/2026-nctf/) 3) [Mini-Venom 团队 WP](https://cn-sec.com/archives/5156775.html) 4) [CTF导航：GPT-5.4 单挑 NCTF（24题解22）](https://www.ctfiot.com/304665.html)

---

## 2. SCTF 2026

- **锚点**：2026-06-14 01:00 UTC → 06-15 01:00 UTC；主办 Syclover / 成都信息工程大学；官方站 `https://sctf2026.xctf.org.cn/`；ctftime `event/3314`。规模：**报名 425 队，签到 141 队，30 题**。前十：dda_com(11100)、だから僕はCTFを辞めた、超级无敌暴龙战士、lz雷泽、0psu3、XMCVE-Polaris、W4llz、R00tK1t、N1STAR、0ops。
- **官方源**：`github.com/SycloverTeam/SCTF-2026` —— 官方 WP 仓（由 CN-SEC / ZONE.CI 公告引用）。Misc 方向融合 AI 与区块链。
- **难题清单**：

| 题名 | 分类 | solves/难度 | 一句话考点 | WP |
|---|---|---|---|---|
| Treasury Gateway | Web | 1000pt | Rust 网关自研内存池 use-after-free → 悬垂指针经快照任务覆盖后按偏移读出 flag | [星盟 XMCVE](https://blog.xmcve.com/2026/06/15/SCTF2026-Writeup/) / [ZONE.CI](https://zone.ci/secarticles/wx/561202.html) |
| Chronostasis | Blockchain/DeFi | — | EIP-7540 异步 LP vault 的 TWAP oracle 操纵；关键在 oracle 环形缓冲淘汰 | [Abdelkad3r/SCTF-2026](https://github.com/Abdelkad3r/SCTF-2026) |
| The Last Honest Witness | Crypto/ZK | — | 四合一：e=3 Franklin–Reiter + 小 x ECDSA 爆破 + 40-bit keccak 碰撞 + Groth16 Poseidon-Merkle 见证 | [Abdelkad3r/SCTF-2026](https://github.com/Abdelkad3r/SCTF-2026) / [CyberSecurityElite](https://cybersecurityelite.com/ctf-writeups/sctf-2026-writeup/) |

- **高价值 WP**：1) [星盟 SCTF 2026 Writeup（战队第 6）](https://blog.xmcve.com/2026/06/15/SCTF2026-Writeup/) 2) [SCTF2026 官方 WP 公告（ZONE.CI）](https://zone.ci/secarticles/wx/547811.html) 3) [CyberSecurityElite SCTF 2026](https://cybersecurityelite.com/ctf-writeups/sctf-2026-writeup/)

---

## 3. R3CTF 2026

- **锚点**：2026-07-04 02:00 UTC → 07-06 02:00 UTC；主办 r3kapig；官方站 `https://ctf2026.r3kapig.com/`；ctftime **`event/3149`（任务写 #329，实测不符）**。R3CTF 系列**最后一届 Jeopardy**。
- **官方源**：`github.com/r3kapig/r3ctf-2026` —— 题目 build/deploy 源，**根目录平铺共 34 题**（无分类目录）；VM 题（whisper/babycom/someday）只存 ops 脚本。
- **难题清单**（ctftime 任务页，均为动态分制下分值）：

| 题名 | 分类 | solves/难度 | 一句话考点 | WP |
|---|---|---|---|---|
| HEuristic | Crypto | 500 | CKKS 隐藏标量乘子，用有界噪声系数的连续泄露做约束恢复 | [0xBURGER](https://0xburger.com/writeups/r3ctf-2026-heuristic) |
| r3ticket | Web | 500 | ASP.NET Core `System.Random` 在 debug ticket 与 API 间共享 → xoshiro256** 中间相遇恢复 | [CTFtime task/32851](https://ctftime.org/task/32851) |
| mafuyuuuuu | Web | 500 | Lagrange 基 `get_num` oracle + base-K 多项式解码 | [CTFtime task/32850](https://ctftime.org/task/32850) |
| Blinky | Misc | 500 | MIPS64r6 软核指针认证；Spectre 式推测执行绕过 PAC 门限加载 | [CTFtime task/32849](https://ctftime.org/task/32849) |
| Tsuki's Rhythm Game | Forensics | 500 | 加密 beatmap → 隐藏 Python 字节码 | [CTFtime task/32852](https://ctftime.org/task/32852) |
| trustedhash | Misc | 297 | — | [CTFtime](https://ctftime.org/event/3149/tasks/) |
| （RLWE 题）| Crypto | — | 344 个 degree-512 decisional RLWE 样本；f 有后门 → 投影到小维度解 | [Sceleri](https://blog.sceleri.cc/posts/r3ctf-2026-writeup/) |

- **高价值 WP**：1) [Abdelkad3r/R3CTF-2026（5 题全解）](https://github.com/Abdelkad3r/R3CTF-2026) 2) [CyberSecurityElite R3CTF 2026](https://cybersecurityelite.com/ctf-writeups/r3ctf-2026-writeup/) 3) [Sceleri（3 道 Crypto）](https://blog.sceleri.cc/posts/r3ctf-2026-writeup/)

---

## 4. D^3CTF 2026

- **锚点**：官方站 `https://d3c.tf/`；ctftime **`event/3201`（任务写 #387，实测不符）**，tasks 页含完整题表。
- **官方源**：`github.com/D-3CTF/D3CTF-2026-Official-Writeup` —— 官方题解，含 `D3CTF-2026-Official-Writeup-CN.pdf` / `-EN.pdf`（中英双语）。历史：`D-3CTF/D3CTF-2025-Official-Writeup`。
- **难题清单**（分值即难度代理）：

| 题名 | 分类 | solves/难度 | 一句话考点 | WP |
|---|---|---|---|---|
| D3LLVM | RE | 1000 | APK 内 OLLVM 控制流平坦化隐藏 ARM64 校验 VM；半把 AES-128-ECB key 锚在 MNN 运行时回调 | [CyberSecurityElite](https://cybersecurityelite.com/ctf-writeups/d3ctf-2026-reverse-writeup/) |
| Ghost Zero | Web | 909 | AES-GCM 网关隐藏 legacy 操作；JWT ticket scope-bypass 换管理员 token | [CyberSecurityElite](https://cybersecurityelite.com/ctf-writeups/d3ctf-2026-web-writeup/) |
| d3kbus-revenge | Pwn | 776 | 自研内核模块 splice 路径 confused-ownership → 延迟 CRC32C trailer 写入目标文件 page cache | [CyberSecurityElite](https://cybersecurityelite.com/ctf-writeups/d3ctf-2026-pwn-writeup/) |
| d3kbus | Pwn | 661 | 同上原题 | [CyberSecurityElite](https://cybersecurityelite.com/ctf-writeups/d3ctf-2026-pwn-writeup/) |
| Scope Drift | Web | 632 | Service-worker 作用域混淆：双重编码路径穿越植入 admin-scope SW | [CyberSecurityElite](https://cybersecurityelite.com/ctf-writeups/d3ctf-2026-web-writeup/) |
| PacMan | RE | 300 | 移动端 RE；MNN 运行时陷阱 + Actor VM | [CyberSecurityElite](https://cybersecurityelite.com/ctf-writeups/d3ctf-2026-reverse-writeup/) |
| D3HFERP | Crypto | 123 | GF(3) 上 HFE+Oil-Vinegar+随机二次型；直接 msolve 解 53×31 超定 MQ 方程组 | [CyberSecurityElite](https://cybersecurityelite.com/ctf-writeups/d3ctf-2026-crypto-writeup/) |

- **高价值 WP**：1) [官方 CN/EN PDF 题解仓](https://github.com/D-3CTF/D3CTF-2026-Official-Writeup) 2) [CyberSecurityElite D3CTF 2026 系列（Web/RE/PWN/Crypto 四篇）](https://cybersecurityelite.com/ctf-writeups/d3ctf-2026-web-writeup/) 3) [CTFtime 任务页](https://ctftime.org/event/3201/tasks/)

---

## 5. No Hack No CTF 2026（NHNC）

- **锚点**：2026-07-04 00:00 UTC → 07-06 00:00 UTC；主办 **ICEDTEA（台湾团队）**；官方站 `https://nhnc.ic3dt3a.org/`；ctftime `event/3180`。规模：**844 队**（一篇日语 WP 记自身 410 分/201 位）。★ **非中国大陆主办**，按要求仍纳入索引。
- **官方源**：赛事官网即题面源（`NHNC{.*}`）；ctftime tasks 页列出全部可检索题目。**题目多为动态 500pt**，solves 数仅少量可得。
- **难题清单**：

| 题名 | 分类 | solves/难度 | 一句话考点 | WP |
|---|---|---|---|---|
| Who is Whois | Web | 500 | whois TCP-client SSRF → Redis SAVE → Jinja2 SSTI（`request.args` token 走私） | [CyberSecurityElite](https://cybersecurityelite.com/ctf-writeups/nohacknoctf-2026-writeup/) |
| Talking to the Sun | Crypto | 500 | AES-CTR keystream 复用 | [CyberSecurityElite](https://cybersecurityelite.com/ctf-writeups/nohacknoctf-2026-writeup/) |
| modern-crypto-101 | Crypto | 500 | ECDSA 同前缀 HNP：Turkish İ 长度扩展 + LLL | [CyberSecurityElite](https://cybersecurityelite.com/ctf-writeups/nohacknoctf-2026-writeup/) |
| Final Boarding | Misc/OSINT | 500 | 登机口照片 → EXIF + 飞机注册号 + 机场识别 + 时刻表 | [よっちん](https://yocchin.hatenablog.com/entry/2026/07/08/072711) |
| Kira Notes | OSINT/Forensics | 500 | Firefox places.sqlite → Proton Drive → ext4 未分配块雕取 → WZ-AES ZIP | [CTFtime task/32815](https://ctftime.org/task/32815) |
| Cucumber Farm | Misc/Game | **仅 3 solves（一血）** | 网页点击器游戏 pickle state 滥用 | [铃木的网络日记](https://1kuzus.github.io/26c/wp-no-hack-no-ctf-2026/) |

- **高价值 WP**：1) [CyberSecurityElite NHNC 2026（5 题）](https://cybersecurityelite.com/ctf-writeups/nohacknoctf-2026-writeup/) 2) [铃木（Cucumber Farm 一血）](https://1kuzus.github.io/26c/wp-no-hack-no-ctf-2026/) 3) [よっちん（Final Boarding 等）](https://yocchin.hatenablog.com/entry/2026/07/08/072711)

---

## 6. CISCN 全国大学生信息安全竞赛 2026（第十九届）

- **锚点**：第十九届，**2026 国赛初赛实际在 2025-12 下旬举行**（多篇 WP 记为 2025-12-29），并与**第三届长城杯网数智安全大赛合并为「CISCN & CCB」**。赛制：初赛线上 CTF → 半决赛（上午 AWDP 4h + 下午 ISW 4h）→ 决赛。
- **官方源**：官方题解仓**搜不到**；题包可在 `github.com/CTF-Archives/`（历届归档，例 `2024-CISCN-Quals`）中查往届。2026 题解以战队博客为主。
- **难题清单**：

| 题名 | 分类 | solves/难度 | 一句话考点 | WP |
|---|---|---|---|---|
| wasm-login | Web/RE | — | wasm authenticate + Source Map；`Date` 签名 secret，时间戳缩到 2025-12-21 21:00→12-22 06:00 爆破 | [Himekawa](https://himekawa.top/2025/12/ciscn2026/) |
| SnakeBackdoor-1~6 | Forensics | 链式多题 | 流量重放→找漏洞会话写 exp→定位后门木马、外联、通信密钥、启动项 | [Z3n1th](https://z3n1th1.com/2025/12/2026-ciscnccb-quals-writeup/) / [Scr2w](https://songhahaha.com/blog/2026-ciscn/) |
| The Silent Heist | Misc/AI | — | 机器学习监控交易 20 维统计特征，绕过正常行为模型 | [Himekawa](https://himekawa.top/2025/12/ciscn2026/) |
| RSA_NestingDoll | Crypto | — | 嵌套 RSA | [Scr2w](https://songhahaha.com/blog/2026-ciscn/) |
| ECDSA | Crypto | 低 | 题面直接给私钥（送分/陷阱） | [Misay](https://www.zt2misay2.cn/2025/12/29/CISCN2026/) |
| EzFlag | RE | 低 | 模 16 斐波那契生成器 + 校验串 `V3ryStr0ngP@ssw0rd` | [CN-SEC](https://cn-sec.com/archives/4855533.html) |
| ram_snoop | Pwn/Kernel | 难（赛后解） | `babydev.ko` 漏洞模块；init 把 kallsyms 拷到 /tmp 泄露 → KASLR 绕过 | [pwn手的成长之旅](https://a1b2rt.cn/archives/csicn-2026-chu-sai-pwn-writeup) |
| 欺诈猎手的后门陷阱 | Misc | — | 后门陷阱分析 | [Scr2w](https://songhahaha.com/blog/2026-ciscn/) |

- **高价值 WP**：1) [Z3n1th：2026 CISCN&CCB Quals](https://z3n1th1.com/2025/12/2026-ciscnccb-quals-writeup/) 2) [Scr2w 全方向题解（4Web+4Re+3Crypto+4流量+2AI）](https://songhahaha.com/blog/2026-ciscn/) 3) [Himekawa CISCN2026 初赛 WP](https://himekawa.top/2025/12/ciscn2026/) 4) [CISCN-2026 初赛 Pwn（ram_snoop）](https://a1b2rt.cn/archives/csicn-2026-chu-sai-pwn-writeup)

---

## 7. 强网杯 2026（第十届）

- **锚点**：**第十届「强网杯」**；2026 年作为第十届系列活动已见「强网征文」（截稿 2026-10-31）。任务提到的**拟态防御专项赛资格赛 10/31–11/1 在采集日（10/6）尚未开赛**。
- **官方源**：`github.com/CTF-Archives/2025-qwbs9-quals`（**第九届 2025 线上赛**附件归档，Release 存附件；题如 Personal Vault / Secured Personal Vault / SecretVault）。第十届官方题解仓**搜不到（未公开）**。拟态防御赛另设：`jia.je/ctf-writeups/2025-11-26-qiangwang-nitai-final-2025/`（第八届拟态决赛 2025）。
- **结论**：**第十届强网杯 2026 线上赛题解未办/未公开 → 用第九届(2025)参考**。
- **难题清单（往届 2025 第九届参考）**：线上赛 Vault 系列（Personal Vault / Secured Personal Vault / SecretVault，分类待补，solves 未知）；拟态防御赛以专项赛道为主（非传统 CTF 题）。官方 2026 难题清单 **搜不到**。
- **高价值 WP**：1) [第九届强网杯线上赛附件归档](https://github.com/CTF-Archives/2025-qwbs9-quals) 2) [DexterJie：2025 强网杯 Crypto 题解](https://dexterjie.github.io/) 3) [jia.je：第八届拟态防御决赛](https://jia.je/ctf-writeups/2025-11-26-qiangwang-nitai-final-2025/)

---

## 8. 网鼎杯 2026

- **锚点**：**未见 2026 第五届公开信息**；最新公开为**第四届（2024-10→11，贵阳）**，主办公安部/教育部指导，官网 `https://www.wangdingcup.com/`。赛制：官方资格赛（青龙/白虎/朱雀/玄武四组）→ 半决赛 → 决赛。
- **官方源**：`wangdingcup.com`（官网仍为第四届）。2026 官方题解 **搜不到**。
- **结论**：**网鼎杯 2026 未办/未公开 → 用第四届(2024)参考**。
- **难题清单（往届 2024 参考）**：

| 题名 | 分类 | solves/难度 | 一句话考点 | WP |
|---|---|---|---|---|
| easy_webcam | Pwn（决赛） | — | boa→manager.cgi 静态剥符号；camera_id≠2024 格式化字符串泄露 / ==2024 且 operation 含 reboot 时栈溢出；qemu 用户态固定布局可执行栈 | [RocketDevlog](https://rocketma.dev/2026/05/07/webcam/) |
| 朱雀组 crypto003 | Crypto | — | 明文相关攻击：两方程共根解 m | [CTF导航](https://www.ctfiot.com/213908.html) |

- **高价值 WP**：1) [第四届网鼎杯决赛 easy_webcam](https://rocketma.dev/2026/05/07/webcam/) 2) [2024 青龙组 writeup](https://www.ctfiot.com/212654.html) 3) [2024 白虎组初赛 WP](https://cn-sec.com/archives/3342130.html)

---

## 9. 羊城杯 2026

- **锚点**：2026 年「羊城杯」网络安全大赛（DASCTF 承办）；初赛已办并公开 WP。
- **官方源**：官方题解仓 **搜不到**；题解散见 CSDN / 夸智 / CN-SEC。
- **难题清单**（含血数标注的即难度代理）：

| 题名 | 分类 | solves/难度 | 一句话考点 | WP |
|---|---|---|---|---|
| UpdateIt | Web | **一血** | 文件上传/目录穿越链 | [CSDN QIANDXX](https://blog.csdn.net/QIANDXX/article/details/156612323) |
| malloc | Pwn | **二血** | 堆利用 | [CSDN QIANDXX](https://blog.csdn.net/QIANDXX/article/details/156612323) |
| ezsignin | Web | **三血** | SQL 堆叠注入（sqlite）→ 写文件（无回显点） | [CSDN QIANDXX](https://blog.csdn.net/QIANDXX/article/details/156612323) |
| ez_unserialize | Web | — | PHP 反序列化 pop 链 | [CSDN QIANDXX](https://blog.csdn.net/QIANDXX/article/details/156612323) |
| ez_blog / authweb | Web | — | 目录穿越读源码 / 鉴权绕过 | [CSDN QIANDXX](https://blog.csdn.net/QIANDXX/article/details/156612323) |
| Easyphp2 | Web | — | php://filter 关键字 base64 被过滤 → URL 二次编码绕过 | [夸智](https://www.kuazhi.com/post/716074334.html) |
| Safepop / step_by_step-v3 | Web | — | pearcmd 文件包含 + pop 链（参考浙江大学生省赛原题） | [夸智](https://www.kuazhi.com/post/314591.html) |

- **高价值 WP**：1) [2026年「羊城杯」初赛 WP（become + Again-become 合并，专科组冠军/本科组第 7）](https://blog.csdn.net/QIANDXX/article/details/156612323) 2) [羊城杯2026 部分 Web](https://www.kuazhi.com/post/314591.html) 3) [CN-SEC 羊城杯标签页](https://cn-sec.com/archives/tag/%e7%be%8a%e5%9f%8e%e6%9d%af)

---

## 10. 长城杯 2026（第三届网数智安全大赛 / CISCN×CCB）

- **锚点**：**第三届「长城杯」网数智安全大赛**，与 CISCN 合并（CISCNx长城杯）——半决赛「上午 AWDP 4h + 下午 ISW 4h」，决赛在 2026-07 前后（lrhtony 记 2026/07/03 决赛，拿二血）。
- **官方源**：官方题解仓 **搜不到**；总决赛全部题目附件可经公众号后台关键词「长城杯2026」获取（CTF导航转述）。
- **难题清单**：

| 题名 | 分类 | solves/难度 | 一句话考点 | WP |
|---|---|---|---|---|
| notjavaweb | RE | 总决赛 Re 一题 | JADX 逆向 Java Web：评分系统实为接口驱动的栈式 VM，`logout` 触发 | [lrhtony](https://lrhtony.cn/2026/07/03/CCB-2026-Final/) / [CTF导航](https://www.ctfiot.com/307007.html) |
| 微服务网关 | 渗透/Web | 总决赛渗透 | FTP 匿名取 app.jar → Spring Cloud Gateway **CVE-2025-41243** 绕过 SpEL 沙箱（SimpleEvaluationContext）→ Jackson gadget RCE；非预期解改静态资源路径任意文件读 | [int_巴比妥酸](https://imsy.cc/posts/2026/05/04/ccb2026-%E5%BE%AE%E6%9C%8D%E5%8A%A1%E7%BD%91%E5%85%B3/) |
| catchme | Pwn（AWDP） | 半决赛 | AWDP 修复题；今年 check 严格，nop free/通防会被判不通过 | [seyedog](https://www.cnblogs.com/seyedog/p/19814241) |

- **高价值 WP**：1) [lrhtony：2026 长城杯决赛部分 WP（二血）](https://lrhtony.cn/2026/07/03/CCB-2026-Final/) 2) [CTF导航：第三届长城杯 Reverse AK（含总决赛全附件）](https://www.ctfiot.com/307007.html) 3) [微服务网关赛后复现](https://imsy.cc/posts/2026/05/04/ccb2026-%E5%BE%AE%E6%9C%8D%E5%8A%A1%E7%BD%91%E5%85%B3/) 4) [CISCN×长城杯半决赛复盘（AWDP 打法）](https://www.cnblogs.com/seyedog/p/19814241)

---

## 11. 西湖论剑 2026（第九届）

- **锚点**：**第九届西湖论剑·中国杭州网络安全技能大赛**，决赛 2026-09-22 在杭州落幕，颁奖 09-23；**首次引入「AI Agent 解题夺旗」赛制**（人机协同）；规模：**329 所高校、603 支战队**，线上初赛取前 12 进决赛；指导：杭州市公安局/团市委/市学联，主办：安恒信息 + 杭州市网络安全协会，阿里云 AI 合作。一等奖：清华大学「一般通过」、浙江师范大学「打ctf你这辈子有了」。
- **官方源**：2026 官方题解仓 **搜不到（未公开）**。历届归档只到第七届：`github.com/CTF-Archives/2023-xhlj`。
- **难题清单（2026）**：**搜不到**（尚无公开 2026 WP）。**往届(2025 第八届)参考**：Rank-l（SSTI，cpass 触发点，空格被过滤）、sqli or not（Node.js 逗号绕过 + JSON.parse 特性）、Vpwn（C++ pwn，栈迁移 ROP）、Heaven's door、babytrace-v2、matrixRSA（矩阵 RSA，p 高位 + coppersmith）、[DS] DSASignatureData（DSA 签名验证找篡改数据）。
- **高价值 WP**：1) [星盟西湖论剑2025 Writeup](https://blog.xmcve.com/2025/01/19/%E8%A5%BF%E6%B9%96%E8%AE%BA%E5%89%91-2025-Writeup/) 2) [CN-SEC 西湖论剑2025](https://cn-sec.com/archives/3647997.html) 3) [GamerNoTitle 第八届初赛 WP（Volcania）](https://bili33.top/posts/CTF-West-Lake-2025-Preliminary-round-Writeup/) 4) [CTF导航：第八届初赛 WP](https://www.ctfiot.com/225187.html)

---

## 12. ISCC 2026（信息安全与对抗技术竞赛，第 23 届）

- **锚点**：ISCC 2026 = **第 23 届**，试点区域赛模式；线上挑战赛（破阵夺旗赛 / 无限擂台赛 / 数据安全赛）；**写 WP 提交截止 2026-05-19 08:00**；另有总决赛。官方：`https://www.isclab.org.cn/`。
- **官方源**：官方 WP 提交走 ISCC 信息系统（`infor…`）；**公开题解仓搜不到**，WP 散见博客园 / CSDN。
- **难题清单**：

| 题名 | 分类 | solves/难度 | 一句话考点 | WP |
|---|---|---|---|---|
| 消失的密钥 (The Vanishing Key) | Web | 校赛 | `/api/preview.php?file=` 目录穿越 + 源码读；data:// 写入 php://filter base64 读 /secret/flag | [博客园 _ljnljn](https://www.cnblogs.com/ljnljn/p/19982800) |
| 双校区来信 | Misc | 校赛 | WAV 频谱隐写→binwalk 分离 RAR→用频谱串解压 | [博客园 _ljnljn](https://www.cnblogs.com/ljnljn/p/19982800) |
| JSON Beautifier | Web | 线上校赛 | JSON 美化接口逻辑漏洞 | [博客园 Joyooo](https://www.cnblogs.com/Joyooo/p/19982826) |
| 神秘文件Plus / 卜肆残局 / 盲相阵列 | Misc | 擂台赛 | FPGA / 编解码 / 同步符号 | [CSDN Tokai_Teio_1](https://blog.csdn.net/Tokai_Teio_1/article/details/161202555) |
| 喧宾夺主的信号 | Misc（总决赛） | — | 摄像头组播垃圾流量中埋真攻击：过滤 TCP→发现 post/command→base64→加密 zip | [CSDN](https://blog.csdn.net/2501_93881005/article/details/161400926) |

- **高价值 WP**：1) [2026 ISCC 校赛 WP（含 The Vanishing Key / 双校区来信）](https://www.cnblogs.com/ljnljn/p/19982800) 2) [2026 ISCC 线上校赛（web/re/mobile）](https://www.cnblogs.com/Joyooo/p/19982826) 3) [ISCC2026 misc 擂台赛](https://blog.csdn.net/Tokai_Teio_1/article/details/161202555) 4) [ISCC2026 总决赛 misc](https://blog.csdn.net/2501_93881005/article/details/161400926)

---

## 13. XCTF 联赛 2026（第十届）

- **锚点**：**第十届 XCTF 国际网络攻防联赛**（分站赛 + 总决赛，总决赛地点待定）。已确认分站赛：
  - **LilacCTF 2026**：2026-01-24 09:00 → 01-26 09:00；组织方哈工大 Lilac 战队，赛宁网安技术支持；冠军直接晋级第十届 XCTF 总决赛；flag 形如 `LilacCTF{...}`。
  - **ACTF 2026**：2026-05-11 落幕；组织方浙江大学 AAA 战队；**610 队 / 4152 人次 / 225 队签到，26 题（Crypto/Misc/Re/Pwn/Web）**，嵌入式设备题是亮点；总榜：dda_com(9343)、昆仑问道、Rainbow7（**Web 难题唯一解**）。
- **官方源**：无统一题解仓；ACTF/LilacCTF 官方以公众号 + 平台公告发布。题解散见先知、ZONE.CI、CTF导航、战队博客。
- **难题清单**：

| 题名 | 分类 | solves/难度 | 一句话考点 | WP |
|---|---|---|---|---|
| Rainbow7 唯一解的 Web 难题 | Web | **唯一解** | ACTF 2026 全场 Web 只此一解（题名未公开） | [ZONE.CI 战报](https://zone.ci/secarticles/wx/532050.html) |
| ACTF 2026 嵌入式设备题 | Misc/硬件 | 亮点题 | 嵌入式设备方向创新题 | [ZONE.CI 战报](https://zone.ci/secarticles/wx/532050.html) |
| LilacCTF 2026 五方向题 | Web/Misc/Pwn/Crypto/Re | 动态分值 | 分站赛入口场 | [官方公告](https://mp.weixin.qq.com/s/iRdsggb64MaOWNN34RNL4A) |

- **高价值 WP**：1) [ACTF2026 落幕战报（dda_com 夺冠 + Rainbow7 Web 唯一解）](https://zone.ci/secarticles/wx/532050.html) 2) [LilacCTF 2026 官方公告](https://mp.weixin.qq.com/s/iRdsggb64MaOWNN34RNL4A) 3) 先知 `xz.aliyun.com` 搜「ACTF 2026 / LilacCTF 2026 writeup」（先知直连有验证门，本机未取到正文）

---

## 汇总：未办 / 未公开（2026）

| 赛事 | 状态 | 往届参考 |
|---|---|---|
| 强网杯 2026（第十届） | 线上赛题解**未公开**；拟态防御资格赛 10/31–11/1 **采集日尚未开赛** | [第九届 2025 quals 归档](https://github.com/CTF-Archives/2025-qwbs9-quals) |
| 网鼎杯 2026 | **未办/未公开**（最新为第四届 2024） | [官网](https://www.wangdingcup.com/) / [决赛 easy_webcam](https://rocketma.dev/2026/05/07/webcam/) |
| 西湖论剑 2026（第九届） | 赛事**已办**（9/22 决赛）但**官方题解未公开** | [第八届 2025 WP](https://blog.xmcve.com/2025/01/19/%E8%A5%BF%E6%B9%96%E8%AE%BA%E5%89%91-2025-Writeup/) |
| NCTF 2026 官方仓 | `X1cT34m/NCTF2026` **未直接确认存在**（组织页未列） | [X1cT34m/Writeup](https://github.com/X1cT34m/Writeup) |

## 取源与检索局限

- **实际取到的国内源**：星盟 XMCVE（`blog.xmcve.com`）、CN-SEC（`cn-sec.com`）、ZONE.CI（`zone.ci`）、CTF导航（`ctfiot.com`）、博客园（`cnblogs.com`）、CSDN、夸智（`kuazhi.com`）、个人技术博客（lrhtony / imsy.cc / z3n1th / himekawa / songhahaha / a1b2rt / 0xburger / blog.sceleri.cc）、ctftime 任务页、以及少量 GitHub 仓（经第三方引用）。
- **未取到正文的源**：先知社区 `xz.aliyun.com`（有反爬验证门，仅通过 `sechub.in` 镜像/搜索结果间接见到标题）；官方公众号文章正文多为转载站（ZONE.CI/CN-SEC）转述。
- **⚠ 校验局限**：本机 `fetch_content` **直连 github.com 全部失败**（`fetch failed`），ctftime tasks 页需经代理 `http://127.0.0.1:7897` 才取到。因此上表所有 GitHub URL 来自**搜索结果标题/第三方站点引用，未逐仓 fetch 校验**；README 是否含 solves/难度标注**未核实**（除 R3CTF 仓描述符外）。
- **ctftime 编号差异**：任务给 R3CTF=#329、D3CTF=#387；实测 **R3CTF=`event/3149`、D3CTF=`event/3201`、NCTF=`event/3206`、SCTF=`event/3314`、NHNC=`event/3180`**。以实测为准。
- **solves 数**：仅 NHNC（Cucumber Farm 3 solves / 一血）、羊城杯（一血/二血/三血）、ACTF（Rainbow7 Web 唯一解）可拿到；其余多数只有分值或"1 篇 writeup"。
