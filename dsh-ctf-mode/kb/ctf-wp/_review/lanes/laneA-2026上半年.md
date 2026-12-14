# laneA — 2026 上半年重点赛事 广度索引

> 产出：`work/wp-2026/lanes/laneA-2026上半年.md`
> 范围：任务给定的 17 场（任务写"16 场"，实列 17 条，已按 17 场全做）
> 方法：ctftime API + 事件页取 weight/队伍数；GitHub 原始仓 README / 目录树取官方题解与 points+solves；GitHub HTML 检索找第三方 WP。
> 证据纪律：**每条链接都真访问过或来自搜索结果**；有 solves/难度数据的逐题列出，没有的写「搜不到」，不编。

## 工具说明（影响你怎么信任本文）

本次运行**没有 `web_search` / `fetch_content`**（worker 严格工具白名单里没有）。改用：`curl -x http://127.0.0.1:7897`（Clash 代理）直连 `ctftime.org` / `api.github.com` / `raw.githubusercontent.com` / `github.com`，配合 `github.com/search?type=repositories` 的 HTML 结果做检索。
- ctftime 事件页用浏览器 UA + 代理 `curl` 可取（普通无 UA 直连会 403），**未**走 `fetch_content`。
- GitHub 匿名 API 60/h 很快打满，故官方仓定位主要靠 HTML 搜索 + 直连猜测/org 列表。
- `duckduckgo.com` / `google.com` / `bing.com` 在本环境均不可用（202 / 302 / 地区污染），所以**没有通用搜索引擎**，第三方 WP 全部来自 GitHub 搜索，可能漏掉纯博客 WP。

---

## 0. 总览表

weight = ctftime rating weight（ctftime API 实测）；队伍数 = ctftime 事件页「N teams total」文本。

| # | 赛事 | 日期(UTC) | weight | 队伍数 | 官方源（题包/题解） | 难题判据 |
|---|---|---|---|---|---|---|
| 1 | LA CTF 2026 | 02-07~09 | 53.58 | 955 | [uclaacm/lactf-archive](https://github.com/uclaacm/lactf-archive/tree/main/2026) (2026/) | 官方无 solves；第三方部分 |
| 2 | SECCON CTF 14 Finals | 02-28~03-01 | 37.00 | 9 (国际决赛) | **搜不到**（SECCON org 仅到 SECCON2023） | 搜不到 |
| 3 | DiceCTF 2026 Quals | 03-07~08 | 100.00 | 496 | ★[dicegang/dicectf-quals-2026-challenges](https://github.com/dicegang/dicectf-quals-2026-challenges) | README 带 points+solves |
| 4 | KalmarCTF 2026 | 03-27~29 | 49.97 | 324 | ★[kalmarunionenctf/kalmarctf](https://github.com/kalmarunionenctf/kalmarctf/tree/main/2026) (2026/) | README 带 points+solves |
| 5 | VolgaCTF 2026 Qualifier | 03-28~29 | 38.67 | 324 | **搜不到**（仅有 [volgactf-2026-final-101](https://github.com/VolgaCTF/volgactf-2026-final-101)，是线下决赛攻击赛） | 搜不到 |
| 6 | Codegate CTF 2026 Preliminary | 03-28 | 62.00 | 388 | **搜不到**（Codegate 不公开题包） | 第三方 WP |
| 7 | NCTF 2026（国内） | 04-04~05 | 25.00 | 426 | ★[X1cT34m/NCTF2026](https://github.com/X1cT34m/NCTF2026) | 题单，无 solves |
| 8 | b01lers CTF 2026 | 04-18~20 | 66.00 | 411 | ★[b01lers/b01lers-ctf-2026-public](https://github.com/b01lers/b01lers-ctf-2026-public) | 第三方难度标注 |
| 9 | UMDCTF 2026 | 04-24~26 | 85.48 | 762 (官方 README 记 1239) | ★[UMD-CSEC/UMDCTF-Public-Challenges](https://github.com/UMD-CSEC/UMDCTF-Public-Challenges) | 搜不到逐题 solves |
| 10 | Break The Syntax CTF 2026 | 05-08~10 | 56.25 | 342 | ★[PWrWhiteHats/BtS-2026-Writeups](https://github.com/PWrWhiteHats/BtS-2026-Writeups) | 官方组织方题解仓 |
| 11 | TJCTF 2026 | 05-15~17 | 65.05 | 947 | **搜不到**（TJCSec 未公开 2026 题包） | 搜不到 |
| 12 | DEF CON CTF Qualifier 2026 | 05-22~24 | 63.22 | 673 | **搜不到**（`Nautilus-Institute/quals-2026` 404） | 搜不到 |
| 13 | Grey Cat The Flag 2026 Quals | 05-30~31 | 47.50 | 418 | ★[NUSGreyhats/greyctf26-challs-public](https://github.com/NUSGreyhats/greyctf26-challs-public) | README 带 estimated difficulty(1-5) |
| 14 | GPN CTF 2026 | 06-05~06 | 69.00 | 613 | **搜不到**（kitctf org 最新公开为 gpnctf-23） | 搜不到 |
| 15 | SCTF 2026（国内·Syclover） | 06-14~15 | 29.12 | 200 | ★[SycloverTeam/SCTF-2026](https://github.com/SycloverTeam/SCTF-2026) | 第三方难度标注 |
| 16 | Google Capture The Flag 2026 | 06-19~21 | 88.82 | 未找到 | △[google/google-ctf](https://github.com/google/google-ctf/tree/main/2026)（2026 仅 hackceler8） | 搜不到 |
| 17 | SekaiCTF 2026 | 06-27~29 | 79.25 | 925 | ★[project-sekai-ctf/sekaictf-2026](https://github.com/project-sekai-ctf/sekaictf-2026) | README 带 Difficulty+Solves |

★ = 官方源含 difficulty/solves 或完整题包；△ = 部分公开。

---

## 1. LA CTF 2026

- weight **53.58** ｜ 955 队 ｜ 2026-02-07 ~ 02-09
- **官方源**：<https://github.com/uclaacm/lactf-archive/tree/main/2026>（完整题包，含 `challenge.yml`；**无 solves 字段**）
- 分类目录：`crypto/ misc/ pwn/ rev/ web/ admin-bot/ welcome/`
  - web：ad-note, ad-note-revenge, append-note, blogler, bobles-and-narnes, clawcha, extend-note, glotq, job-board, lactf-invoice-generator, mutation, narnes-and-bobles, single-trust, the-trial
  - pwn：adventure, ourukla, refraction, scrabasm, tcademy, this-is-how-you-pwn-the-time-war, tic-tac-no
- **难题清单**：官方仓无 solves，**全量解出数搜不到**。第三方（出题人 pstormstar 自题）给出其本人 8 题的 solves：
  - flag-irl | misc | 36 solves / 278 pts | — | [pstormstar REPO](https://github.com/pstormstar/lactf-2026-challenges-writeups)
  - error-correction | misc | 143 / 144
  - not-so-lazy-trigrams | crypto | 217 / 117
  - lactf-1986 | rev | 256 / 110
  - flag-finder | rev | 168 / 132
  - the-fish | rev | 306 / 105
  - lazy-bigrams | crypto | 319 / 104
  - tic-tac-no | pwn | 475 / 101
  - endians | misc | 603 / 100
- **高价值 WP**：
  - <https://github.com/pstormstar/lactf-2026-challenges-writeups>（出题人自解，带 solves/points）
  - <https://github.com/hax1ng/LACTF2026>
  - <https://github.com/Lcram33/LA-CTF-2026>

## 2. SECCON CTF 14 Finals

- weight **37.00** ｜ **9 队**（International Finals）｜ 2026-02-28 ~ 03-01（Domestic Finals = ctftime 3107，同 weight）
- **官方源**：**搜不到**。SECCON 官方 GitHub org 公开仓止于 `SECCON2023_final_CTF` / `SECCON2023_online_CTF`，**无 2024/2025/2026**。
- **难题清单**：搜不到（无官方题解、无解出数据）
- **高价值 WP**：Finals 级 WP **搜不到**。仅搜到 **SECCON Beginners 2026**（另一赛事）的 WP：<https://github.com/RomaruDaze/seccon-ctfb-2026>、<https://github.com/mio-mio/seccon_ctf4b_2026> —— 注意这不是 Finals。

## 3. DiceCTF 2026 Quals

- weight **100.00**（本轮最高）｜ 496 队 ｜ 2026-03-07 ~ 03-08
- **官方源**：★ <https://github.com/dicegang/dicectf-quals-2026-challenges>（README 索引带 **Points + Solves**，逐题目录含官方题解）
- **难题清单**（官方 solves，取最少 6 题）：
  | 题名 | 分类 | solves/points | 考点 |
  |---|---|---|---|
  | dicewallet | web | 2 / 443 | 钱包类 web（官方题解在题目录） |
  | cornelslop | pwn | 6 / 318 | — |
  | pytecoding | misc | 20 / 196 | — |
  | carry-the-flame | crypto | 32 / 165 | — |
  | leadgate | misc | 37 / 157 | — |
  | yaps | misc | 56 / 139 | — |
  （另有 the-2000s-american-housing-crisis crypto 68、another-onion rev 81、garden pwn 85）
- **高价值 WP**：
  - 官方题目录内即含 writeup；<https://github.com/dicegang/dicectf-quals-2026-challenges>
  - <https://github.com/hax1ng/dicectf2026-writeups>（10 题：Pwn/Rev/Crypto/Misc）
  - <https://github.com/W1-Projects/Writeup-DiceCTF-2026-Quals>

## 4. KalmarCTF 2026

- weight **49.97** ｜ 324 队 ｜ 2026-03-27 ~ 03-29
- **官方源**：★ <https://github.com/kalmarunionenctf/kalmarctf/tree/main/2026>（README 带 **Points + # solves**，scoreboard 冠军 sarrus / FMC / rasmusfaber）
- **难题清单**（官方 solves，从最少取）：
  | 题名 | 分类 | solves/points |
  |---|---|---|
  | RBG+++ | crypto | 1 / 1000 |
  | müsli | pwn | 1 / 1000 |
  | Linkme | rev | 1 / 1000 |
  | varmarunionen | web | 1 / 1000 |
  | works as specified, definitely | web | 1 / 1000 |
  | MissingNo.3 | crypto | 2 / 817 |
  | File Server | pwn | 2 / 817 |
  | faulty | pwn | 2 / 817 |
  | Flagchecking as a Service | pwn | 7 / 500 |
  | impossible pygolf | misc | 9 / 448 |
  | Aperi et Inveni | web | 10 / 427 |
- **高价值 WP**：官方题解在仓内（上述 URL）。独立博客 WP **搜不到**（GitHub 检索无结果）。

## 5. VolgaCTF 2026 Qualifier

- weight **38.67** ｜ 324 队 ｜ 2026-03-28 ~ 03-29
- **官方源**：Qualifier 题包 **搜不到**。VolgaCTF 官方 org 仅公开平台/主题仓（`volgactf-qualifier*`）与线下 **`volgactf-2026-final-101`**（final 攻击赛，非 Qualifier）。
- **难题清单 / WP**：**搜不到**。

## 6. Codegate CTF 2026 Preliminary

- weight **62.00** ｜ 388 队 ｜ 2026-03-28
- **官方源**：**搜不到**（Codegate 惯例不公开题包；官方赛制说明见 ctftime 页）。(决赛晋级：General Division 前 20 队)
- **难题清单**：无官方 solves → 搜不到。
- **高价值 WP**：<https://github.com/CloudTronUSA/codegate2026-writeups>（逐题 WP，含 solve 脚本；分 blockchain/crypto/misc/pwn/rev/web）

## 7. NCTF 2026（国内）

- weight **25.00** ｜ 426 队 ｜ 2026-04-04 ~ 04-05
- **官方源**：★ <https://github.com/X1cT34m/NCTF2026>（X1cT34m/NJUPT，NCTF 组织方；README 带出题人题单，仓内含题包与 writeups）
- **难题清单**：官方仓**无 solves 数**，仅题单。Web 题较硬（出题人 PureStream/X1r0z）：
  - Openshell | web | X1r0z
  - N-Horse / N-MinSite / N-RustPICA | web | PureStream
  - Encryption / Ez_RSA / Hard_RSA / RNG GAME | crypto | SeanDictionary
  - 鸡爪流高手 / Pay For 2048 / Hook My Secret / VM Encryptor | rev | Spreng
- **高价值 WP**：仓内 writeups；独立博客 **搜不到**。

## 8. b01lers CTF 2026

- weight **66.00** ｜ 411 队 ｜ 2026-04-18 ~ 04-20
- **官方源**：★ <https://github.com/b01lers/b01lers-ctf-2026-public>（题包 `src/{crypto,jail,misc,osint,pwn,rev,web}`，**无 solves 数**）
- **难题清单**（第三方 hax1ng 标注难度，非官方 solves）：
  - qss (Quantum Secret Sharing) | crypto | Hard
  - Reflections | misc | Hard
  - KOTH — Pickelang | misc | Hard
  - Shakespeare's Revenge / tiles+ai / Piano / Indirect Memory Access | rev | Hard
  - Through The Wall (kernel) | pwn | Hard（作者**未解出**，仅记录尝试）
- **高价值 WP**：
  - <https://github.com/hax1ng/b01lers-ctf-2026>（含 flag + exploit）
  - <https://github.com/TrangTuanAnh/B01lers-CTF-2026>
  - <https://github.com/W1-Projects/b01lersCTF-2026>

## 9. UMDCTF 2026

- weight **85.48** ｜ ctftime 762 队 / **官方 README 记 1239 队**（口径不同，以官方仓为准可写 1239）｜ 2026-04-24 ~ 04-26
- **官方源**：★ <https://github.com/UMD-CSEC/UMDCTF-Public-Challenges>（历年题包；README 列表给 weight/队伍数）＋ 组织方 writeups 仓 <https://github.com/UMD-CSEC/Public-Writeups>
- **难题清单**：逐题 solves **搜不到**。
- **高价值 WP**：
  - <https://github.com/JackeOLantern/umdctf2026>
  - <https://github.com/hax1ng/UMDCTF-2026>
  - <https://github.com/milondas0002/UMDCTF-2026-Solution>

## 10. Break The Syntax CTF 2026

- weight **56.25** ｜ 342 队 ｜ 2026-05-08 ~ 05-10（主办：KN White Hats / PWr）
- **官方源**：★ <https://github.com/PWrWhiteHats/BtS-2026-Writeups>（主办组织方题解仓）
- **难题清单**：官方仓内题解按难度/分类；**统一 solves 表搜不到**。第三方 WP 见下。
- **高价值 WP**：
  - <https://github.com/PWrWhiteHats/BtS-2026-Writeups>（官方）
  - <https://github.com/mgumiela/BtSCTF-2026-writeups>
  - <https://github.com/ArturBieniek4/BTS2026-CTF-Writeups>
  - <https://github.com/mujben/BtSCTF-2026-writeups>

## 11. TJCTF 2026

- weight **65.05** ｜ 947 队 ｜ 2026-05-15 ~ 05-17（主办：tjcsc）
- **官方源**：**搜不到**（TJCSec 未公开 2026 题包）。
- **难题清单**：**搜不到**（无官方 solves/难度）。
- **高价值 WP**：
  - <https://github.com/Draxen-0x/TJCTF-2026>（Reverse 3 题：Polaroid/Remoose/Rotated）
  - <https://github.com/Vatsallavari/TJCTF-2026>

## 12. DEF CON CTF Qualifier 2026

- weight **63.22** ｜ 673 队 ｜ 2026-05-22 ~ 05-24（主办：Nautilus Institute）
- **官方源**：**搜不到**。`Nautilus-Institute/quals-2026` → **404**（该 org 惯例赛后较久才公开）。
- **难题清单**：搜不到。
- **高价值 WP**：<https://github.com/ouuan/gzip-analyzer>（单题，来自 GitHub 搜索「DEF CON CTF qualifier 2026」命中）。其余 **搜不到**。

## 13. Grey Cat The Flag 2026 Qualifiers

- weight **47.50** ｜ 418 队 ｜ 2026-05-30 ~ 05-31（主办：NUS Greyhats）
- **官方源**：★ <https://github.com/NUSGreyhats/greyctf26-challs-public>（`quals/` + `finals/`；README 带 **Estimated Difficulty (1-5)**，无 solves 数）
- **难题清单**（官方难度，取高分段）：
  | 题名 | 分类 | 官方难度(1-5) | 考点（官方一句） |
  |---|---|---|---|
  | If Models Could Dream | ai | **5** | Extract the flag from a World Model's dreams |
  | 3d-maze | rev | **4.5** | 用迷宫移动在栈 VM 上构造合法 RC4 字节码 |
  | Jurgen's Revenge | ai | 4 | ML 可解释性 |
  | dbench_jumbf | pwn | 4 | C2PA/JUMBF JPEG 元数据解析器堆破坏 |
  | Greyhats Gallery | web | 4 | 相册 ZIP 上传 → procfs/libuv signal-pipe RCE 链 |
  | SeeTeeEffedIn | web | 4 | Postgres REFINT 级联 SQL 注入 |
  | caexor | crypto | 3 | LLL CVP + 误差向量转 xor |
- **高价值 WP**：
  - <https://github.com/jloh02/greyctf-2026-go-going-goen>
  - <https://github.com/VAD37/greyctf-2026>
  - <https://github.com/nhannht/nusgreycat>

## 14. GPN CTF 2026

- weight **69.00** ｜ 613 队 ｜ 2026-06-05 ~ 06-06（主办：KITCTF）
- **官方源**：**搜不到**。kitctf 官方 org 最新公开题为 `gpnctf-23`，**无 2024/2025/2026**。
- **难题清单**：**搜不到**（无官方 solves/难度）。
- **高价值 WP**：
  - <https://github.com/Hochschule-Esslingen-CTF-Team/GPN-CTF-2026-Writeups>
  - <https://github.com/Lutelan/GPN-CTF-2026>
  - <https://github.com/hax1ng/GPN-CTF-2026>
  - <https://github.com/bahylol/GPN-CTF-2026>

## 15. SCTF 2026（国内 · Syclover）

- weight **29.12** ｜ 200 队 ｜ 2026-06-14 ~ 06-15（主办：Syclover / 成都信息工程大学）
- **官方源**：★ <https://github.com/SycloverTeam/SCTF-2026>（题包 `Crypto/ Misc/ Pwn/ Reverse/ Web`；README 极简，**无 solves**）
  - Web: Transit Privilege, Treasury Gateway, Web Shop, great-sql, phpStilAlive
  - Pwn: CHAOS;HEAD, ParcelBridge Vault, UBW, heapMage, kMage, slang
  - Reverse: Alice, BrainfOok, GuardMaster, Zombie_progression, babel_furnace, ghost_projection
- **难题清单**（第三方 hax1ng 标难度/分值；官方无 solves）：
  - babel_furnace | rev | Hard(~1000 pts)
  - ghost_projection | rev | Hard(1000 pts) — 作者仅**部分**（oracle 建成，passphrase 未还原）
  - heapMage | pwn | Hard (571 pts)
  - CHAOS;HEAD / slang | pwn | Hard
  - Cuneiform / Cipher Chain / Invincible | crypto | Hard
  - Don't Poison Me / SYC4113 / The Last Honest Witness | misc | Hard
- **高价值 WP**：
  - <https://github.com/hax1ng/SCTF-2026-writeups>（第 7 名 W4llz，逐题 md+pdf+solve）
  - <https://github.com/s1d15/SCTF-2026>
  - <https://github.com/warm-milk-foam/SCTF-2026-Forensics-Writeups>

## 16. Google Capture The Flag 2026

- weight **88.82** ｜ 队伍数 **未找到**（ctftime 事件页**无 Scoreboard**）｜ 2026-06-19 ~ 06-21
- **官方源**：△ <https://github.com/google/google-ctf/tree/main/2026> —— **2026 目录下目前仅 `hackceler8`**（AI 赛道），主赛解题赛题包**未公开**（该仓惯例赛后逐步补）。根 README：<https://github.com/google/google-ctf/blob/main/README.md>
- **难题清单**：**搜不到**。
- **高价值 WP**：GitHub 检索「Google CTF 2026 writeup」**无结果** → **搜不到**。

## 17. SekaiCTF 2026

- weight **79.25** ｜ 925 队 ｜ 2026-06-27 ~ 06-29
- **官方源**：★ <https://github.com/project-sekai-ctf/sekaictf-2026>（README 带 **Difficulty(1–6⟡) + Solves**，逐题目录含官方 writeup + 源码）
- **难题清单**（官方 solves，从最少取）：
  | 题名 | 分类 | solves | 官方难度 |
  |---|---|---|---|
  | pwnable document fabricator | misc | **0** | 6⟡ (Append) |
  | 3in1 | pwn | **1** | 5⟡ (Master) |
  | nevm | rev | **1** | 4⟡ (Expert) |
  | echo-chamber | pwn | 6 | 3⟡ (Hard) |
  | Filtered Reality | web | 7 | 4⟡ (Expert) |
  | MTE | pwn | 9 | 4⟡ (Expert) |
  | apbq-rsa-iv | crypto | 11 | 5⟡ (Master) |
  | EnD | web | 26 | 4⟡ (Expert) |
  | pokemon park revenge | misc | 27 | 6⟡ (Append) |
  | Iihash | crypto | 29 | 5⟡ (Master) |
  | pokemon park | misc | 29 | 5⟡ (Master) |
- **高价值 WP**：
  - 官方：<https://github.com/project-sekai-ctf/sekaictf-2026>（每题目录内 writeup）
  - <https://github.com/hax1ng/Sekai-CTF-2026>（自称 15 solves，Team W4llz 第 2 名）
  - <https://github.com/sweetblades/SekaiCTF2026>
  - <https://github.com/tankist0x01/Sekai-CTF-2026> / <https://github.com/Abdelkad3r/SekaiCTF-2026>

---

## 附：本 lane 的“难题”计数与缺口

- **带官方 solves 的赛事（3）**：DiceCTF、KalmarCTF、SekaiCTF —— 共列出 **28 题**（Dice 6 + Kalmar 11 + Sekai 11）。
- **带官方难度（无 solves）的赛事（1）**：GreyCat Quals（7 题高分段列出）。
- **仅第三方难度/分值**：LA CTF（部分）、b01lers、SCTF。
- **只有题单、无 solves/难度**：NCTF。
- **官方源/难题均搜不到的场次（6）**：SECCON CTF 14 Finals、VolgaCTF 2026 Qualifier、Codegate 2026、TJCTF 2026、DEF CON Qualifier 2026、GPN CTF 2026；外加 Google CTF 2026（主赛题包未公开）。
- **已知方法学缺口**：无通用搜索引擎（DDG/Google/Bing 均不可用），第三方纯博客 WP 会漏；ctftime 不提供逐题 solves，故凡官方仓没写 solves 的场次就查不到。

## 下一步建议

1. 对带官方 solves 的 3 场（Dice / Kalmar / Sekai）可直接进“精读”lane，逐题拉官方 writeup。
2. 对 6 场“官方源搜不到”的，改用赛后 3–6 个月复查 GitHub（`dicegang`/`Nautilus-Institute`/`kitctf`/`SECCON` org）——本仓通常延迟公开。
3. Google CTF 2026 主赛题包需复查 `google/google-ctf/tree/main/2026` 是否补齐。
