# WP 库 · 入口卡（先读这张，再进具体文件）

> 位置：`D:\AI\dsh\dsh-ctf-mode\kb\`。**只读**资料，不是工作目录。
> **约束（照 `ctf-wp/PROVENANCE.md` 与 `README.md`）**：版权归原作者；**仅本机离线查阅，不外发、
> 不再分发、不用于训练**。向外引用只能给原文 URL（每条都在 `ctf-wp/INDEX.md` 里）。

## 有什么

| 目录 / 文件 | 内容 | 规模 |
|---|---|---|
| `own/` | **我们自己的**：`手法库.md`（跨题型手法沉淀）、`死路库.md`（走不通的路，别重走）、`并发与编码.md`（本机会静默造假结论的两类坑）、`WPs/`（完整题解，含 flag 与关键一步）、`INDEX.md`（一张表看完） | 规模以磁盘为准（别再手写数字：本行曾写「11 文件 / 161 KB」，实际是几十文件 / 1 MB 级） |
| `pi-refs/` | **pi 的实战沉淀**（与 `refs/` 同源但互补，34 篇）：41 个冷门场景索引、web-playbook、filter-bypass、逆向 16 篇（VM / IDA / radare2 / 反调试 / 补丁差分…）、取证流量与内存专题、heap-chains、web3-and-chains | 34 文件 / 266 KB |
| `ctf-wp/2025`、`ctf-wp/2026` | **外部题解语料**，按年 + 方向分桶：`collections`（整场合集）/ `web` / `pwn` / `reverse` / `crypto` / `misc` | 307 篇 / 9.5 MB |
| `ctf-wp/_review` | 我们的策展笔记：难题总表、国内 2026 难题表、国内盲区题清单、赛事清单、lane 记录 | 21 文件 |
| `ctf-wp/INDEX.md` | **全量清单**：年 / 方向 / 赛事 / 标题 / 发布 / 原文 URL | 58 KB |
| `ctf-wp/收录标准.md` | 收录判据：只收难题（solves ≤10–50、官方 hard、高权重赛事、技术含量可验证） | — |
| `ctf-wp/PROVENANCE.md` | 出处、抓取方式、抓不到清单、历次扩源记录 | — |

年份 × 方向篇数：

- **2025**：collections 53 · misc 45 · pwn 31 · web 25 · crypto 18 · reverse 17
- **2026**：misc 40 · pwn 19 · crypto 18 · collections 15 · web 15 · reverse 11

**外国赛事占大头**：PlaidCTF / DiceCTF / SekaiCTF / HITCON / Balsn / corCTF / SECCON / idekCTF /
bi0sCTF / AmateursCTF / Kalmar / ASISCTF / 0CTF …（来源站点：7rocky / arkark / bi0s / huli /
n132 / willsroot / kileak）。**国内难题常直接借鉴这些题 → 卡住先来这里查。**

## 怎么查（用已有的 grep / glob / read，别整读）

1. **按赛事或题名找文件**：`glob` 搜 `kb\**\*DiceCTF*`（文件名带赛事名，最省事）。
2. **按关键词找命中行**：`grep "tcache"` 指向 `kb\ctf-wp` → 只看命中文件的那几段（`read` 带 offset/limit）。
3. **看全量清单**：读 `kb\ctf-wp\INDEX.md`（找赛事、拿原文 URL）。
4. **先看自己人**：`kb\own\手法库.md`（手法）、`kb\own\死路库.md`（死路）、`kb\own\WPs\`（完整题解）——
   比外部语料更贴本机口径。
5. **按难度挑**：`kb\ctf-wp\_review\难题总表.md`、`国内2026难题表.md`、`国内盲区题清单.md`。

**单文件 >3000 token 不许整读**：先 `grep -n '^#' <文件>` 看目录，或按关键词定位，再读那一段。

## 没搬过来的（要用去 pi 那边取）

- `D:\AI\pi-lab\tools\knowledge\ctf-wp\_raw\` —— 137 个原始抓取（ctftime API JSON / GitHub 检索结果，
  **不是题解**；pi 自己的裁定同样是"知识库不收，会稀释检索"）。
- `D:\AI\pi-lab\tools\knowledge\{noptrace,riftx}\` —— 应急手册与 RiftX：本工作台已有 `ir-response`
  技能与 PoC 库覆盖同类用途。
- `D:\AI\pi-lab\tools\ctfpoc`（52 MB）与 `wordlists`（22 MB）—— 本工作台 `vendor\` +
  `tools\match_poc.py`（11290 条）覆盖同类用途。
