# PROVENANCE —— CTF WP 仓库（2025 / 2026 合到一块）

> 2026-10-12 重整：把「2025+ 国内 WP 抓取页」与「2026 外部 WP 研读笔记」**合进同一个仓库**，按年份分桶。
> 抓取脚本 `tools/wpfetch.py`（清单 `sources.json`）｜抓取页 **35** 篇｜研读笔记 **21** 篇｜原始抓取 **137** 个文件（**不入库**）。
> 用途：**仅本机离线查阅**（`kb search "<词>" --kind ctfwp`）。**版权归原作者**，不外发、不再分发、不用于训练。

## 目录结构

```
tools/knowledge/ctf-wp/
├── 2025/<方向>/*.md     # 抓取的外部 WP（按页面发布日期分桶）
├── 2026/<方向>/*.md     # 同上
├── 2026/review/         # 【我们的】2026 外部 WP 研读：notes / study / lanes / 四份总表
├── 2026/raw/            # 抓下来的原始材料（6.3MB）—— **知识库不收**，会稀释检索
├── sources.json / _fetch-log.jsonl / INDEX.md / PROVENANCE.md
```

方向：`web` `pwn` `crypto` `reverse` `misc` `collections` `review`。

## 分桶统计

| 年/方向 | 篇数 |
|---|---|
| 2025/collections | 11 |
| 2025/misc | 11 |
| 2025/pwn | 2 |
| 2025/web | 7 |
| 2026/collections | 3 |
| 2026/misc | 1 |

## 为什么只收 2025 往后

AI/CTF 手法半年一代（见 `docs/参考-外部CTF-agent-可借鉴.md`）。`wpfetch` 默认 `--min-year 2025`：
**页面上识别到更早的发布日期就直接拒收**（已拒 1 篇）；识别不到就不假装确定，头部写 `published: unknown`。

## 抓不到 / 没收录（如实留着）

| 来源 | 赛事 | 原因 |
|---|---|---|
| developer.aliyun.com/article/1683625 | 2025 蓝桥杯省赛 | JS 渲染，正文抓不到（67 字符） |
| hello-ctf.com/sidebar/archives.html | 历届国内赛附件归档 | JS 渲染（18 字符） |
| blog.s1um4i.com | S1U4Mi 战队博客 | 首页被识别为 2023-05-27 → 日期红线拒收（需具体文章 URL） |
| blog.xmcve.com（首页） | 星盟安全团队 | 只是站点首页、无题解内容 → 收录后删除 |
| blog.rkk.moe · miaotony.xyz · blog.csdn.net | DASCTF / 强网杯 | 网络不可达 |

## 怎么加新的

1. `sources.json` 加 `{url, event, dir, year?}`（`dir` ∈ web/pwn/crypto/reverse/misc/collections；`year` 不给就按发布日期/事件名推断）
2. `wpfetch --list tools/knowledge/ctf-wp/sources.json`（幂等；`--force` 重抓；`--default-year` 兜底）
3. `kb build`（`kb search "<词>" --kind ctfwp --cat review|pwn|...`）

> 找候选网址：`wpfetch --from-page <分类页/归档页>`（国内博客大多没有可用 sitemap，列表页里全是链接）。

---

## 2026-10-14 国外硬题扩源（第二批）

操作者：「wp 方面尽量去看看国外的比赛然后弄过来」。本轮两条路：

| 路 | 工具 | 结果 | 备注 |
|---|---|---|---|
| ctftime 写单列表 | `tools/wpforeign.py`（新） | 入库 2 篇（SekaiCTF 2026 11 题合集 57KB / scriptCTF 2026 18KB） | ctftime 2025+2026 的**硬赛事池只有 28 条**，且一半是同一作者把整场写成一页的合集 → 单靠它不够 |
| 7rocky / arkark 站点 sitemap | `tools/wpfetch.py --list sources-foreign-2026.json` | 入库 **22 篇**（7rocky：PlaidCTF / HITCON / DiceCTF / SekaiCTF / corCTF / SECCON / Balsn / TeamItaly；arkark：XS-Leak、AlpacaMark、ASISCTF Quals 2025、SECCON Finals 2026 作问感想） | 7rocky 的 `/ctf/other/<event>/` 列表页是 JS 渲染（8 条"正文太短"失败都是它），**挑战页正文可抓** |

- 来源清单：`sources-foreign-2026.json`（30 条，可复跑；同一本 `_fetch-log.jsonl` 记账去重）。
- 与 `收录标准.md` 一致：**只收硬赛事**（htb-cyber-apocalypse / hacktheboo / hackon 这类入门向目录整批跳过）。
- 顺手修掉 `wpfetch` 一个真缺陷：清单里的 `event` 含 `/`（如 `7rocky/balsn-ctf`）会被当目录分隔符 →
  `write_text` 抛 `FileNotFoundError` **中断整轮抓取**；现已改为一律走 `slugify(event)`，且单条写盘失败只跳过不带走整轮。

## 2026-10-14 第三批：2025+ 国外扩源（多站点扫描）

操作者：「多去搜搜国外比赛的 wp，要 2025 年往后的」。做法：先扫 25 个国外 CTF/安全博客的
`sitemap.xml / index.xml / atom.xml / feed`（`curl` 探活 + 跟随 sitemapindex 一层），
**按 URL 里的年份**筛 2025+，无年份路径只留硬赛事（靠 `wpfetch --min-year 2025` 的发布日期红线兜底）。

| 站点 | 本轮收获 | 说明 |
|---|---|---|
| 7rocky.github.io | **34 篇**（PlaidCTF / HITCON / DiceCTF / SekaiCTF / corCTF / SECCON / Balsn / TeamItaly / m0lecon 的 pwn-rev-crypto-web） | 站点**没有 feed、也没有可用发布日期**（`article:published_time` 是空标签）→ 严格说年份不可证；按**首页最近列表**取样，"2025+" 是我按站点活跃度的判断，不是页面证据（正文里出现 `readme-2023` 这类明确旧年份的已删） |
| blog.bi0s.in | 11 篇（bi0sCTF 2025 的 Web/RE/Pwn） | URL 带年份，可靠 |
| blog.huli.tw | 11 篇（2025-2026 的 Web/供应链/网络） | URL 带年份，可靠（中英双份已去重） |
| blog.arkark.dev | 4 篇（XS-Leak / AlpacaMark / ASISCTF Quals 2025 / SECCON Finals 2026） | 可靠 |
| n132.github.io | 5 篇（CorCTF 2025 Pwn / 内核 CFI / syzkaller） | 可靠 |
| kileak.github.io | 2 篇（BlitzCTF Shellphobia / ROP-Phobia） | 可靠 |
| www.willsroot.io | 2 篇（内核 KSMBD 0-click / syzkaller） | 可靠（研究向，非比赛） |
| blog.hamayanhamayan.com · ptr-yudai · downunderctf.com | 各 1~2 篇 | 可靠 |

- 清单：`sources-foreign-2025plus.json`（91 条，可复跑）＋ 早期 `sources-foreign-2026.json`（30 条）。
- 本轮脚本是**一次性 digger**（未入库）；要复现请用 `wpforeign`（ctftime 路线）+ `wpfetch --discover`（站点路线）。
- 失败样本：n132 的 feed 里是相对链接（`/2025/...`），我第一版正则拼成了 `https://github.com/n132/...` → 5 条 `http 0`；
  已按正确绝对 URL 重抓（见上表）。**教训**：feed 里的 `href` 需要 `urljoin(base, href)`，不能直接当绝对地址。
