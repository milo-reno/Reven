# ctf-wp —— CTF Writeup 离线库

> 用途：本机离线检索（`kb search "<词>" --top 5`；分类 `ctfwp/*`）。**只收难题**，标准见 `收录标准.md`。
> **版权归原作者**，仅本机查阅，不外发、不再分发。

## 目录

```
ctf-wp/
├── 2025/                    2025 年题解（按方向分）
│   ├── collections/         综合题解合集（多方向一场）
│   ├── pwn/  reverse/  crypto/  web/  misc/
├── 2026/                    2026 年题解（同上结构）
├── _raw/                    原始素材：ctftime 事件页/API JSON、GitHub 检索结果（不是题解）
├── _review/                 我们自己的赛事索引笔记（广度扫描：哪些赛值得看 + 链接 + 难度）
├── INDEX.md                 全库清单（赛事/标题/发布日/原文链接）
├── sources.json             抓取来源清单（wpfetch 的输入）
├── 收录标准.md              只收难题的判据
├── PROVENANCE.md            出处与版权说明
└── _fetch-log.jsonl         抓取记账（按 URL 去重）
```

## 抓取工具

`tools/wpfetch.py --list <sources.json> --min-year 2025 --sleep 0.6`
（自动加来源头、记账、去重；GitHub 走 `ghproxy.net` 前缀）

## 现状（2026-10-13）

- 题解 235 篇，覆盖约 37 场赛事（2025: 163 / 2026: 72）
- 素材 137 个（`_raw/`）、索引笔记 21 个（`_review/`）
- kb 索引中 `ctfwp` 约 7,900 块
