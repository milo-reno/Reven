# NOTICE —— dsh-ctf-mode 的来源与许可

## 本包自己写的部分

`package.json`、`cordis.patch.yml`、`skills/ctf-kit/SKILL.md`、`roles/*.md` 为本工作台新写。

## 知识层的来源

`refs/`（11 个模块知识库）与 `skills/ctf-playbook/` 来自开源项目
[SeaOf0/dsh-redteam-model](https://github.com/SeaOf0/dsh-redteam-model) 的 `modes/ctf-solver/`，
MIT 许可（原文见 `refs/LICENSE`）。本地副本：`D:\AI\dsh\_research\dsh-redteam-model\`。

移植时做过的改动（保持可追溯）：

1. 手册里指向**本模式不存在的插件工具**的段落改写为落文件做法
   （`gates_list` / `stage_gate` / `redteam_*` / `operation_*` / `campaign_memory_*` / `trace_*` /
   `httpx_probe` / `ffuf_fuzz` / `nuclei_scan` / `webshell_*` / `ecosystem-cooperation` 等）。
2. 技能 frontmatter 压成 `name` + 一行 `description`（去掉 `license` / `compatibility`），
   授权信息移到本文件与 `refs/LICENSE`。
3. 删除 `refs/README.md`（平铺 `.md` 会被技能发现器当无效技能刷警告；路由表已在手册里）。

## pi-lab 的借鉴

`skills/ctf-kit/SKILL.md` 与 `roles/*.md` 的形态借鉴自 `D:\AI\pi-lab`
（`skills/ctf-kit`、`.pi/agents/ctf-*.md`）：把"本机工具入口 + 上下文纪律 + 卡住时的顺序 + 通用武器"
收进一张按需加载的卡，把复核/侦察职责写成可粘贴的角色卡，而不是塞进常驻 persona。

## 工具链与预检（本包新增，不属于任何上游）

- `bin/ctf-preflight.py` —— 一次调用列出：python 版本、**两个解释器各自的库**、CLI 工具面
  （nmap / ffuf / nuclei / httpx / gdb / objdump / strings / jadx / tshark / docker / wsl … 与缺失项）。
  落地的是"环境即能力"：把"本机有什么"从模型猜测变成一次实测（猜错就是一轮白跑）。
- `D:\AI\dsh\ctf-venv` —— 一个什么都装的 CTF python 环境（pwntools / z3 / pycryptodome / gmpy2 /
  sympy / capstone / unicorn / ropper / PIL / numpy / PyMuPDF / py7zr / sqlmap / volatility3）。
  机器上另有系统 python（已带 pwn / z3 / Crypto / PIL / numpy / PyMuPDF）；两个解释器都留着，
  **用哪个先看 preflight 输出**，别猜。

## WP 语料（`kb/`）—— **有额外使用约束，别忽略**

来源：`D:\AI\pi-lab`（pi 的离线知识库）。

| 搬了什么 | 来源路径 | 规模 |
|---|---|---|
| `kb/ctf-wp/{2025,2026}` | `pi-lab\tools\knowledge\ctf-wp\` | 307 篇题解 / 9.5 MB |
| `kb/ctf-wp/_review` | 同上 | 21 篇策展笔记（难题总表 / 国内难题表 / 盲区清单 / lanes） |
| `kb/ctf-wp/{INDEX.md, PROVENANCE.md, 收录标准.md, sources*.json, _fetch-log.jsonl}` | 同上 | 索引、出处、收录判据、抓取台账 |
| `kb/own/` | `pi-lab\docs\writeups\`（手法库 / 死路库 / WPs / INDEX） | 11 文件 / 161 KB |

### `kb/pi-refs/` —— pi 的实战沉淀（34 篇 / 266 KB）

与 `refs/` **同源**（都出自同一批 MIT 知识库），所以只搬了 `refs/` 里**没有的**那些篇：
`ctf-kit/competition-scenario-index.md`（**41 个冷门场景索引**）、`web-playbook.md`、`filter-bypass.md`、
`ctf-reverse/` 16 篇（`artifact-routing` / `asm-reading-patterns` / `dsl-vm-reverse` / `vm-host-abuse` /
`dotnet-reverse` / `js-reverse-webpack` / `patch-diff-1day` / `xversion-symbol-diff` / `tool-ida` /
`tool-radare2` / `anti-debug-techniques` / `edr-bypass-re` …）、`ctf-forensics/` 流量与内存专题 5 篇、
`ctf-pwn/heap-chains.md`、`ctf-crypto/web3-and-chains.md`、`ctf-binary/firmware-pentest.md`、
`ctf-osint/vision-to-semantics.md`、各模块的 `shared-playbook.md`（同内容只留一份）。

**故意没搬**各模块的 `btfly-SKILL.md` —— 那是同一模块的第二本规则书，两本并存时冲突无从裁决
（pi 自己的导入说明里也是这个裁定）。

**约束（照原库 `PROVENANCE.md` 与 `README.md`，逐字照搬）：版权归原作者；仅本机离线查阅，
不外发、不再分发、不用于训练。** 对外引用只能给原文 URL（每条都在 `kb/ctf-wp/INDEX.md` 里）。
本包因此**不得对外分发**（与 `refs/` 的 MIT 部分不同 —— 那部分可以分发，`kb/` 这部分不行）。

没搬的：`ctf-wp\_raw\`（137 个原始抓取：ctftime API JSON / GitHub 检索结果，不是题解；
pi 自己的裁定也是"知识库不收，会稀释检索"）、`tools\knowledge\{noptrace,riftx}`（应急手册与
RiftX —— 本工作台已有 `ir-response` 与 PoC 库）、`tools\ctfpoc` 与 `wordlists`（本工作台
`vendor\` + `tools\match_poc.py` 覆盖同类用途）。映射见 `kb/MAP.md`。
