# 本机工具

## 速查（新会话先看这几条）
- 选靶/巡检：`seat.mjs` / `lookout.mjs`
- 会话/实验/解码/字典：`lab.mjs` / `exp.mjs` / `decode.mjs` / `dict.mjs`
- 平台：`ctf.mjs`（probe/open/pull/attach/race/submit）；浏览器 `cdpctl.mjs`
- 本地 ELF：WSL（gdb+GEF、pwntools、z3、ROPgadget）；Windows 只打远程/PE
- 收口/恢复：`cap.mjs`（能力清单）/ `case.mjs`（casefile/resume）
- 容器守卫/报告：`slot.mjs guard <qid> | board`（关容器前必查）/ `report.mjs`（一键出 report.md + 截图清单）
- 赛前/槽位：`preflight.mjs`（体检）/ `slot.mjs`（容器租约）
- 附件先扫候选：`ctfgrep.mjs`（flag{}/各赛事前缀/通用 xxx{}/base64 里藏的都捞出来；**只报候选，要过 flagcheck_runner 才算数**）
- 不确定参数：`node bin\<tool> --help`；全量自检：`node bin\selftest.mjs --quick`

- 本模式的 bin\ lib\ roles\ kb\ prompts\ 都在 D:\AI\dsh\dsh-ctf-mode\ ；下文 bin\xxx 均相对它（工作区里没有这些目录）。
- 全量 python：D:\AI\dsh\ctf-venv\Scripts\python.exe（pwntools/z3/pycryptodome/gmpy2/sympy/capstone/unicorn/ropper/PIL/numpy/PyMuPDF/volatility3/sqlmap/dissect 全家）。系统 python 只有一部分；不确定时再跑 bin\ctf-preflight.py（会探 WSL，几秒）。
- CLI 在 venv 的 Scripts：pwn.exe（exp 骨架）、ropper.exe、sqlmap.exe、vol.exe。
- 缺 binwalk/exiftool/zsteg/steghide/stegseek/fcrackzip/rizin/john/hashcat/ewfmount/ewfexport/ewfinfo/objection/zstd/rsactftool/phpggc/jwt_tool/sstimap/hash_extender/hashpump/ysoserial/outguess/stegsolve/padbuster 等：node bin\wsl.mjs tool <名字>（WSL kali 里都有；rsactftool/phpggc/jwt_tool/sstimap/hash_extender/hashpump/ysoserial/outguess/stegsolve 是 2026-11 补的，装在 `/opt/ctf-tools`，`/usr/local/bin` 有包装；ysoserial 与 stegsolve 跑在 **JDK 11** 上 —— ysoserial 有些 gadget 依赖的类新版 JDK 已删，stegsolve 是 GUI，靠 WSLg 开窗）。E01 取证镜像：`wsl.mjs tool ewfmount <镜像> <挂载点>` 挂载、`ewfexport` 拆包、`ewfinfo` 看元信息。长度扩展三件套：`hash_extender` / `hashpump`（同一功能的两种 CLI）；JPEG 隐写：`outguess`（-k 密码 -d 嵌入 / -r 抽取，注意图太小会容量不足）、`steghide`、`stegseek`、`zsteg`。
- **IDA Pro 9.3 有**（`D:\ctf\reverse\IDA-pro9.3`，HEXX64 反编译器 + 许可证到 2033）：`node bin\ida.mjs decompile <二进制> [--out DIR]` 直接出全函数伪代码（实测 89KB PE：219/219 函数 100% 反编译，产物 `pseudocode.c` / `functions.tsv` / `strings.tsv` / `imports.tsv`）。
  - 走的是 **idalib**（`idapro` 模块，已装进 venv 并 `py-activate-idalib.py` 激活）—— 本机这份 9.3 **没有 idat64.exe**，且 `idat.exe -A -S...` 在这里 exit 2 无输出，别用批处理那条路。
  - 自定义 IDAPython 脚本：`node bin\ida.mjs run <脚本.py> <二进制>`（脚本里的 BOM 会自动去掉）；纯 GUI：`node bin\ida.mjs gui <二进制>`。
  - 没装 IDA 的机器上 `ida.mjs` 会退回 WSL r2 / jadx / objdump / capstone 那条路。
- 常驻 CDP 浏览器端口 9334（bin\cdp.mjs）。
- 本地 WP/手段检索：node bin\kb.mjs <词>；提交限速 bin\rate-gate.mjs；每题提交停手闸 bin\submitgate.mjs（check/touch/justify/status）；归档 bin\archive-evidence.mjs。`kb\own` 里另有 2026 版 `traps-2026.json`（2866 条失败尝试，按"失败信号"聚类）/ `TECHNIQUES-2026.md`（技法卡）/ `ATOMS-2026.md`（2431 条长尾原子），从 1049 篇 WP 抽的；卡住时用**你观察到的现象**去搜它，命中就先自检方向再继续。
- 开赛选靶：node bin\seat.mjs（A 线脚速 / B 线抢血）；30 秒巡检：node bin\lookout.mjs watch（主控只读 inbox；子代理用 note 写 exp\<题号>\STATE.jsonl）
- 监工：node bin\supervisor.mjs --root exp --stale 10（🔴 静默太久 / 🟠 **打转**：同一句进展重复 ≥3 次 —— 后者比 mtime 更能抓到"看起来在动其实在绕圈"）
- 多题取舍/难坏判别：先看 `prompts\workflow.md` 的「取舍：难 / 坏 / 值」一节（开局 0 解别看解出人数；坏题 10 分钟砍）。
- 常驻会话：node bin\lab.mjs start <name> -- <argv...>；send/tail/list/stop。gdb/nc/REPL 别每步重开。
- 批量实验：node bin\exp.mjs --spec jobs.json（或 --each list.txt --argv-file tpl.json）；并行跑假设，只回表格 + 命中。
- 一键解码：node bin\decode.mjs "<原文>"（或 --file / --stdin）；多层自动扫，命中 flag 直接给链路。
- WSL pwn：kali-rolling、gdb 17.2 + GEF（系统级 `/etc/gdb/gdbinit` 已 source）、pwntools 4.15、z3、gmpy2、pyzbar、ROPgadget、checksec、one_gadget、patchelf、qemu-user、seccomp-tools 已装；**sage 10.9** 也有（micromamba conda-forge 装，`/opt/mamba/envs/sage`，5.4G，PATH 里直接 `sage`，见下条）；ELF 调试走 WSL，Windows 只打远程。
- sage：`sage script.sage`／`sage -c "..."`／`sage-python -c "import sage.all"`；格、椭圆曲线、GF(p^n)、factor/discrete_log 直接写 sage 语法，别翻成 sympy。**没有 `sage -python`**（10.9 去掉了），用 `sage-python`（venv 里那个 python 3.14 带 sage.all）。
- WSL 取证/杂项：ffmpeg、sox、ImageMagick（convert/identify）、zbarimg、pngcheck、oletools/olevba、strace、ltrace、ewfmount/ewfexport/ewfinfo、stegseek、fcrackzip、rizin、zstd 已装；pyc 反编译 `pycdc`/`pycdas`（≤3.12，3.13 的 pyc 会 Bad MAGIC）；大二进制反编译 `ghidra`（`/usr/bin/ghidra`、headless `/usr/share/ghidra/support/analyzeHeadless`）、r2、jadx。
- 字典库：node bin\dict.mjs list|path|grep；dicts\ 下 17 个整理字典（8.5MB，manifest 记来源）。
- 能力清单：node bin\cap.mjs list|show|check（canonical/legacy/adapter，防选错入口）。
- 断点恢复：node bin\case.mjs resume <题号> --root <工作区>；facts/tried/dead/next 汇总。
- 赛前体检：node bin\preflight.mjs --url <平台URL> [--json]（浏览器/WSL/字典/登录一次过）。
- 容器槽位：node bin\slot.mjs init --cap 3；acquire <题号> / release <题号> / status；满槽拒绝再开。
- 证据账本：ctf-run 自动把命令 + 输出哈希 + 尾部追加到 exp\_team\evidence.jsonl。