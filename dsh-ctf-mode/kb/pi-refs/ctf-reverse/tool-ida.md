# IDA / Ghidra 工作流（本机桥 + 通用分析顺序）

> **来源**：`reverse-skill` 仓库 `skills/ida-reverse/`（MIT License, Copyright (c) 2026 zhaoxuya520）。
> ⚠ **大幅改写**：上游整套是围绕 **Windows 上 `ida-pro-mcp` HTTP 服务 + PowerShell 脚本**
> （`start.ps1` / `open.ps1` / `watchdog.ps1` / 端口 13337 / `%LOCALAPPDATA%\reverse-skill\ida-mcp\`）写的，
> **本机没有这套 MCP**。本篇只保留**可迁移的分析方法论**，并把调用面换成本机真实的 `ida` / `ghidra` 桥。

---

## 本机的调用面（唯一事实来源：`tools/TOOLS.md`）

```bash
ida check                                  # 先确认路径（IDA/Ghidra/JDK 都在这条命令里报）
cp ./chall /mnt/d/AI/tmp/ && ida /mnt/d/AI/tmp/chall --decompile   # → chall.decomp.c（Hex-Rays 伪码）
ida /mnt/d/AI/tmp/chall                    # → chall.asm + chall.i64（文本反汇编，不弹 GUI）
ghidra /mnt/d/AI/tmp/chall                 # headless import + 自动分析（项目在 D:\AI\tmp\ghidra-proj）
```

**要点**：
- `ida` 是**文本模式批处理**，2026-09-30 实测 `/bin/true` 出 256 KB 反汇编、伪码 `成功 124 / 失败 0`。
- **原件放 `/mnt/d/AI/tmp/` 再喂进去**（本仓在 `/mnt/d`，小文件读写慢；tmp 在快盘）。
- 需要 GUI 交互（看图形化 xrefs、手动改名、IL 编辑）→ **去 Windows 侧**开 `tools/win/IDA_Pro_v8.3_Portable/ida64.exe`。
- ⚠ **`.i64` / `.id0` / `.id1` / `.nam` 被占用**是常见坑（进程没退干净 → 下次报"权限不足"）。
  不是杀进程树，而是**换副本目录**重开（`cp` 到新的 tmp 子目录）。

---

## ★ 分析顺序（别跳步，跳了要回头）

| 步 | 做什么 | 命令 / 位置 |
|---|---|---|
| 1 | **概况 + 导入表**（硬门） | `rabin2 -I -i -E <bin>` / `file` / `checksec` |
| 2 | 字符串与可疑常量 | `strings -n 6`、`r2 -zz`、`rabin2 -z` |
| 3 | 入口 → `main` | `ida` 出 asm 后找 `_start`/`main`；`r2 -A -c 'afl~main'` |
| 4 | 关键函数"深挖" | 关切判断、输入校验循环、加解密常量 |
| 5 | **交叉引用（xrefs）验证** | 谁调用了它 / 谁读了那个全局 —— **这一步最常被跳过** |
| 6 | 数据流 | 输入从哪来 → 到哪去；中间经过了哪几个转换 |
| 7 | 记录 + 复算 | 脚本重实现校验逻辑，确认结果 |
| 8 | 出结论 | 三级标注（原始输出 / 推断 / 已验证） |

### 为什么第 1 步是「硬门」

**导入表（IAT）是本机能力画像**：有 `socket/connect` → 网络题；有 `VirtualAlloc/VirtualProtect` → 注入或 JIT；
有 `Crypt*`/`BCrypt*` → 有加密；什么都没有（IAT 过干净）→ **加壳或动态解析 API 的强嫌疑**。

**判据**：导入表为空 / 解析失败 / 工具报错，**不算"跳过"** —— 把失败现象与原始输出记下来，
然后走动态路线（`pggdb` 断 `GetProcAddress` / 内存 dump）。

### 第 5 步的具体做法

```bash
# IDA asm 产物里直接 grep（最快）
grep -n "^sub_[0-9A-F]* proc" chall.asm | head -40        # 函数清单
grep -n "call.*sub_" chall.asm  | head -40                # 调用图
  
# radare2 的 xref 更直观（r2 已装）
r2 -A -q -c 'axt @ sym.check_flag' ./chall                # 谁引用了这个函数
r2 -A -q -c 'axt @ str.flag_format' ./chall               # 谁引用了这个字符串
```

> ★ 自研 VM / 多层调度的题，**xrefs 是唯一能把你从"函数海洋"里捞出来的东西**：
> 从字符串/错误提示反查引用点，比从头追 `main` 快一个数量级。

---

## 伪码 vs 反汇编：什么时候信谁

| 场景 | 用哪个 | 为什么 |
|---|---|---|
| 快速理解结构 | 伪 C（`--decompile`） | 快，但会**丢失/扭曲**信息 |
| 状态机 / async / yield / 编译器生成代码 | **反汇编** | 伪码会把状态机压成看不懂的样子 |
| 关键判断（比较、跳转条件） | **反汇编** | 伪码可能反了条件或折叠了边界 |
| 栈帧 / 字节偏移 | **反汇编** | 伪码会改变量名、吃掉 padding |
| 批量提取常量 | 伪 C + 正则 | 够用 |

**经验**：伪码用来"找地方"，反汇编用来"下结论"。

---

## VMP / 强混淆

- **不要一上来就逆 VM**：先看是不是只**保护了一部分**函数（通常只有核心校验被保护，周边是明文）。
  判据：在 asm 里搜 `push reg / jmp reg` 这类**跳板**，跳板之外就是明文。
- 真的全保护 → 走 `dsl-vm-reverse.md`（先 dump 数据段再推语义）或 `vm-host-abuse.md`（换思路）。
- `tools-advanced.md` / `tools-advanced-2.md` 里有 VMProtect/Themida 的具体打法。

---

## 坑（从上游"踩过的坑"里筛出仍然适用的）

- **带自动分析打开大文件看起来像卡死**：其实后端还在跑。本机 `ida` 是批处理，同样要**给它时间**，
  并且用 `timeout 300 ida ...` 兜底，别无限等。
- **孤儿进程咬住 `.id0/.id1/.nam`** → 换目录重开（别 `taskkill /T`，会连带干掉别的）。
- **不要对 System32 下的原件直接分析**：先 `cp` 到 tmp（本机路径 `/mnt/d/AI/tmp/`）。
- **别一次吞所有人的活**：大文件先 `-NoAutoAnalysis` 等价操作（本机就是先只做 `--decompile` 不做全量分析）。

---

## 相关

- 命令行替代（无 GUI 需求时优先）：`tool-radare2.md`
- 跨版本对比：`xversion-symbol-diff.md` / `patch-diff-1day.md`
- 形态路由（WASM/EVM/.NET）：`artifact-routing.md`
