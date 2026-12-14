# .NET / C# 逆向（本机走 `revkit dotnet`，纯静态）

> **来源**：`reverse-skill` 仓库 `skills/dotnet-reverse/`（MIT License, Copyright (c) 2026 zhaoxuya520）。
> ⚠ **适配**：上游默认 Windows 主机 + **dnSpyEx / de4dot / dnSpy MCP**——
> **本机这三样全无**（2026-10-12 实测）。本篇把主路径换成本机的 `revkit dotnet`，其余保留为"有 GUI 时"的升级路径。

---

## 先识别：它到底是不是 .NET

**别把 native PE 当 .NET 分析**（那是 `tool-ida.md` 的活）。判据：

```bash
file target.exe                              # "PE32 .NET assembly" 最好；只说 "MS Windows" 不够
strings target.exe | grep -iE "mscoree|_CorExeMain|mscorlib|System\\." | head
```

**硬判据**：PE 头里有 CLR 目录 + `#~` / `#Strings` 流 + `mscoree.dll!_CorExeMain`。
任一条命中就是托管程序。

> ⚠ **IL2CPP 不是 .NET**：Unity 的 IL2CPP 把 C# 编成 **native**，托管层已经没了 → 走 `tool-ida.md`。
> Mono/Unity 的**托管层**（未走 IL2CPP）才归本篇。

---

## 本机主路径：`revkit dotnet`（不加载程序集、不跑 CLR）

```bash
revkit dotnet ./App.dll --types                      # 类型清单（先看有没有混淆后的怪名字）
revkit dotnet ./App.dll --methods App.Program        # 某个类的方法清单
revkit dotnet ./App.dll --strings                    # #US 堆里的 UTF-16 可打印串（★ flag/密钥常在这）
revkit dotnet ./App.dll --il 'App.Program::Check'    # ★ 反汇编 IL（带 maxstack / locals / handler 数）
revkit --selftest                                    # 确认三块能力没坏（wat2wasm / pyevmasm / dnfile）
```

**用法要点**：
- `--limit N` 控制输出量（`--types --limit 20`），别一次打几千行。
- `--il` 的类型/方法名要写**完整限定名**：`NS.Type::Method`；名字猜不准就用 `--methods` 先列出来。
- **纯静态**是优点：不会触发程序集加载器、不会执行混淆器的初始化代码（很多 .NET 恶意样本在加载时就反调试/自毁）。

### 没有 `revkit` 或需要更强能力时的退路

```bash
# 1) monodis / ikdasm（若装了 mono 工具链）
ikdasm target.exe > out.il
# 2) Windows 侧（本机没有，但 Windows 宿主上有 IDA/Ghidra；必要时让操作者装）
#    dnSpyEx —— 唯一带 IL 编辑器的 GUI；de4dot —— 脱混淆
# 3) 纯十六进制：#US 堆是 UTF-16，strings -e l 能把它捞出来
strings -e l target.exe | head -50
```

---

## ★ 核心原则：**IL 优先于 C#**

C# 反编译器会**丢失/扭曲**这些信息：
- 编译器生成的状态机（`async/await`、`yield return`）
- 闭包、`using` 的 try/finally、模式匹配的展开
- 关键判断可能被"简化"成看不出边界的表达式

**判据**：**关键判断（比较、分支条件、patch 点）一律切到 IL 看**；C# 视图只用来快速浏览结构。
> 本机 `revkit dotnet --il` 直接给 IL，天然满足这条；用 dnSpyEx 时要**手动切 IL 标签页**。

---

## 分析工作流（六步）

| 步 | 做什么 | 本机命令 |
|---|---|---|
| 1 | 识别托管 + 判断是否混淆 | `file` / `strings` |
| 2 | 脱混淆（若有） | 本机无 de4dot → `--strings` 先看字符串，混淆常只保护控制流不保护字符串 |
| 3 | 列类型/方法，定位入口 | `--types` → `--methods` |
| 4 | 看 IL，找校验/解密 | `--il 'NS.Type::Method'` |
| 5 | 提关键材料（flag、key、C2、连接串） | `--strings` + IL 里的 `ldstr` 常量 |
| 6 | patch（改判断/改常量） | 本机无 IL 编辑器 → 见下 |

### patch 的三种做法（本机条件）

1. **改 `ldstr` 常量**（最常见）：在 IL 里找到字符串偏移，用十六进制编辑器改 `.exe` 的 `#US` 堆
   （UTF-16！**保持长度或补 `\0`**，否则偏移全乱）。
2. **改分支**：找 IL 的 `brtrue/brfalse/ceq`，改成 `nop` 或反向分支。**字节长度要不变**，多余位置补 `nop`。
3. **写个 C# 小工具**用 **dnlib** 加载-改-存（需要 .NET SDK；本机没有 → 走 1/2）。

> ★ 判定式：patch 后**跑一次**，行为从"拒绝"变"接受"才算成功（本仓纪律：行为变化才是证据）。

---

## 混淆器的识别线索

| 看到 | 大概是 |
|---|---|
| 类型名/方法名全是乱码或纯数字，且**字符串也是密文** | ConfuserEx（最主流） |
| 大量同名类型、`<Module>` 里塞了大量方法 | SmartAssembly / .NET Reactor |
| 字符串在初始化时集中解密（`cctor` 里一大坨） | 任意商业壳 |
| 方法体只有一两行、全在 `switch` 或委托调用里 | 控制流平坦化（ConfuserEx 的 control flow） |

**打法**：先 `--strings` 看有没有明文残留（很多壳不加密字符串）；加密的话
**动态解密**是唯一省事的路（在 `cctor` 返回后 dump 内存里的字符串表）——本机没有 GUI 时，
先用 `--il` 读解密算法，再用 `py` 重实现（常见是 XOR / 简单 base64 + 字节变换）。

---

## 常见场景

- **CTF 单个 `*.dll`/`*.exe` 要拿答案**：`--strings` → `--types` → `--il` 找 `Check`/`Verify`/`Main` → 重实现算法（`py`）→ 复算。
- **红队 `Sharp*` 工具**（Rubeus/SharpHound 这类）：重点看 `--strings` 里的连接串和配置，IL 里找编解码。
- **info-stealer / loader**：重点找解密后的 C2 与配置文件；`.NET` 样本的配置常是一个 base64 blob 用一个固定 key XOR。

---

## 坑

- **把 IL2CPP 当 .NET** → 白忙。先 `file` + 看有没有 CLR。
- **只信 C# 反编译的结果** → 关键判断要看 IL。
- **只用 `--types` 就下结论** → 加密字符串是运行时解密的，静态看不到，要读解密函数。
- **改 UTF-16 字符串不改长度** → 后面所有堆偏移错位，文件直接坏。
- **跑混淆样本** → 本机工具是**纯静态**的（不加载程序集），这反而是安全优势；
  真要执行，在隔离环境里跑，别在宿主机。
