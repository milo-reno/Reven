# 反调试 / 反反调试实现手册（Windows + Linux 双面）

> **来源**：`CTF-skills` 合集 `anti-reversing-techniques/resources/implementation-playbook.md`
> （社区供稿，**无 LICENSE 声明** → 本仓只取事实性技术点，**用自己的话重写**，不搬运原文）。
> ⚠ 上游该卡正文本身几乎全是"确认你有书面授权"的样板 + 指向 resources 文件；
> 那些合规样板与本仓无关，**未采用**（本仓纪律：授权判据以 `AGENTS.md` + 操作者派单为准）。

---

## 怎么用这篇

分两种方向看：

| 你的立场 | 看哪半 |
|---|---|
| **逆一个带反调试的样本/题目**（CTF、恶意样本分析） | 全篇：先"识别它用了哪种反调试"，再"怎么绕" |
| **自己写的程序要加反调试**（AWDP 防守、加固） | 反向读：知道攻击者会怎么绕，才知道加什么才有意义 |

> 本仓的 `anti-analysis.md` / `anti-analysis-ctf.md` 是"分类学 + CTF 实例"，本篇是
> **可操作的实现清单**（哪个 API、哪个结构体字段、绕哪一行），互补。

---

## 一、Windows 反调试：识别点与绕过

### 1.1 基于 API 的检测

| 检测 | 特征 | 绕过 |
|---|---|---|
| `IsDebuggerPresent()` | 读 `PEB->BeingDebugged` | 调试器里改返回值为 0；或把 `PEB.BeingDebugged` 写 0 |
| `CheckRemoteDebuggerPresent()` | 同上，另一个入口 | hook 该函数直接返回 FALSE |
| `NtQueryInformationProcess(ProcessDebugPort=7)` | 返回的 port 非 0 | hook `NtQueryInformationProcess`，把结果写 0 |
| `NtQueryInformationProcess(ProcessDebugFlags=0x1F)` | 返回值 **0 = 正在被调试**（这个语义反直觉，★ 常被记反） | 同上，强制返回 1 |
| `NtQueryInformationProcess(ProcessDebugObjectHandle=0x1E)` | handle 非 0 | 同上 |
| `NtSetInformationThread(ThreadHideFromDebugger)` | 线程对调试器隐身 | hook `NtSetInformationThread`，跳过该调用 |

**通用手法**：
- 调试器插件（本机没有 x64dbg/ScyllaHide；`pggdb` 是 Linux 侧 gef）→ **手工 patch**：在检测调用后改寄存器/内存。
- **PEB 手工清零**：`BeingDebugged` 在 `PEB+0x02`，`NtGlobalFlag` 在 `PEB+0x68`
  （32 位 `PEB+0x68`；64 位常看 `+0xBC` 的 heap flags）。`pggdb` 里可直接 `set *(char*)($peb+2)=0`（Windows 需在 Windows 侧调试器做）。

### 1.2 硬件 / 断点检测

| 检测 | 原理 | 绕过 |
|---|---|---|
| `GetThreadContext` 读 `Dr0-DR3` | 硬件断点寄存器被占用 | 别用硬件断点；或用软件断点 `0xCC` |
| 代码段校验和 / CRC | 软件断点改了一个字节 → 校验失败 | 用硬件断点；或**同时在内存里放一份未改的副本**给校验函数读 |
| `NtQueryInformationThread` 读 `ThreadBasicInformation` | 找 `HideFromDebugger` 标志 | hook 返回正常值 |

### 1.3 时间差检测（最阴的一类）

```c
// 典型：两次取时间，看差值是否过大
DWORD t1 = GetTickCount();  /* ... 关键逻辑 ... */  DWORD t2 = GetTickCount();
if (t2 - t1 > 100) exit(1);
```

**判据与绕过**：
- 观察点：程序里有**成对的时间函数调用**且结果参与分支 → 就是它。
- 绕过：hook 时间函数（`GetTickCount`/`QueryPerformanceCounter`/`rdtsc`）返回恒定值；
  或 hook 分支目标直接跳过。
- ★ **`rdtsc` 指令级的**：patch 成 `nop` 或让两次读数一致。
- 变种：用 `Sleep` 反检测（调试器单步会打断 Sleep）—— 改成 `Sleep(0)`。

### 1.4 异常 / 信号类

| 手法 | 原理 | 绕过 |
|---|---|---|
| `SEH`（`SetUnhandledExceptionFilter`） | 没人调试时异常被自己的 handler 吃掉；被调试时调试器先接 | 让调试器**放行**该异常给程序（DBG_EXCEPTION_NOT_HANDLED） |
| `INT 3` 软件断点陷阱 | 程序主动插 `0xCC` 看谁接 | 同上 |
| `RaiseException` + `VEH` | 用自定义异常处理流做控制流 | 同上 |
| **`SIGILL` 切换执行模式**（CTF 常见） | 收到非法指令信号后**改写当前指令**，靠信号跳到另一段 | 见 `anti-analysis-ctf.md` 的 SIGILL handler 实例 |

### 1.5 环境检测（不是检测调试器，是检测沙箱）

```text
□ 用户名 / 计算机名：含 "sandbox"、"malware"、"virus"、"cuckoo"、"analyst"
□ 进程名：procmon、wireshark、x32dbg、ollydbg、ida、frida
□ 服务 / 驱动：VMware/VBox/QEMU 特征驱动、沙箱专用服务
□ MAC 前缀：00:05:69 / 00:0C:29 / 00:1C:14 / 08:00:27 / 00:50:56
□ 磁盘大小 / CPU 数 / 内存大小：过小 → 沙箱
□ 注册表：HKLM\...\CurrentControlSet\Services\Disk\Enum 里的 QEMU/VBOX
```

**绕过**：改主机名/用户名、改名监控工具进程、用真机或改 MAC。
CTF 里常直接 patch 掉检测分支。

---

## 二、Linux 反调试：识别点与绕过

| 检测 | 实现 | 绕过 |
|---|---|---|
| `ptrace(PTRACE_TRACEME)` 自我附加 | 已在被调试时返回 -1 | 调试器里把返回值改 0；或 hook `ptrace` |
| 读 `/proc/self/status` 的 `TracerPid` | 非 0 = 被调试 | hook `open`/读文件后改内容 |
| `prctl(PR_SET_DUMPABLE, 0)` | 关掉可 dump | patch 该调用 |
| 读 `/proc/self/maps` 找 `gdb`/`frida` 映射 | 有就退出 | 改名或 hook |
| 计时检测（`clock_gettime`/`rdtsc`） | 单步会变慢 | hook 时间函数（`LD_PRELOAD` 或 gdb 里改返回值） |

**gdb 侧通用手法**（本机 `pggdb` = gdb + gef）：

```text
# 让 ptrace 自附加检测过
catch syscall ptrace
commands
  set $rax = 0
  continue
end

# 或直接把返回值改掉（在返回处 break）
```

**`LD_PRELOAD` hook**（要跑而不是只调一次时最干净）：

```c
long ptrace(int req, ...) { return 0; }          // 骗过 TRACEME 检测
int open(const char *p, int f, ...) { /* 把 /proc/self/status 换成假文件 */ }
```
> 编译要 `gcc -shared -fPIC -ldl`。**本机没有 gcc?** → `command -v gcc` 实测；
> 没有就走纯 patch / gdb 路线（本仓纪律：别为跑一个脚本改环境）。

---

## 三、加壳 / 自解密（和反调试是同一战的另一半）

```text
□ 入口点特征：EP 处不像编译器生成的 prologue（没有标准 push rbp/mov rbp,rsp）
□ 段名异常：UPX0/UPX1；或节区名随机、节区大小与内存大小严重不匹配
□ 熵值：某段的熵接近 8.0 → 加密/压缩
□ IAT 很干净 + 有 LoadLibrary/GetProcAddress → 运行时解析 API
```

```bash
file ./chal && binwalk ./chal                 # 认壳第一步（本机没有 upx/detect-it-easy）
py -c "import math;d=open('./chal','rb').read();print('entropy',-sum((d.count(b)/len(d))*math.log2(d.count(b)/len(d)) for b in set(d) if d.count(b)))"
```

**通用脱壳（不依赖 upx -d）**：
1. **运行时 dump**：跑起来 → 在 OEP 处 dump 内存 → 重建 IAT。
2. **手工找 OEP**：从 EP 单步/跟踪，直到出现**典型的编译器 prologue + 大量 API 调用**；
   或找 `pushad/popad` 配对的另一端。
3. 本机 `upx` 已装（4.2.4，2026-10-01 补）→ UPX 壳先试 `upx -d`，失败再走上两条。

---

## 四、反反调试的"元原则"

1. **先证明它真的参与校验**。看到环境检测代码，**先 Hook/改值测一次**：
   改了它程序行为变了吗？没变 → 那是诱饵，**别浪费时间绕它**。
   （同 `js-reverse-webpack.md` 的环境伪装口径："只补真正参与校验的最小项"。）
2. **改一次比绕三层便宜**：能直接 patch 掉检测分支就别写 hook 框架。
3. **绕过要留证据**：记录"改前行为 → 改了什么 → 改后行为"，
   这才是**已验证值**（本仓纪律 §纪律 3）。
4. **别在反调试上耗超过 1/3 的时间**：连续几次没进展就换攻击面（本仓纪律：一条路线反复失败就换）。

---

## 相关

- 分类学与 CTF 实例：`anti-analysis.md`、`anti-analysis-ctf.md`
- 强混淆（VMP/Themida）：`tools-advanced.md`、`tools-advanced-2.md`
- 自研 VM 的反调试：`dsl-vm-reverse.md`
- 动态工具（Frida 等；**本机没有 frida**）：`tools-dynamic.md`
