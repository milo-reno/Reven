# EDR / 遥测面：先逆向防御方实现（附绕过技术对照）

> **来源**：`reverse-skill` 仓库 `skills/edr-bypass-re/`（MIT License, Copyright (c) 2026 zhaoxuya520）。
> 上游的 `ACTION REQUIRED` / `field-journal/precedent-reverse.md` 授权自证块、以及末尾的"法律边界声明"**均未采用**
> （本仓授权判据见 `AGENTS.md`）。
> ⚠ **本篇立场**：本仓是 **CTF 仓**，不做红队投递。这篇按「**逆向防御方实现**」收录——
> 也就是说：**知道 hook 表长什么样、遥测点在哪，才能做恶意样本分析（`ctf-malware`）、
> 才能做 AWDP Windows 侧加固、才能在 CTF 的 Windows 加固题里判断"哪条路被堵住了"**。

---

## 一、EDR 的四个监控面（这张图是全篇的骨架）

```
EDR 监控面                          对应的"对抗/绕过"技术
──────────────                       ──────────────────────
用户态 ntdll hook      ◄──►   unhook（fresh ntdll / Peruns Fart）
                              间接 syscall / Hell's Gate / Halo's Gate
                              hardware breakpoint（Blindside）
kernel callback        ◄──►   call stack spoof
(Ps/Cm/Ob 系列)               走合法触发链（不直接绕）
ETW telemetry          ◄──►   EtwEventWrite patch / 关 provider
(Threat-Intelligence 等)
AMSI 扫描              ◄──►   AmsiScanBuffer patch（mov eax,0x80070057; ret）
(amsi.dll)                    hardware breakpoint 旁路 / reflective 加载副本
```

**四个关键认知**（这几条是真正的知识点）：

1. **EDR 不是黑盒**：hook / callback / provider 都能用 IDA + windbg 逆出来。**逆出来 = 看懂告警从哪来**。
2. **单点绕过没用**：unhook 解决不了 ETW 告警，AMSI patch 解决不了 syscall hook，**必须组合**。
3. **顺序很重要**：典型顺序是 **ETW → AMSI → unhook**；顺序错了，EDR 先收到 unhook 告警反而更显眼。
4. **现代 EDR 主战场已转到 ETW + kernel callback**：只做用户态 unhook 早就过时了。

---

## 二、对我们有用的部分：**逆出 hook 表 / 遥测点**

> 用途：分析恶意样本为什么要 unhook、AWDP 判断 "我们加的检测在哪一层会被绕过"、
> 应急响应里判断 "这台机器的告警覆盖到了哪一层"。

### 2.1 识别主机上有什么（Windows 侧）

```powershell
Get-Service | Where-Object {$_.Name -match 'CSAgent|SentinelAgent|elasticendpoint|esets|ekrn|MsMpEng|wdsvc|cyserver|sysmon'}
fltmc filters                     # minifilter 列表
```

内核 callback 要看需 windbg 内核调试（或用 PChunter / DRVHV 一类工具）：
`!object \Callback`、`!pnpcallback`、Process/Thread/Image 回调。

### 2.2 从 EDR DLL 提 hook 表（**逆向的核心动作**）

```
1. attach 到一个已被注入 EDR 用户态组件的进程
2. windbg 里 dump 该进程内 ntdll.dll 的 .text 段
3. 与磁盘上干净的 C:\Windows\System32\ntdll.dll 做 diff
4. 不一致的地方 = hook 点（通常是 5 字节 jmp 到 EDR 的模块）
```

```powershell
# 自动化：pe-sieve 把进程内存里的模块 dump 出来再做 diff
pe-sieve64.exe /pid 1234 /shellc 3 /modules 3 /dir hooks_dump
```

**判据**：hook 点的形状是 `E9 <rel32>`（`jmp`）或 `FF 25 <rel32>`（`jmp qword ptr`），
**覆盖在原函数开头的前 5 字节**。看到这个形状 + 目标地址落在 EDR 模块里 → 确认是 inline hook。

### 2.3 我们机器能做的那一档

本机**没有** windbg / pe-sieve（那是 Windows 侧的事）。凡涉及"dump 运行中进程内存"的，
要么去 Windows 宿主做，要么用本机的等价思路：

```bash
# 静态侧：拿到 EDR 的 DLL 后，用本机工具看它的 hook 逻辑与指标
file edr_client.dll && rabin2 -i edr_client.dll | head -40
ida edr_client.dll --decompile            # 伪 C（找它 patch ntdll 的代码）
strings -n 6 edr_client.dll | grep -iE "ntdll|EtwEventWrite|AmsiScan|hook" | head -20
```

> 这个方向在 **`ctf-malware`** 里也有价值：样本自己会做 **unhook**（用 fresh ntdll 覆盖），
> 逆向样本时看到的"从磁盘重新映射 ntdll"就是它在清 hook —— 认出这个行为能直接给出样本的意图。

---

## 三、遥测点清单 = 反过来读"哪里会留痕"

这一节对 **CTF 取证 / 应急响应** 比对"绕过"更有用。知道每条遥测记了什么，才知道现场有什么证据。

| 遥测源 | 记了什么 | 现场去哪找 |
|---|---|---|
| **ETW-TI** | 进程/线程/镜像/内存事件 | Windows 事件日志、EDR 控制台 |
| **Sysmon Event ID 1** | 进程创建（含命令行、父进程、哈希） | Sysmon 日志 |
| **Sysmon Event ID 7** | 镜像加载 | 同上 |
| **Sysmon Event ID 8** | CreateRemoteThread | 同上 |
| **Sysmon Event ID 10** | 进程访问（★ 进程注入取证的主力） | 同上 |
| **Sysmon Event ID 3** | 网络连接 | 同上 |
| **AMSI** | 脚本内容（PowerShell/.NET 解密后的明文！） | AMSI 日志（若开了） |
| **kernel callback** | 内核侧对象/进程操作 | 需内核调试或专门工具 |

> ★ **AMSI 是取证明珠**：`AmsiScanBuffer` 被 patch 掉的样本，说明它有**明文脚本要藏**。
> 逆向时找到它准备 patch 的位置，往上一看往往就是那份明文。

---

## 四、绕过技术对照表（作为"检测覆盖"参考，不是操作指南）

写 AWDP 防御 / 做检测设计时，用它对照**自己加的检测会被哪一层绕开**：

| 防御点 | 已知绕过方向 | 我们的应对（防守视角） |
|---|---|---|
| ntdll inline hook | 间接 syscall + 动态 SSN（Halo/Hell's Gate） | 加 **kernel callback** 侧检测（用户态 hook 天然可绕） |
| ETW-TI provider | head patch `EtwEventWrite` | 加 **ETW 完整性校验**；kernel 侧交叉验证 |
| AMSI | `AmsiScanBuffer` patch / HWBP / 加载副本 | 校验 `amsi.dll` 内存完整性；多来源交叉 |
| kernel callback | call stack spoof + 合法 gadget | **call stack 校验**（unbacked 栈帧检测） |
| Sysmon ProcessCreate | PPID spoof + unbacked memory | 校验父子关系合理性 + 内存来源 |

**判据**：**任何纯用户态的检测都是可绕的**。要记住的不是"怎么绕"，而是
「**我加的这条检测在哪一层，它上面还有没有一层能兜住**」——这正是 AWDP 防御评分要的东西。

---

## 五、坑

- **把"绕过"当目标** —— 本仓目标是**看懂防御方实现**：逆出 hook 表是为了分析样本与加固，不是为了投递。
- **只做用户态 unhook 就以为能隐身** —— 现代 EDR 靠 ETW + 内核 callback，用户态是次要战场。
- **顺序搞反** —— 先 unhook 再 patch ETW，等于先把告警触发出来。
- **在没有隔离环境的主机上动态验证** —— 样本/工具一律在隔离环境跑（本仓纪律；本机也没有 windbg/pe-sieve）。
- **把 EDR 当黑盒** —— 它是可以被逆的；逆出来才能写有效检测。

## 相关

- 恶意样本分析：`ctf-malware` skill
- 加壳/自解密/反调试：`anti-debug-techniques.md`
- Windows 侧工具桥：`tool-ida.md`
- AWDP 补丁与防御：`awdp` skill
