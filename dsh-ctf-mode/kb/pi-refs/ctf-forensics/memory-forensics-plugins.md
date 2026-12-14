# 内存取证：插件清单与检测判据（`vol` v3 口径）

> **来源**：`CTF-skills` 合集 `memory-forensics/SKILL.md`（社区供稿，**无 LICENSE 声明** → 只取事实性知识，
> 按本机实况重写）。
> ⚠ **本机先行**：内存镜像的**分流判据先读 [`vol2-vol3.md`](vol2-vol3.md)**（本机 `vol`(v3) 与 `volatility`(v2) 并存，
> 含 v2→v3 插件映射与本机 6 条坑）。本篇是**插件用法与"看到什么算什么"的判据表**，与那篇互补。

---

## 一、先跑最小起步序列（每条都是 `vol -f`）

```bash
vol -f mem.raw windows.info            # 或 linux.info：先确认版本与 profile 对不对
vol -f mem.raw windows.pslist          # 进程（用 EPROCESS 链表）
vol -f mem.raw windows.psscan          # 进程（池扫描，★ 能捞到被摘链的）
vol -f mem.raw windows.netscan         # 网络连接
vol -f mem.raw windows.cmdline         # 命令行（★ 最像"题眼"的一条）
```

**判据**：`pslist` 和 `psscan` **做差** —— 只见于 `psscan` 的进程 = 可能被摘链（rootkit / DKOM）。

```bash
vol -f mem.raw windows.pslist > pslist.txt
vol -f mem.raw windows.psscan > psscan.txt
diff pslist.txt psscan.txt
```

---

## 二、插件清单（按"要找什么"分组）

### 进程与线程

| 插件 | 作用 |
|---|---|
| `windows.pslist` / `psscan` | 进程链表 / 池扫描 |
| `windows.pstree` | ★ 父子关系（异常父子 = 最大线索：`winword.exe→cmd.exe` 这类） |
| `windows.cmdline` | 命令行参数（★ 样本路径、URL、base64 常在这） |
| `windows.envars --pid N` | 进程环境变量 |
| `windows.handles --pid N` | 句柄（文件/注册表/互斥体） |
| `windows.memmap --pid N --dump` | dump 整个进程内存 |

### 模块 / 注入

| 插件 | 作用 |
|---|---|
| `windows.dlllist --pid N` | 进程加载的 DLL |
| `windows.ldrmodules` | ★ **找隐藏/注入的 DLL**（在内存里但不在 PEB 链表里） |
| `windows.modules` / `moddump` | 内核模块 |
| `windows.malfind` | ★ **找注入代码**（下面详述） |
| `windows.vadinfo --pid N` | VAD（虚拟地址描述符）树 |
| `windows.vadyarascan --yara-rules r.yar` | 在 VAD 上跑 YARA |

### 注册表 / 持久化

| 插件 | 作用 |
|---|---|
| `windows.registry.hivelist` | 注册表 hive 列表 |
| `windows.registry.printkey --key "Software\Microsoft\Windows\CurrentVersion\Run"` | ★ 自启动项 |
| `windows.registry.hivescan --dump` | 扫描并 dump hive |
| `windows.registry.userassist` | 用户执行痕迹 |
| `windows.registry.certificates` | 证书 |

### 文件与对象

| 插件 | 作用 |
|---|---|
| `windows.filescan` | 内存里的文件对象 |
| `windows.dumpfiles --pid N` | dump 文件 |
| `windows.mftscan` | MFT 记录 |

### Rootkit / 内核

| 插件 | 作用 |
|---|---|
| `windows.callbacks` | ★ 内核回调（DKOM 与 EDR 相关，见 `ctf-reverse/references/edr-bypass-re.md`） |
| `windows.ssdt` | 系统服务描述表（hook 检测） |
| `windows.driverscan` / `driverirp` | 驱动与 IRP 钩子 |

### 凭据材料

| 插件 | 作用 |
|---|---|
| `windows.hashdump` | 本地账户哈希（要先定位 SYSTEM hive） |
| `windows.lsadump` | LSA secrets |
| `windows.cachedump` | 缓存的域凭据 |

> ⚠ **跨线红线**（`AGENTS.md` §二）：**脱库/批量拉取真实数据禁止**。
> hashdump/lsadump 这类**只做到"证明能拿到"为止**——取**1 条**最小样本作为证据，立即停手。
> CTF 题里当然可以取到需要的值，但同样别把整库拖出来。

### Linux / macOS

```bash
vol -f mem.raw linux.pslist / pstree / bash / sockstat / lsmod / mount / envars
vol -f mem.raw mac.pslist / ifconfig / bash   # 插件集比 Windows 小，很多要自己写符号
```

---

## 三、`malfind` 怎么读（最有价值的一节）

`malfind` 的依据是三个**可解释的信号**：

| 信号 | 含义 |
|---|---|
| 内存保护是 `PAGE_EXECUTE_READWRITE`(RWX) | 正常镜像段几乎不会 RWX（`.text` 是 R-X，堆是 RW） |
| 非镜像 VAD 区域里出现 `MZ` 头 | 人为映射的 PE 文件 |
| 分配起始处有 shellcode 特征（`push`/`call` 序列、`0xCC` 等） | 直接放的可执行代码 |

**把 `malfind` 命中与这几种注入技术对上**：

| 技术 | 典型 API 序列（逆向样本时去这些 API 上找） |
|---|---|
| 经典 DLL 注入 | `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` |
| 进程替换（Hollowing） | `CreateProcess(SUSPENDED)` + `NtUnmapViewOfSection` + `WriteProcessMemory` |
| APC 注入 | `QueueUserAPC` 指向 alertable 线程 |
| 线程劫持 | `SuspendThread` + `SetThreadContext` + `ResumeThread` |

> **判据**：`malfind` 命中 ≠ 恶意。要能说出"**这块内存是谁写的、怎么变成可执行的**"，
> 才算把观察变成结论（本仓纪律：原始输出 / 推断 / 已验证 三级）。

---

## 四、排时间线的实用做法

内存镜像本身**没有统一时间戳**，但每个插件都能贡献时间碎片：

| 来源 | 时间信息 |
|---|---|
| `pslist`/`psscan` | 进程创建/退出时间 ★ |
| `netscan` | 连接建立时间 |
| 注册表 hive | 键的最后写入时间 |
| 文件对象 / MFT | 创建、修改、访问 |
| 浏览器历史（`windows.registry` + 解析） | 访问时间 |
| 事件日志（若被 dump 到内存） | 完整时间线 |

**做法**：**先把"能带时间戳的记录"全部导出来**，在外部（`py`/表格）合并排序，
再回内存里补证——**不要指望一条命令给你时间线**。

---

## 五、坑

- **跳过 `windows.info`** → profile 错，后面所有插件结果都不可信。
- **只信 `pslist`** → 摘链进程漏掉 → 必须和 `psscan` 做差。
- **`malfind` 命中就当恶意** → 要能解释来源。
- **镜像太大一次性跑全部插件** → 先 `pslist/psscan/cmdline/netscan` 四条定位，再定向深挖。
- **忘了保全**：对内存镜像的**原始文件只读**，所有 dump 落新目录。
- **v2/v3 语法混用** → 先读 [`vol2-vol3.md`](vol2-vol3.md)。

## 相关

- 分流与 v2/v3 插件映射：`vol2-vol3.md`（**先读这篇**）
- 磁盘/内存通用：`disk-and-memory.md`、`disk-advanced.md`
- Windows 主机侧取证（注册表/事件日志）：`windows.md`
- 恶意样本行为：`ctf-malware`
