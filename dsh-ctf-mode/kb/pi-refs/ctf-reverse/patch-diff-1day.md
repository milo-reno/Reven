# 补丁差分 → N-day 利用（Patch Diff to Exploit）

> **来源**：`reverse-skill` 仓库 `skills/patch-diff-exploit/`（MIT License, Copyright (c) 2026 zhaoxuya520），
> 本仓按 CTF/AWDP 口径压缩重排；上游的 `ACTION REQUIRED` / 先例授权块已剔除（理由见 `xversion-symbol-diff.md` 头注）。

---

## 什么时候用

| 场景 | 判据 |
|---|---|
| 有 CVE 编号但**没有公开 PoC** | 公告只说"修复了 XX 组件的越界写"，PoC 要自己从补丁反推 |
| AWDP / 线下攻防要打未更新资产 | 刚发的补丁 → 立刻差成可用的 1-day |
| 每月补丁跟进 | 锁定高价值面（Kernel / Win32k / AFD / CLFS 这类） |
| 发行版 backport 不全 | 主线 fix 合了，某发行版漏了 → 找未修补面 |

**分工**：让新版**可分析** → `xversion-symbol-diff.md`；**找出补丁修了什么 bug 然后打补丁前的版本** → 本篇；
写完整利用链（堆喷/ROP/提权）→ `ctf-pwn` 的 `references/`。

---

## 核心原理

```
patched (after)                    unpatched (before)
      ↓                                    ↓
  导入 IDA / Ghidra                 导入 IDA / Ghidra
      └────── BinDiff / ghidriff / 文本差分 ──────┘
                        ↓
              函数级 diff（matched / unmatched / changed）
                        ↓
         聚焦 match score 中等的函数（0.5–0.9）
                        ↓
        看新增了什么：边界检查 / 锁 / 字段清零 / 溢出检查
                        ↓
        反推 bug class：OOB / Race / Info Leak / UAF / Int Overflow
                        ↓
        在 unpatched 版本上写 PoC 触发
                        ↓
   验证：unpatched 崩 / patched 不崩  → 漏洞确认
```

> **本机没有 BinDiff / ghidriff / Diaphora**。用 `ida --decompile` 两边导伪 C 再文本 diff，
> 或用 `r2 -A -c 'afl'` + 函数级比对（见 `xversion-symbol-diff.md` 的兜底打法）。

---

## ★ 补丁修复模式 → bug class 反查表（本篇最有用的一张）

看到补丁**新增/收紧**了下面这些，直接往右边猜：

| 补丁里多了什么 | 大概率 bug class |
|---|---|
| `if (a + b < a)` / `__builtin_add_overflow` / `_addcarry` | 整数溢出 |
| `KeAcquireSpinLock` / `mutex_lock` / 原子自增包裹 | 竞争条件（TOCTOU / double-free） |
| `if (idx >= MAX)` / `if (len > buf_size)` | 越界读 / 越界写 |
| `RtlZeroMemory` / `memset(struct, 0, ...)` | 未初始化内存信息泄漏 |
| `InterlockedDecrement` + refcount 非零检查 | UAF / 引用计数错误 |
| `ProbeForRead` / `ProbeForWrite` / `copy_from_user` 前的前置校验 | 用户态指针未校验 |
| `SeAccessCheck` / capability / ACL 校验 | 权限校验缺失 |
| 删除 / 收紧某个 IOCTL code | 暴露面收敛（**去看老接口怎么打**，它原来就能打） |
| 从 `sprintf` 换成 `snprintf` | 栈溢出 / 格式化串 |
| 反序列化前多了一次类型白名单判断 | 反序列化 RCE |

**反过来也成立**：`patched` 里**被删掉的一行校验**就是 `before` 的漏洞点；补丁里"少了一行"比"多了一行"更容易被漏看。

---

## 工作流

### Step 1 · 拿 before / after

```bash
# Windows：MSU/MSP 从 Microsoft Update Catalog 下
expand -F:* update.msu ./out        # 或 dism /online /add-package（别真装，解包就行）
# Linux：从发行版 USN/RHSA 拉 .deb/.rpm
dpkg-deb -x pkg.deb ./out
rpm2cpio pkg.rpm | cpio -idmv
# 第三方：官网取 N-1 和 N 两个安装包
```

**先确认差异面**：解包后 `find . -type f | sort > list.new`，和旧版 `comm -3` 一下，
**只差几个文件**就把范围缩到那几个；整个包都差说明打包方式变了，换思路。

### Step 2 · 对齐符号

- 有 PDB / debuginfo 直接吃。
- 没有 → 用 `xversion-symbol-diff.md` 把 N-1 的符号搬到 N（**这一步是本篇的前置**）。
- Linux 内核：取对应版本 `vmlinux` + `System.map`，或发行版 debuginfo 包。

### Step 3 · 差分

优先看**函数级 changed / unmatched**，然后**下钻到基本块**：
改了 3 个指令的补丁，在函数级 diff 里可能只是 `score 0.97`，容易被阈值过滤掉。
> 判据：**阈值调低到 0.9 再看一遍**，只看 score ∈ [0.85, 0.99] 的那批。

### Step 4 · 反推 bug class

拿上表对着看新增的检查。这一步的产出是**一句话**：`IOCTL xxx 的 len 字段未校验 → 内核池越界写`。

### Step 5 · 写 PoC + 验证

```bash
# 判定式（写死，别靠"看起来像"）：
#   在 unpatched 上触发 → 崩溃 / 越权 / 读泄漏  ⇒ 成立
#   在 patched   上同样输入 → 无效果            ⇒ 确认是这条补丁修的
```

**两条都要跑**。只跑 unpatched 崩了，可能是别的原因（环境/其他 bug），不能算确认。

---

## 判据与坑

- **别把"补丁改了" 当成 "这里可打"**：很多补丁是加固（加检查）而非修 bug；
  加固点对应的旧行为可能**根本不可达**（不可达路径上的检查是白加的）。先证明可控输入能到那里。
- **同一天多个补丁**：`after` 包可能同时含 A/B/C 三个修复，崩了不一定是 A。要拆开（逐个替换）验证。
- **AWDP 场景**：Fix 阶段别抄补丁（对手方的 patch 你拿不到），要走本篇的**反向**——
  看自己源码里"该有的检查在不在"；`awdp` skill 有完整判据。
- **结论分级**：`unpatched 崩 / patched 不崩` 是**已验证值**；"这行看着像越界检查"是**推断值**。
  只有前者能写进结论。
