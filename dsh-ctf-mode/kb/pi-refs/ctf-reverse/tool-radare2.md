# radare2 命令行工作流（本机已装，逆向首选 CLI 面）

> **来源**：`reverse-skill` 仓库 `skills/radare2/`（MIT License, Copyright (c) 2026 zhaoxuya520）。
> 上游的 PowerShell `recon.ps1`、`.sdb` Windows 告警、以及 `field-journal` 授权自证块**已剔除**；
> 命令本身按本机 `r2`（`/usr/bin/r2`，2026-10 实测在位）对齐。

---

## 什么时候用 r2 而不是 IDA

| 用 r2 | 用 IDA/Ghidra |
|---|---|
| 只想快速看形状（一次 `rabin2` 搞定） | 要从零读懂一个复杂程序 |
| 需要**脚本化 / 批处理 / 可复现** | 需要看伪码、手动改名、大工程 |
| xref 追踪、字符串反查 | 需要图形化调用图 |
| 临时 patch 几字节 | 需要 IL / 类型系统 |

**本机两者都有**：r2 在 WSL 直接可用；IDA/Ghidra 走 `ida` / `ghidra` 桥（见 `tool-ida.md`）。

---

## 侦察阶段（先跑这几条，别急着 `aaaa`）

```bash
rabin2 -I  ./chal      # 文件格式 / 架构 / 位数 / 平台 / 入口点
rabin2 -i  ./chal      # 导入表（★ 判断能力画像，见下）
rabin2 -E  ./chal      # 导出表（DLL/SO 必跑）
rabin2 -z  ./chal      # 字符串
rabin2 -S  ./chal      # 节区
```

**导入表是能力画像**（这条判据要落成证据，别静默跳过）：

| 看到的导入 | 指向 |
|---|---|
| `socket/connect/send/recv`、`WSAStartup` | 网络题 / C2 |
| `VirtualAlloc/VirtualProtect/WriteProcessMemory` | 注入 / JIT / 自解密 |
| `Crypt*` / `BCrypt*` / `EVP_*` | 有加密逻辑 |
| `GetProcAddress/LoadLibrary`（且 IAT 很干净） | **动态解析 API，强混淆嫌疑** |
| 几乎没有导入 | **加壳**或静态链接 |

导入表为空 / 解析失败 → 记下原始输出，**转动态**（`pggdb` 断 `GetProcAddress`、或内存 dump），别在静态 IAT 上死磕。

---

## 交互分析

```bash
r2 ./chal
```

```text
aaa                # 常规自动分析（先这个；aaaa 太重，别开口就用）
afl                # 函数清单
afl~main           # 函数清单里搜 main（~ 是 grep）
afl~sym.           # 只看有符号名的
iz                 # 字符串
iS / is            # 节区 / 符号
s entry0           # 跳到入口
pdf                # 反汇编当前函数
axt @ <addr|name>  # ★ 谁引用了这个地址/函数/字符串（xref 追踪）
axf @ <addr>       # 它引用了谁
px 64              # 当前地址起 64 字节十六进制
pd 20              # 反汇编 20 条
psz                # 读当前地址的字符串
q                  # 退出
```

### 定位 `main` / 关键逻辑（最常用的三步）

```text
afl~main           # 1) 有符号直接拿
iz~http            # 2) 没有的话从字符串切入
iz~error
iz~flag
axt @ str.<name>   # 3) 反查谁引用了那条字符串 → s <addr> ; pdf
```

> ★ **字符串反查 = 逆向的"后门"**。CTF 题里 `Wrong!` / `Correct!` / flag 格式串
> 几乎总在关键判断旁边；从它 `axt` 回去，比从头读 `main` 快得多。

---

## 非交互批处理（★ 本仓的推荐姿势：可复现）

```bash
r2 -A -q -c 'afl;iz;ii;q' ./chal                 # 一次拿 函数表+字符串+导入
r2 -A -q -c 's main; pdf' ./chal                 # main 的反汇编
r2 -A -q -c 'axt @ sym.check' ./chal             # xref
r2 -A -q -c 'afl' ./chal > funcs.txt             # 落盘留证
```

- `-A` 启动时自动分析 · `-q` 安静 · `-c` 执行命令串
- 命令多就**写成 `-c` 串或脚本文件**，别在交互里手敲（无法复现）
- 带 `-A` 的命令一律套 `timeout`（`timeout 120 r2 -A ...`）

### r2pipe（要复杂逻辑时）

```python
import r2pipe
r = r2pipe.open('./chal', flags=['-A'])
for f in r.json() if False else []: pass
print(r.cmd('afl').splitlines()[:20])
```

或用 `py`（pwntools 里没有 r2，需要 `pip show r2pipe`；**没装就直接走 `-c` 批处理**，别为跑一个脚本改环境）。

---

## 子工具

```bash
rabin2   # 静态信息提取（-I/-i/-E/-z/-S/-zz 宽字符）
rasm2    # 汇编/反汇编单条指令   rasm2 -d "0f05" ; rasm2 -a x86 -b 64 "syscall"
radiff2  # 二进制差分（★ 配合 xversion-symbol-diff.md 做跨版本对比）
rahash2  # 哈希 / 熵值
rax2     # 进制转换
```

### patch

```bash
cp ./chal ./chal.bak            # ★ 先备份（本仓纪律：不改原件）
r2 -w ./chal
```
```text
s 0x401000
wa nop
wa jmp 0x401050
wx 90909090        # 写原始字节
wq                 # 写入并退出
```

> 判据：patch 后**必须重新跑一次**证明行为变了（例如从"失败"变"成功"）。
> "我改了字节"不是证据，"改了之后程序走了另一条分支"才是。

---

## 常见现象（别误判成失败）

- **PE 上偶发 `Cannot find ...\share\format\dll\*.sdb`**：主体输出仍正常 → 继续分析，别当成工具挂了。
- `aaa` 在小样本上胜过 `aaaa`；`aaaa` 更慢且可能把数据当代码。
- r2 的 `afl` 结果**依赖于分析质量**：函数没识别出来 ≠ 函数不存在，先看 `af` / 手动 `af @ <addr>`。

---

## 坑

- 开口就 `aaaa` 全量分析一个 8 MB 二进制 → 等十分钟还没结果。**先 `rabin2` 再决定**。
- 拿 `-c` 里塞一条超长命令串 → 出错后无法定位。拆成短串 + `;`。
- 忘了备份就 `r2 -w` → 原件没了。
- 把 `pdf` 的输出当成"程序的全部逻辑" → 校验常在别的函数 / 构造器 / 线程里，**xref 扫一遍**。

---

## 相关

- IDA/Ghidra 面：`tool-ida.md`
- 跨版本 / 补丁差分：`xversion-symbol-diff.md`、`patch-diff-1day.md`
- 指令模式识别（看懂 asm 的套路）：`asm-reading-patterns.md`
