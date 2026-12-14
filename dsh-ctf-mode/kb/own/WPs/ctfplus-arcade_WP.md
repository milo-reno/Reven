# 上つ弓張 — 解题 Writeup

## 题目与已知条件

- **题目名称**：上つ弓張（平台标识 `ctfplus-arcade`，类型：reverse）
- **授权目标**：`nc1.ctfplus.cn:48097`（TCP 服务）
- **题面**：上つ弓張 / アーケードシューティングをよくプレイする方向け（面向常玩街机射击的人）
- **附件**：`hello-world-server`（ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped，14472 字节，md5 `267829534ee35abe6eac2d1ffaf54cdb`）
- **Flag 格式**：`0xGame{...}`
- **保护**：Full RELRO / Canary / NX / PIE / SHSTK / IBT 全开（逆向题，与利用无关）

## 关键事实（附件/初始盘点）

`file` + `readelf` + `strings -n 5` 首轮结果：

| 观察 | 值 |
|---|---|
| 类型 | ELF64 PIE，stripped，GCC 13.3.0 / Ubuntu 24.04 |
| 导入函数 | `getenv`、`memcmp`、`memset`、`memcpy`、`strlen`、`fwrite`、`setvbuf`、`read` |
| 关键字符串 | `Hello World`、`[server] FLAG is not set`、`ERROR`，以及四组字符表：`A-Z` / `a-z` / `0-9` / `` !?.,:;()[]{}<>+-*/=_|\@#$%^&~`"' `` |
| 主逻辑入口 | `_start`（`0x1180`）→ `__libc_start_main` 传入的 main = **`0x1d3b`** |

`.rodata` 精确布局（用 `ELF.read` 直接取，不靠 strings 猜偏移）：

| 偏移 | 内容 |
|---|---|
| `0x2020` | `Hello World\0` ← **校验目标常量** |
| `0x2040` | 字符表 block0：`ABCDEFGHIJKLMNOPQRSTUVWXYZ` + 38 字节 `\0`（64 字节块） |
| `0x2080` | block1：`abcdefghijklmnopqrstuvwxyz` + `\0` |
| `0x20c0` | block2：`0123456789` + `\0` |
| `0x2100` | block3：`` !?.,:;()[]{}<>+-*/=_|\@#$%^&~`"' `` + `\0` |
| `0x2140` | `FLAG`（`getenv` 的参数） |
| `0x215f` | `ERROR` |

服务端行为：连接后**无 banner**；发纯文本（`AAAA` / `HELP`）**无任何响应** → 说明它不等文本，等的是**二进制结构化输入**。

## 关键假设（可证伪）

1. **校验点是简单的字符串比较** —— **证实**。`main` 里唯一打印 flag 的路径是
   `memcmp(out, 0x2020, 11) == 0` 且 `transform` 返回值 `== 11`；目标常量就是字面量 `Hello World`。
2. **输入是纯文本 / 按行读** —— **证伪**。`read_msg` 先 `read(0, buf, 9)` 收满 9 字节，且**首字节必须 `0x08`**，否则直接返回 0。
3. **服务端输出就是明文** —— **证伪**。flag 回包同样被同一套协议分帧，必须解帧才能得到连续字符串（这一条是本题最容易漏的坑）。
4. **type2 的 6 字节负载会被后续分片覆盖** —— **证伪**（见下节 `0x19f0`），它是**算进总长的**。

## 协议逆向（实际步骤与命令）

### 1. 定位 main 与三个关键函数

```bash
objdump -d -M intel hello-world-server > dis.txt
```

`_start` 在 `0x1198: lea rdi,[rip+0xb9c] # 1d3b` 把 main 地址交给 `__libc_start_main`。函数边界（`endbr64` 起点）：
`0x1269`（指令解码）、`0x141c`、`0x15e3`（发送/输出）、`0x1863`（读一帧）、`0x1ab5`（transform）、`0x1bd6`、`0x1d3b`（main）。

main（`0x1d3b`）逻辑等价于：

```c
setvbuf(stdout, NULL, _IONBF, 0);
char *flag = getenv("FLAG");
if (!flag || !*flag) { fwrite("[server] FLAG is not set", 1, 0x19, stderr); return 1; }
while (1) {
    char buf[0x1000];
    int n = read_msg(buf, 0xfff);
    if (n == 0) break;
    char out[0x100];
    int r = transform(buf, n, out, 0xff);
    if (r == 11 && memcmp(out, "Hello World", 11) == 0) send_out(flag, strlen(flag));
    else send_out("ERROR", 5);
}
```

### 2. L1：wire 层（`0x08` + 8 字节指令）

`read_msg`（`0x1863`）先收满 9 字节（`0x1908: cmp [rbp-0x50],8; jbe 18a7` 循环），
校验 `buf[0] == 0x08`（`0x1913`），把 `buf[1..9)` 当作 8 字节指令交给 `insn_decode`（`0x1269`）。

`insn_decode` 按 **opcode 高 nibble** 分三类（`0x12ab/0x12c1/0x12c4` 的分支表）：

| 类型 | opcode | 含义 | 负载长度 |
|---|---|---|---|
| 1 | `0x0N` | 单发：N = 1..7 | N 字节（`src+1`） |
| 2 | `0x1N` | 宣告总长：`total = ((op<<8)&0xF00) \| src[1]`，需 8..0xFFF | **6 字节**（`src+2`） |
| 3 | `0x2N` | 分片：低 nibble = **期望序号**（1..15，回绕 `0→1`） | **7 字节**（`src+1`） |

`read_msg` 的组装规则：

- 收到**类型 1** → 直接把负载拷进 buf 并**立即返回**（≤7 字节）
- 收到**类型 2** → 记录 `total`，把 6 字节负载拷到 `buf[0:6]`，**并把 `written` 置为 6**，`state=1`，继续读下一帧
- 收到**类型 3**（`state=1` 时）→ 要求 `seq == 期望序号`，拷 `min(7, total-written)` 字节，`written += len`；`written >= total` 才返回

> ★ **本题最关键的一行**：
> ```
> 19f0:  mov    WORD PTR [rbp-0x56],ax     ; ax = msg.len = 6  → written = 6
> ```
> 类型 2 的 6 字节**是计入总长的**，不是被覆盖的填充。据此，12 字节负载只需 **2 帧**（1 帧类型 2 + 1 帧类型 3）。

### 3. L2：transform（字符表下标编码）

`transform`（`0x1ab5`）等价于：

```c
int transform(uint8_t *in, size_t len, uint8_t *out, size_t outcap) {
    if (len == 0) return 0;
    uint8_t cnt = in[0];
    if (cnt == 0) return 0;
    if (len < cnt + 1) return 0;
    if (outcap < cnt) return 0;
    for (size_t i = 0; i < cnt; i++) {
        uint8_t b  = in[i + 1];
        int hi = (b >> 6) & 3;
        int lo = b & 0x3f;
        if (lo == 0) return 0;                       // lo ∈ 1..63
        uint8_t c = charset[(hi << 6) + (lo - 1)];   // charset = .rodata 0x2040，4×64
        if (c == 0) return 0;
        out[i] = c;
    }
    return cnt;   // main 要求 == 11
}
```

即 **1 个输出字符 = 1 个输入字节**：高 2 位选块（大写 / 小写 / 数字 / 标点），低 6 位 = **块内位置 + 1**。

## 利用过程（最终有效路线）

1. 目标串 `Hello World`，按上表逐字符编码（字符表从二进制里现取，不硬编码）：

   | 字符 | 块 | 块内位置 | 字节 |
   |---|---|---|---|
   | `H` | 0 大写 | 7 | `0x08` |
   | `e` | 1 小写 | 4 | `0x45` |
   | `l` | 1 小写 | 11 | `0x4c` |
   | `l` | 1 小写 | 11 | `0x4c` |
   | `o` | 1 小写 | 14 | `0x4f` |
   | ` ` | 3 标点 | 0 | `0xc1` |
   | `W` | 0 大写 | 22 | `0x17` |
   | `o` | 1 小写 | 14 | `0x4f` |
   | `r` | 1 小写 | 17 | `0x52` |
   | `l` | 1 小写 | 11 | `0x4c` |
   | `d` | 1 小写 | 3 | `0x44` |

2. 拼 L2 负载：`cnt=11` + 11 字节 → `0b 08454c4c4f c1 174f524c44`（12 字节）。

3. 切 L1 帧（**2 帧**）：
   - 帧1（类型 2，`total=12`，带前 6 字节）：`08 10 0c 0b 08 45 4c 4c 4f`
   - 帧2（类型 3，序号 1，带后 6 字节）：`08 21 c1 17 4f 52 4c 44 00`
   - 合计 18 字节：`08100c0b08454c4c4f0821c1174f524c4400`

4. 发送 → 服务端回吐 **同款协议封装**的 flag：
   `08 10 2c 307847616d65 | 08 21 7b623932393364 | 08 22 32622d35343563 | …`
   即 `\x08\x10,0xGame\x08!{b9293d\x08"2b-545c…` —— **flag 被分帧切断，不连续**。

5. 用 `deframe.py` 按同一套规则解帧，得到连续 flag。

> **本地自检**（先本地后远端）：`FLAG=TESTFLAG{local_ok} ./hello-world-server` 回放
> `b'\x08\x10\x12TESTFL\x08!AG{loca\x08"l_ok}\x00\x00'` → 解帧得 `TESTFLAG{local_ok}`，与预期一致，确认协议理解无误。

## 失败与调整

| 尝试 | 结果 | 原因 |
|---|---|---|
| 发纯文本 `AAAA` / `HELP` | 服务端**零响应** | 协议要求首字节 `0x08`，否则 `read_msg` 直接返回 0 |
| 只用 1 帧类型 1 送负载 | 不可行 | 类型 1 负载上限 7 字节，而 `transform` 需要 12 字节 |
| 把 type2 的 6 字节当填充、负载从第 3 帧开始切 | 组帧错误 | 误读了 `0x19f0`；`written` 在 type2 分支已被置 6，前 6 字节就是负载开头 |
| **拿原始回包当 `fgs verify` 证据** | **被拒** | 回包里 flag 被分帧切断（`0xGame` + `\x08!` + `{b9293d`…），连续字符串**不存在** → 这正是「模型自己拼值」的典型形态 |
| 改用 `deframe.py`（确定性变换、可重放）输出当证据 | 通过 | `verified_by=verbatim` |

## 证据与产物路径

- `work/ctfplus-arcade/hello-world-server` — 附件原件（md5 `267829534ee35abe6eac2d1ffaf54cdb`）
- `work/ctfplus-arcade/dis.txt` — `objdump -d -M intel` 全量反汇编（1038 行）
- `work/ctfplus-arcade/solve.py` — 完整利用脚本（含字符表现取、本地自检、本地/远端双模式）
- `work/ctfplus-arcade/raw-output.txt` — 远端原始回包（`WIRE_SENT` / `RAW_RECV` 十六进制）
- `work/ctfplus-arcade/deframe.py` — 确定性解帧脚本（可重放）
- `work/ctfplus-arcade/deframed.txt` — **flag 逐字证据文件**
- `board/projects/ctfplus-arcade/` — 黑板（f001/f002/f003 + g001，f003 `verified_by=verbatim` 且 `satisfies→g001`）

## 结果与验证方法

1. **本地自检**：`py work/ctfplus-arcade/solve.py local` → 打印 `自检通过: transform -> b'Hello World'`，
   并回放本地进程输出 `b'\x08\x10\x12TESTFL\x08!AG{loca\x08"l_ok}\x00\x00'`（用已知假 flag 验证协议理解）。
2. **远端取旗**：`py work/ctfplus-arcade/solve.py` → 收到分帧回包。
3. **解帧取证**：`python3 work/ctfplus-arcade/deframe.py work/ctfplus-arcade/raw-output.txt` → 输出连续 flag，
   与 `deframed.txt` 一致；`fgs verify` 在该文件上逐字通过。

## exp

```bash
#!/usr/bin/env bash
# 保存路径：work/ctfplus-arcade/solve.py（等价单文件版见下）
# 上つ弓張 最终利用：L1 wire 分帧(0x08+8B insn) + L2 字符表下标编码
set -e
cd "$(dirname "$0")"

# 1) 本地自检（用假 flag 验证协议理解，不联网）
FLAG='TESTFLAG{local_ok}' py - <<'PY'
from pwn import *
import os
e = ELF('./hello-world-server', checksec=False)
cs = e.read(0x2040, 256)                       # 4 块 × 64 字节字符表
T  = b'Hello World'                            # .rodata 0x2020 的校验目标
body = bytes(((cs.index(bytes([c])) >> 6) << 6) | ((cs.index(bytes([c])) & 63) + 1) for c in T)
p = bytes([len(T)]) + body                     # L2: cnt + 逐字符编码
assert bytes(cs[((b >> 6) << 6) + ((b & 0x3f) - 1)] for b in p[1:]) == T, 'L2 自检失败'
w  = bytes([0x08, 0x10 | ((len(p) >> 8) & 0xF), len(p) & 0xFF]) + p[:6]   # 帧1 类型2（前6字节计入）
w += bytes([0x08, 0x21]) + p[6:].ljust(7, b'\0')                          # 帧2 类型3 序号1
io = process(['./hello-world-server'], env={'FLAG': os.environ['FLAG']})
io.send(w); print('local ->', repr(io.recvrepeat(5))); io.close()
PY

# 2) 远端取旗
py - <<'PY'
from pwn import *
context.log_level = 'error'
e = ELF('./hello-world-server', checksec=False)
cs = e.read(0x2040, 256); T = b'Hello World'
body = bytes(((cs.index(bytes([c])) >> 6) << 6) | ((cs.index(bytes([c])) & 63) + 1) for c in T)
p = bytes([len(T)]) + body
w  = bytes([0x08, 0x10 | ((len(p) >> 8) & 0xF), len(p) & 0xFF]) + p[:6]
w += bytes([0x08, 0x21]) + p[6:].ljust(7, b'\0')
r = remote('nc1.ctfplus.cn', 48097, timeout=15); r.send(w)
d = r.recvrepeat(8); r.close()
open('raw-output.txt', 'w').write('WIRE_SENT = %s\nRAW_RECV  = %s\nRAW_REPR  = %r\n' % (w.hex(), d.hex(), d))
print('sent =', w.hex())
PY

# 3) 解帧取证（服务端输出同款分帧，必须解帧才是连续 flag）
python3 deframe.py raw-output.txt
```

## 最终 Flag

```
0xGame{b9293d2b-545c-44b2-b4b0-4a6c5ebaf52f}
```

**验证方法**：向 `nc1.ctfplus.cn:48097` 发送 18 字节
`08100c0b08454c4c4f0821c1174f524c4400`，服务端经 `memcmp(out,"Hello World",11)` 判定通过后，
用**同一套 L1 协议分帧**回吐 flag；`deframe.py` 解帧得上述连续字符串，
逐字证据存于 `work/ctfplus-arcade/deframed.txt`（`fgs verify` 已在该文件上 byte-exact 通过，
黑板 `f003 [verified]`，操作者已 `fgs confirm`）。
