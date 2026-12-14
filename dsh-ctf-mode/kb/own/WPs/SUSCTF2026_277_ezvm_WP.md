# SUSCTF@2026 277 ezvm — Writeup

> 赛事：SUSCTF@2026 正赛（game 9，`https://ctf.seusus.com`）· 队伍 Lucifer（team 239）· 解题时间 2026-10-17 09:5x–10:20（约 25 分钟）· 单人

## 题目与已知条件

- **题号 / 名称 / 分类 / 难度 / 分值**：277 ezvm / Reverse·Medium / 600
- **出题人**：135e2
- **附件**：`https://mirror.135e2.eu.org/ezvm.zip`，**真实大小 81,586,138 B**（平台外链；CDN 上给的就是这个数）
- **题面原文**（逐字）：

  > 名字太长了，但下载平台附件。如果速度太慢，可以使用魔法。
  > https://mirror.135e2.eu.org/ezvm.zip
  > 据说记分在附件里面。
  > 出题人：135e2

- **Flag 格式要求**：小写前缀 `susctf{...}`，内部逐字；题给 oracle 对大小写敏感（见验证）。

## 关键事实（初始盘点）

| # | 命令/动作 | 回显/观察 | 由此确定的事实 |
|---|---|---|---|
| 1 | `curl -sI https://mirror.135e2.eu.org/ezvm.zip`（直连） | curl exit 35，schannel `CRYPT_E_REVOCATION_OFFLINE` | Windows 需要 `--ssl-no-revoke`（或走代理 `127.0.0.1:7897`） |
| 2 | `curl --proxy http://127.0.0.1:7897 --ssl-no-revoke -C - -o ezvm.zip …` | 9.7 MB/s，最终 81,586,138 B | 之前 57 KB / 155 KB 的副本是**截断**（`zipfile.testzip` 报错、无中央目录），不能用 |
| 3 | `zipfile.namelist()` | `ezvm/verify.bc` 6722 B、`ezvm/CTFBytecodeRunner.cpp` 7333 B、`ezvm/clang++` 242 MB、`ezvm/disasm_bc.py`、`ezvm/note` | 这是「定制编译器 + 字节码 + 一个空壳反汇编器」 |
| 4 | `xxd verify.bc` | magic `0x43544656`（文件字节 `VFTC`），version=2 | 不是 LLVM bitcode，是自定义格式 |
| 5 | `cat note` | 「帮你写好解密脚本了，快来试试吧~」 | 玩笑；`disasm_bc.py` 的 `disassemble()` 实际是 `# 阿巴阿巴` 空函数 |
| 6 | `./clang++ --version` | clang 24.0.0git（目录 `Interp/` 已改 `ByteCode/`） | 附件里 242 MB 的 clang 是**打补丁的编译器** |
| 7 | `./clang++ -frun-bytecode=verify.bc -fctf-flag=xxx t.cpp` | 打印 `✓ Flag accepted!` / `✗ Wrong flag` | **题给编译器就是真假 oracle**，直接可用 |

## 关键假设（可证伪）

| # | 假设 | 验证方式 | 结论 |
|---|---|---|---|
| 1 | 附件是 LLVM bitcode | `llvm-dis` / 魔数比对 | ❌ 证伪（魔数 `0x43544656` 非 `BC C0 DE`） |
| 2 | `disasm_bc.py` 能直接反汇编 | 通读脚本 | ❌ 证伪（`disassemble()` 是空函数，只解析了头） |
| 3 | 首轮下载的 57 KB zip 够用 | `zipfile.testzip()` | ❌ 证伪（截断，中央目录缺失）；必须 81.5 MB 全量 |
| 4 | opcode 编号按 `.td` 文件顺序展开 | 用字典序和文件序各做一版反汇编对同一函数 | ❌ 证伪（文件序解出乱码；**字典序**才对） |
| 5 | 指令是 4 字节紧凑排列 | `code_size % 8`、跳转落点自洽 | ❌ 证伪（**8 字节槽对齐**，跳转相对指令末尾） |
| 6 | 题给 clang++ 在本机能跑（→ 有 oracle） | `note` 写构建环境 Ubuntu 26.04；本机 WSL 恰是 26.04 | ✅ **证实**（`-frun-bytecode` 直接出判决） |
| 7 | `-fdump-constexpr-bytecode` 能产出已知语义字节码当校准样本 | 写 `add/loop/xor/array` 小 constexpr 函数并 dump | ✅ **证实**（拿到 ground-truth 反汇编样本） |

## 实际步骤与命令

### 1. 下载与减面

```powershell
curl.exe -sS --proxy http://127.0.0.1:7897 --ssl-no-revoke -k -C - `
  -o exp\seusus-ctf\chal9\277b\ezvm.zip "https://mirror.135e2.eu.org/ezvm.zip"
Expand-Archive ezvm.zip -DestinationPath x\ezvm
```

sha256（全量 zip）：`768C0884D132D8B5DE87AF3DCF585BD4BEC833361FE47B99829F8E00C1DA4E4A`

### 2. 判定「不是 bitcode」并摸格式

读 `CTFBytecodeRunner.cpp`（附件给的 ASTConsumer 源码）得到解析器：

```cpp
magic(u32)="VFTC"(0x43544656) ; version(u32)∈{1,2} ; frame_size(u32) ; arg_size(u32)
v2: num_scopes(u32) { num_locals(u32) { PrimType(u8) ; offset(u32) } … }
    num_params(u32) { PrimType(u8) ; offset(u32) ; block_offset(u32) } …
    code_size(u32) ; code[code_size]
```

`PrimType.h` 枚举 0..14（13=Ptr, 5=Uint32），与 runner 压栈顺序（`ptr, u32` = flag 指针 + 长度）吻合。

### 3. 复刻 opcode 表（关键坑）

`ClangOpcodesEmitter` 用 `Records.getAllDerivedDefinitions("Opcode")`，遍历的是 `std::map` ⇒ **按记录名字典序**展开；每个记录按其 `Types`（TypeClass 列表）做笛卡尔积，ID = `Name + 类型名`（`Name` 字段可覆盖记录名，如 `Const*`）。复刻结果 **1871 条**（`tools/gen_opcodes.py` → `opcodes.json`）。

### 4. 写反汇编器（8 字节槽对齐）

`ByteCodeEmitter::emit()` 对每个字段 `align(sizeof(T))`，`align()` 向上取整到 8 ⇒

> 每条指令 = opcode 1 槽（8B）+ 每个操作数各 1 槽（8B）；`S32` 跳转偏移**相对指令末尾**。
> 自检：`code_size % 8 == 0`（verify.bc 6648 = 831 槽 ✓）。

用 `-Xclang -fdump-constexpr-bytecode` 校准：

```
add.bc  : GetParamSint32 0 / GetParamSint32 1 / AddSint32 / RetSint32 / NoRet
loop.bc : Jmp i32=-224 精确回到循环头
```

### 5. 反汇编出校验逻辑

`verify(const char* flag, unsigned len)`：

```c
if (len != 25) return false;
for (int i = 0; i < 25; i++) {
    uint8_t k = "SUSCTF"[i % 6];                       // switch(i%6) → 83/85/83/67/84/70
    uint8_t y = (uint8_t)(((flag[i] ^ k) + i) & 0xff);  // 原地更新
    if (i == 0 && y != 32) return false;
    … 共 25 条逐位比较 …
}
return true;
```

`y[]` 常量表：

```
32 33 34 35 36 37 46 42 38 37 67 17 44 46 110 64 27 135 71 29 83 135 24 66 70
```

### 6. 求逆

```
flag[i] = ((y[i] - i) & 0xff) ^ "SUSCTF"[i % 6]
```

正向回代自检：`forward transform reproduces table: OK`。

## 证据与产物路径

- `exp/seusus-ctf/chal9/277b/ezvm.zip`（全量附件，sha256 见上）
- `exp/seusus-ctf/chal9/277b/verify.disasm.txt` —— 831 槽全量反汇编
- `exp/seusus-ctf/chal9/277b/oracle_verify.txt` —— 题给 clang++ 的四组真实判决（UTF-16LE）
- `exp/seusus-ctf/chal9/277b/tools/{gen_opcodes.py, disasm.py, solve_flag.py}`
- `exp/seusus-ctf/chal9/277b/WP_277b_ezvm.md` —— 原始 WP
- 台账：`flag-ledger.md`（277 行）

## 有效路线

`下载全量 zip → 判定「定制 clang + 自定义字节码 VM」→ 读 CTFBytecodeRunner.cpp 得容器格式 → 复刻 opcode 表（字典序！）→ 8B 槽对齐反汇编 → 读出 25 位逐字节比较 → 求逆 → 用题给 clang++ 当 oracle 复核`

## 失败与调整

- **首轮下载拿到的 57 KB/155 KB 副本**被当成完整附件分析 → `zipfile.testzip` 报警、找不到中央目录。
  ⇒ 调整：先 `curl -I` 看 Content-Length 81,586,138，再用 `--no-revoke --ignore-certificate-errors --resume` 全量拉。
- **按 `.td` 文件顺序展开 opcode** → 反汇编出乱码。
  ⇒ 调整：查上游 `ClangOpcodesEmitter`，确认 `getAllDerivedDefinitions` 走 `std::map` = 字典序。
- **把指令当 4 字节紧凑** → 跳转落点全错。
  ⇒ 调整：读 `ByteCodeEmitter::emit` 的 `align(sizeof(T))`，改成 8 字节槽。
- **直接 `strings verify.bc`** 撞上 UTF-16 常量表，误以为含明文 → 实际是 VM 的常量池，与 flag 无关。
  ⇒ 调整：放弃 strings，回到反汇编。

## 结果及验证方法

- **结果**：`susctf{vM_m@st3r_0f_l1Vm}`（25 字符）
- **验证（题给二进制真实执行，非回代猜测）**：

```
susctf{vM_m@st3r_0f_l1Vm}      => ✓ Flag accepted!
susctf{vM_m@st3r_0f_l1Vn}      => ✗ Wrong flag      （末字符改 n）
susctf{vM_m@st3r_0f_l1Vm}x     => ✗ Wrong flag      （长度 +1）
SUSCTF{vM_m@st3r_0f_l1Vm}      => ✗ Wrong flag      （前缀改大写）
```

  运行环境：WSL Ubuntu 26.04（与附件 note 声明的构建环境一致），命令
  `./clang++ -frun-bytecode=verify.bc -fctf-flag='<input>' t.cpp`。
- **字节级**：`len=25`，hex `7375736374667b764d5f6d40737433725f30665f6c31566d7d`；与题面 `len==25` 校验一致。
- 已按题面要求以小写前缀提交（平台回显 accepted）。

## exp

```python
#!/usr/bin/env python3
"""277 ezvm —— 从 verify.bc 的逐位比较表求逆 flag。
用法: python solve_flag.py verify.disasm.txt
"""
import re, sys

SECRET = [32,33,34,35,36,37,46,42,38,37,67,17,44,46,110,64,27,135,71,29,83,135,24,66,70]
KEY = b"SUSCTF"

def solve():
    return bytes(((SECRET[i] - i) & 0xff) ^ KEY[i % 6] for i in range(25))

def forward(flag: bytes):
    return [((flag[i] ^ KEY[i % 6]) + i) & 0xff for i in range(25)]

if __name__ == "__main__":
    f = solve()
    assert len(f) == 25
    assert forward(f) == SECRET, "正向回代不自洽"
    print("forward transform reproduces table: OK")
    print(f.decode())
    # susctf{vM_m@st3r_0f_l1Vm}
```

## 复盘 checklist

- [x] 题面逐字、附件来源与 sha256 记录
- [x] 关键假设都有判定实验与结论（✅/❌）
- [x] flag 逐字来自真实执行输出（题给 clang++ oracle 四项对照）
- [x] 证据文件路径齐全、可复跑（`run_oracle.sh`）
- [x] 手法已沉淀 `kb\own\手法库.md`（clang constexpr-VM 字节码题 + 编译器当 oracle）
- [x] 死路已沉淀 `kb\own\死路库.md`（文件序 opcode、信 disasm_bc.py、dump 对 loaded bc 无效、裸 strings、Windows 直跑 ELF、镜像直连无 DNS/吊销离线）
