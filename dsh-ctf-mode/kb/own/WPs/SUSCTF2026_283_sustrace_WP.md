# SUSCTF@2026 283 sustrace — Writeup

> 赛事：SUSCTF@2026 正赛（game 9，`https://ctf.seusus.com`）· 队伍 Lucifer（team 239）· 解题时间 2026-10-17 10:0x–10:24（约 20 分钟）· 路线 B：unicorn 动态模拟（不走静态反编译）

## 题目与已知条件

- **题号 / 名称 / 分类 / 难度 / 分值**：283 sustrace / Reverse·Hard / 800
- **出题人**：bj777
- **附件**：`TraceMe2-release.apk`（244,504 B，平台静态附件）
- **题面原文**（逐字）：

  > TraceMe
  > 提交 flag 必须小写前缀 `susctf{...}`（大小写校验只认小写），内部内容保持原样。
  > 出题人：bj777

- **Flag 格式要求**：小写前缀 `susctf{...}`，内部逐字。

## 关键事实（初始盘点）

| # | 动作 | 观察 | 结论 |
|---|---|---|---|
| 1 | `zipfile.namelist()` | 仅 11 个条目 | APK 极小，逻辑必在原生层 |
| 2 | 条目表 | `lib/arm64-v8a/libshadow.so` **STORED、217,184 B** | 挑战全在这个 .so |
| 3 | 最后一个 local header 与中央目录之间的间隙 | 标准 `APK Sig Block 42` 签名块 | 无隐藏载荷（排除了「藏数据」方向） |
| 4 | `classes.dex` jadx | 4 KB wrapper，调 `NativeBridge.check(String)`，返回 true 就打印「Correct! That is the flag.」 | Java 层只是壳 |
| 5 | `readelf -d libshadow.so` / `strings` | 有 `JNI_OnLoad`、`RegisterNatives` | 动态注册 native 方法 |

## 关键假设（可证伪）

| # | 假设 | 验证方式 | 结论 |
|---|---|---|---|
| 1 | flag 藏在 APK 的 zip 附加数据 / 签名块 | 解析 last-local-header→central-dir 间隙、zip 注释、重复条目 | ❌ 证伪（只有标准 APK Sig Block 42） |
| 2 | Java 层做了校验 | jadx 全反编译 | ❌ 证伪（只有 native 调用 + 打印） |
| 3 | 必须完整 Android 环境才能跑 native | 自写 unicorn AArch64 harness（映射 PT_LOAD + 相对重定位 + JNI stub） | ❌ 证伪（**不需要 Android**，模拟即可执行） |
| 4 | 校验是明文比较 | 单比特翻转差分（CBC 风格 16 字节耦合） | ❌ 证伪（16 字节块耦合 ⇒ 分组密码 CBC） |
| 5 | 流程 = 单一加密 | 运行时插桩 dump key material | ❌ 证伪（**ROR8 字节变换 → PKCS#7 → AES-128-CBC → RC4** 四段串联） |
| 6 | getpid 影响结果（反调试种子） | pid=1/4242/12345/999999 四次模拟 | ✅ 证实只影响分支混淆 PRNG，**不影响判决** |
| 7 | 大小写两种写法有一个被接受 | 模拟 check 四种变体 | ✅ 证实 native **只认 `SUSCTF{...}` 大写**；平台按题面交小写前缀 |

## 实际步骤与命令

### 1. APK 减面

```python
import zipfile
z = zipfile.ZipFile("TraceMe2-release.apk")
for i in z.infolist():
    print(i.filename, i.compress_type, i.file_size)   # lib/arm64-v8a/libshadow.so STORED 217184
```

排除签名块隐藏数据后，焦点 = `libshadow.so` + `classes.dex`（壳）。

### 2. 写 unicorn AArch64 harness（`emu.py`，可复用）

- 映射 ELF 的 `PT_LOAD`，处理 `R_AARCH64_RELATIVE` 重定位；
- 用 stub 解决导入：`memcpy/memset/strdup/getpid`；
- 伪造 `JavaVM`（`GetEnv` idx 6）与 `JNIEnv`：
  `FindClass` 6、`GetStringUTFChars` 169、`GetStringUTFLength` 168、
  `ReleaseStringUTFChars` 170、`RegisterNatives` 215；
- 跑 `JNI_OnLoad(0xb734)` → 返回 `0x10006`，`RegisterNatives` 把
  `Java_com_susctf_shadow_NativeBridge_check` 注册到 **0xb9c8**。

### 3. 拆出 VM 程序

`check(0xb9c8)` → `GetStringUTFChars` → `0xb45c(chars, len)`，内部是**字节码 VM**：

- 程序在运行时被分页解密：fetcher `0x9da0`，页解密 `0x9ee0`，页缓存 `0x371f0/0x372f0`；
- 在 fetcher 上插桩 dump → **2672 B = 334 条 × 8 B**；
- opcode 表在 rodata `0x3364`，31 项跳表在 `0x26b0`；
- VM：16 个寄存器、64 KB RAM（`0x37418`）、31 opcode、SYS 0..13。

全量清单：`vmprog_listing.txt`。

### 4. 逆出四段流水线

按 VM 指令语义 + 单比特差分（确认 16 字节 CBC 耦合）：

```
len 必须满足 padding 后 == 48（即 32 ≤ len ≤ 47）
P[i] = ROR8(in[i] ^ K8[i & 7], i & 7),  K8 = 42 d4 92 81 99 4d dc 49
PKCS#7 填充到 48 字节
AES-128-CBC（块函数 0x8534 / CBC 0x8358）
    key = 12c3bb78e6233d41f559821d5e200c7f
    IV  = 60f1bd5fe0f36c2d8d785bbb6d5e38ea
RC4（KSA 0x8c80 非标准初始化表 / PRGA 0x8ea8）作用在 48 字节密文上
与常量 T 比较（两段 0xd00 的 XOR 环相互抵消）：
T = 78223bfa9e05881809c85f4fb3764073a6fd703dd380d53b2586422aeb7e93ba
    8031e94ce1ecea97d328dff55a915060
```

### 5. 运行时插桩拿密钥材料（关键一步）

`extract.py` 在 CBC 入口 dump AES key schedule/IV、在 PRGA 入口 dump 256 字节 RC4 状态（i=j=0）。用自写 RC4 PRGA 对一个观测到的明文/密文对复算，**逐字节一致**（`5f3b3653… → b1ebe554…`），确认实现正确后再逆。

### 6. 逆推

```
RC4(T)         -> 96f2e8fd…848146            （AES 密文）
AES-CBC 解密   -> 11c07058…0fab68 + 16×0x10   （PKCS#7 合法）
撤销 ROR8 变换 -> SUSCTF{tr4ce_the_shadow_vm_2026}
```

### 7. 闭环验证

把恢复的字符串喂回**模拟的 native check**：

```
check('SUSCTF{tr4ce_the_shadow_vm_2026}') = 1
check('susctf{tr4ce_the_shadow_vm_2026}') = 0
check('SUSCTF{tr4ce_the_shadow_VM_2026}') = 0
check('susctf{tr4ce_the_shadow_VM_2026}') = 0
```

pid 独立：`pid=1/4242/12345/999999` 下 `check(flag)=1`、`check(wrong)=0`。

## 证据与产物路径

- `exp/seusus-ctf/chal9/283b/RESULT.md` —— 结论 + 完整流水线
- `exp/seusus-ctf/chal9/283b/emu.py` —— 可复用 unicorn JavaVM/JNIEnv harness
- `exp/seusus-ctf/chal9/283b/verify.py` / `verify_pid.py` / `verify_pid.log` —— 判决与 pid 独立性
- `exp/seusus-ctf/chal9/283b/vmprog_full.bin` / `vmprog_listing.txt` —— 提取的 VM 程序与全量反汇编
- `exp/seusus-ctf/chal9/283b/extract.py` / `extract_info.json` / `mem130.bin` / `mem277.bin` —— 运行时密钥材料
- `exp/seusus-ctf/chal9/283b/decrypt.py` / `decrypt2.py` —— RC4 + AES-CBC 逆推与 flag 恢复
- 台账：`flag-ledger.md`（283 行）

## 有效路线

`APK 减面（只信 libshadow.so）→ unicorn AArch64 + JNI stub 跑起来 → 在页解密 fetcher 插桩 dump VM 程序 → 反汇编 334 条字节码 → 单比特差分判 CBC → 运行时 dump key material → 逆推 4 段流水线 → 回喂 native check 闭环`

## 失败与调整

- **从静态反编译入手**：`libshadow.so` 217 KB 且 VM 程序是**加密分页**，静态看不到字节码。
  ⇒ 调整：转动态（unicorn），并**在 fetcher 上插桩**拿解密后的页。
- **直接猜它是 AES**：单比特差分显示 16 字节块内多字节一起变化 ⇒ 确认 CBC 耦合后才定位到 AES-128-CBC。
- **RC4 直接照标准实现**：KSA 的初始表是**非标准**的。
  ⇒ 调整：dump 运行时的 256 字节 state 当基准，再补 PRGA，用已知明文/密文对校验。
- **按题面直接交小写**：模拟器显示 native 只认 `SUSCTF{...}` 大写，一度以为要交大写。
  ⇒ 调整：以题面契约为准 → 平台提交 **小写前缀** `susctf{...}`，内部内容逐字（`tr4ce_the_shadow_vm_2026`）。

## 结果及验证方法

- **结果**：`susctf{tr4ce_the_shadow_vm_2026}`
- **验证**：① 模拟的 native check（真实执行 `libshadow.so` 代码）对 `SUSCTF{tr4ce_the_shadow_vm_2026}` 返回 **1**；② 对大小写/改串变体返回 **0**；③ pid 四种取值下判决不变（排除反调试种子影响）；④ 逆推链路正向回代自洽（PKCS#7 合法填充）。
- APK 内 native 精确接受串是 `SUSCTF{tr4ce_the_shadow_vm_2026}`；按题面「只认小写前缀」提交 `susctf{tr4ce_the_shadow_vm_2026}`。

## exp

```python
#!/usr/bin/env python3
"""283 sustrace —— 逆推 native VM 流水线。
输入：AES-128-CBC 密文（= RC4(T)）+ 复现的 RC4 PRGA。
输出：SUSCTF{...}。
依赖：pycryptodome。RC4 用本文件实现（KSA 非标准表由 extract.py dump 得到）。
"""
from Crypto.Cipher import AES

KEY = bytes.fromhex("12c3bb78e6233d41f559821d5e200c7f")
IV  = bytes.fromhex("60f1bd5fe0f36c2d8d785bbb6d5e38ea")

def rc4(data: bytes, S: bytes, i: int, j: int) -> bytes:
    out = bytearray(); S = bytearray(S)
    for b in data:
        i = (i + 1) & 0xff
        j = (j + S[i]) & 0xff
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xff])
    return bytes(out)

def main():
    T = bytes.fromhex(
        "78223bfa9e05881809c85f4fb3764073a6fd703dd380d53b2586422aeb7e93ba"
        "8031e94ce1ecea97d328dff55a915060")
    # S = 256 字节 RC4 初始 state（extract.py 在 PRGA 入口 dump，i=j=0）
    S = bytes.fromhex(open("rc4_state.hex").read().strip())
    ct = rc4(T, S, 0, 0)
    pt = AES.new(KEY, AES.MODE_CBC, IV).decrypt(ct)          # 含 PKCS#7
    pad = pt[-1]
    assert pt[-pad:] == bytes([pad]) * pad, "PKCS#7 不合法"
    data = pt[:-pad]
    out = bytearray()
    K8 = bytes.fromhex("42d49281994ddc49")
    for i, ch in enumerate(data):
        v = ch ^ K8[i & 7]
        r = i & 7
        out.append(((v >> r) | (v << (8 - r))) & 0xff)        # ROR8 的逆 = ROL8
    print(out.decode())        # SUSCTF{tr4ce_the_shadow_vm_2026}

if __name__ == "__main__":
    main()
```

## 复盘 checklist

- [x] 题面逐字、附件大小与条目表记录
- [x] 关键假设都有判定实验与结论（✅/❌）
- [x] flag 逐字来自真实执行（unicorn 模拟 native check 返回 1）且闭环回喂
- [x] pid 独立性验证（排除反调试种子）
- [x] 证据文件与复跑脚本齐全
- [x] 手法已沉淀 `kb\own\手法库.md`（unicorn JNI harness / 页解密插桩 / 分组密码差分判据）
- [x] 死路已沉淀 `kb\own\死路库.md`（静态反编译 VM 程序加密页、zip 隐藏数据、标准 RC4 KSA 假设）
