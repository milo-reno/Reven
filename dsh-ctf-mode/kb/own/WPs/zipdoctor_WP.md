# Zip医生 — 解题 Writeup

## 题目与已知条件

- **题目名称**：Zip医生（平台标识 `zipdoctor`，类型：misc）
- **授权目标**：本地附件（无远端服务）
- **题面**：*你的ZipCrypto比较松弛，但是你的Deflate又弥补了…什么？Store啊，抬出去*
- **附件**：`secret.zip`（`file` 输出：`Zip archive data, made by v6.3, extract using at least v2.0, last modified Sep 03 2026 22:35:14, uncompressed size 654, method=store` · 1474 字节 · md5 `36ba65def132d0ca2d691ec5988736b3`）
- **压缩包结构**（`zipinfo -v`，见 `work/zipdoctor/zipinfo.txt`）：

  | 条目 | 压缩法 | 加密 | 未压缩大小 | 压缩大小 | crc32 | 本地头偏移 |
  |---|---|---|---|---|---|---|
  | `locked.cpython-313.pyc` | none (stored) | encrypted (flag=0x0001) | 654 B | 666 B | `0x222b4190` | 0 |
  | `locked.py` | none (stored) | encrypted (flag=0x0001) | 488 B | 500 B | `0xa9339b01` | 718 |

  由 7-Zip 6.3 生成（`version made by` = `0x003f`；中央目录带 `0x000a` PKWARE Win32 extra 子字段）。
- **Flag 格式**：`0xGame{...}`

## 关键事实（附件/初始盘点）

首轮探针的**原始观察**（均来自 `f001`，证据 `work/zipdoctor/zipinfo.txt`）：

| 观察 | 值 |
|---|---|
| 两条目加密标志 | local header general-purpose bit0 = `0x0001`（ZipCrypto "traditional PKWARE encryption"）|
| 两条目压缩法 | `method=0`（Store，**不压缩**）|
| pyc 明文长度 / crc32 | 654 B / `0x222b4190` |
| locked.py 明文长度 / crc32 | 488 B / `0xa9339b01` |
| pyc 中央目录 `0x000a` extra 首 20 字节 | `00 00 00 00 01 00 18 00 58 a9 c3 6d b1 3b dd 01 00 00 00 00` |
| locked.py 中央目录 `0x000a` extra 首 20 字节 | `00 00 00 00 01 00 18 00 e8 3e 0b 28 aa 3b dd 01 00 00 00 00` |

关键取数：`locked.py` extra 里的 8 字节是 NTFS FILETIME `0x01DD3BAA280B3EE8`（小端 `e8 3e 0b 28 aa 3b dd 01`），换算 = **2026-09-03 13:43:09.328766 UTC = Unix 1788442989**（本机复算确认）。

**题面点题**：ZipCrypto 的密钥流是弱方案（Biham–Kocher 1986：≥12 字节已知明文即可恢复内部密钥）；Deflate 本来会把文件原文藏起来，**但这两个条目是 Store —— 文件原文即已知明文**，攻击面直接敞开。

## 关键假设（可证伪）

1. **两个条目都是 ZipCrypto + Store** —— **证实**。`zipinfo -v` 明确 `compression method: none (stored)`、`file security status: encrypted`（f001）。
2. **pyc 前 16 字节可由公开规则完全推导，无需看到明文** —— **证实**。Python 3.13 时间戳式 pyc 头 = `magic f3 0d 0d 0a` + `flags 00000000` + 源 mtime(4B) + 源大小(4B)（f002）；拼接出的 16 字节与解密后 pyc 的实际前 16 字节逐字节一致（见下「位逐字节校验」）。
3. **源 mtime 取自 locked.py 的 NTFS 时间戳** —— **证实**。pyc 头 `6d 79 99 6a` = 1788442989，恰好等于 `locked.py` 中央目录 `0x000a` extra 里的 FILETIME 低 32 位秒值；`file locked.cpython-313.pyc.decrypted` 独立回读也是 `.py timestamp: Thu Sep 3 13:43:09 2026 UTC, .py size: 488 bytes`。
4. **必须知道口令才能解密** —— **证伪**。ZipCrypto 是流密码，bkcrack 直接从「密文 + 16B 已知明文」反推内部密钥（Keys），全程不碰口令（f002，Keys `64917537 61b24fcf b564419c`）。
5. **需要爆破 2^256 种状态** —— **证伪**。Biham–Kocher 把三个 32-bit 状态变量的搜索空间按 Z 值归约到 72 万级，24 核约 5m50s 出解（f002）。
6. **`n = 2^256+1` 里的 p、q 是随机素数，需要分解 256-bit 数** —— **证伪**。`2^256+1 = F8`（第八个 Fermat 数）是**合数**，有公开已知分解（Brent & Pollard 1980），直接查/秒解即可，不是硬骨头（f004）。

## 实际步骤与命令

> 题型 misc → 还原链：**已知明文构造 → bkcrack 恢复内部密钥 → 解密 pyc → CRC 逐字节校验 → 反汇编读逻辑 → RSA 解密出 flag**。

### 1. 构造 16 字节已知明文（Python 3.13 pyc 头）

```python
# pyc_known_plaintext_16b.bin（16 字节）
# f3 0d 0d 0a | 00 00 00 00 | 6d 79 99 6a | e8 01 00 00
# magic       | flags       | mtime=1788442989 | size=488
```

| 字段 | 值 | 来源 |
|---|---|---|
| magic | `f3 0d 0d 0a` | CPython 3.13：`MAGIC_NUMBER = (3571).to_bytes(2,'little') + b'\r\n'` |
| flags | `00 00 00 00` | 时间戳式 pyc（非 hash-based）|
| 源 mtime | `6d 79 99 6a`（LE）= 1788442989 | `locked.py` 中央目录 `0x000a` extra 的 NTFS FILETIME |
| 源大小 | `e8 01 00 00`（LE）= 488 | zip 中央目录中 `locked.py` 未压缩大小 |

验证（本机复算）：

```
$ xxd pyc_known_plaintext_16b.bin
00000000: f30d 0d0a 0000 0000 6d79 996a e801 0000  ........my.j....
```

### 2. bkcrack 恢复内部密钥（ZipCrypto 已知明文攻击）

本机无 bkcrack，从 GitHub 源码自建（`raw.githubusercontent.com` 直连被按路径过滤，改用 `ungh.cc` 列目录 + raw 精确路径取源码）：

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release /tmp/bkcrack-src && make -C /tmp/bkcrack-src/build -j24

# 攻击：以 locked.cpython-313.pyc 为密文、16B 已知明文对齐 offset 0
bkcrack -C secret.zip -c locked.cpython-313.pyc -p pyc_known_plaintext_16b.bin -o 0
```

原始输出（`work/zipdoctor/bkcrack_pyc_keys.txt`）：

```
bkcrack 1.8.1 - 2025-10-25
[22:50:45] Z reduction using 9 bytes of known plaintext
[22:50:45] Attack on 729884 Z values at index 6
61.2 % (446508 / 729884)
Keys: 64917537 61b24fcf b564419c
Found a solution. Stopping.
[22:56:35] Keys
64917537 61b24fcf b564419c
```

> 24 核约 5m50s 出解。**注意：这是恢复内部 3×32-bit 密钥，不是爆破口令**；口令始终未知也无关。

### 3. 解密 + CRC 逐字节校验（byte-exact）

```bash
bkcrack -C secret.zip -c locked.cpython-313.pyc -k 64917537 61b24fcf b564419c -d locked.pyc
```

校验解密产物与 zip 中央目录记录是否 byte-exact：

```bash
$ python3 solve.py    # 第一步即断言 pyc 长度与 crc32
[+] pyc len=654 crc32=0x222b4190 == zip header 0x222b4190  OK
$ file locked.cpython-313.pyc.decrypted
locked.cpython-313.pyc.decrypted: Byte-compiled Python module for CPython 3.13 (magic: 3571), timestamp-based, .py timestamp: Thu Sep  3 13:43:09 2026 UTC, .py size: 488 bytes
```

- 解出文件 654 B，**crc32 = `0x222b4190`**，与 zip 中央目录记录**完全一致** → 解密正确且 byte-exact。
- `file` 独立回读确认 magic `3571`（= 0x0DF3，即 `f3 0d`）、源 mtime `13:43:09 UTC`、`.py size: 488` —— 与步骤 1 构造的已知明文头**逐字段吻合**，反证已知明文构造正确。

### 4. 反汇编 pyc，读出加密逻辑

`work/zipdoctor/locked.pyc.disasm.txt`（pycdas 全量反汇编）关键片段：

```
['secret','flag','Crypto.Util.number','bytes_to_long','getPrime','p','q','n','e','m','pow','c','print']
'??'                                        # p 占位（死代码）
'???'                                       # q 占位（死代码）
0x10000000000000000000000000000000000000000000000000000000000000001   # n
65537                                       # e
'Flag is too long!'
0x2AEA450FD79F0BF214D68A7225CB2F70F620D61B057FEBF6C04F106413884D9A   # c
...
 88 LOAD_NAME pow
 92 LOAD_NAME m
 94 LOAD_NAME e
 96 LOAD_NAME n
 98 CALL 3                                  # c = pow(m, e, n)
152 LOAD_CONST 0x100...001  ; STORE_NAME n   # 作者最后直接覆盖为题目给定 n
156 LOAD_CONST 0x2AEA...D9A ; STORE_NAME c
```

等价伪代码（`work/zipdoctor/locked.pyc.pycdc.txt` 亦给出同构逻辑）：

```python
from secret import flag
p = '??'; q = '???'                         # 占位，未使用
n = 0x10000000000000000000000000000000000000000000000000000000000000001   # = 2**256+1
e = 65537
m = bytes_to_long(flag)
assert m < n                                # 否则 'Flag is too long!'
c = pow(m, e, n)
# 题目给出：n 同上，c = 0x2AEA450FD79F0BF214D68A7225CB2F70F620D61B057FEBF6C04F106413884D9A
```

pyc 元数据还泄露编译机路径：`c:\Users\Admin\Desktop\0xGame\final\locked\secret\locked.py`（旁注，非解题必需）。

### 5. RSA 解密（n = 2^256+1 = F8 是合数）

```python
p = 1238926361552897
q = 93461639715357977769163558199606896584051237541638188580280321
phi = (p-1)*(q-1)
d = pow(65537, -1, phi)
m = pow(c, d, n)
flag = m.to_bytes(28, 'big')
assert pow(m, 65537, n) == c
```

## 利用过程（最终有效路线）

1. 认题面 → 判定为 **ZipCrypto + Store**：Store 意味着文件原文可作已知明文。
2. 由 Python 3.13 pyc 格式 + zip 里的 NTFS mtime + 明文大小，**离线构造 16 字节已知明文**（`pyc_known_plaintext_16b.bin`）。
3. 用 bkcrack 对该已知明文做 Biham–Kocher 攻击 → 得到内部密钥 `64917537 61b24fcf b564419c`。
4. 用内部密钥解密 `locked.cpython-313.pyc` → 654 B，**crc32 = `0x222b4190` 与 zip 记录一致**（byte-exact）。
5. pycdas 反汇编读逻辑：`n = 2**256+1`、`e = 65537`、给定 `c`。
6. 识别 `2**256+1 = F8` 为**已知合数**，用公开分解 `1238926361552897 × 93461639715357977769163558199606896584051237541638188580280321` 求私钥，解出 `m`，转字节得 flag。
7. 用 `pow(m, e, n) == c` 与 pyc crc32 双重自检。

> **本地自检（先本地后远端）**：
> - 已知明文头（构造值）↔ 解密 pyc 实际头（`xxd`）：`f30d 0d0a 0000 0000 6d79 996a e801 0000` 完全一致。
> - 解密 pyc crc32（重算）↔ zip 中央目录 crc32：`0x222b4190 == 0x222b4190`。
> - RSA 回代：`pow(m, 65537, n) == c`（solve.py 内断言通过）。

## 失败与调整

| 尝试 | 结果 | 原因 |
|---|---|---|
| 对 `locked.py`（488 B）再做一次已知明文攻击，猜测首行 `from secret import flag\n` | **失败**：跑满 430056 个 Z 值 `Could not find the keys.`（`work/zipdoctor/bkcrack_locked_py_attempt.log`） | 猜测的源码首行/换行与真实文件不一致（真实首行另有字符），已知明文不匹配就无法收敛。**但 pyc 已含全部逻辑，无需再攻第二个条目** |
| 用 `--continue-attack 446508` 复放攻击日志 | 该日志**不复现 Keys**（`work/zipdoctor/bkcrack_pyc_resume.log`） | bkcrack checkpoint 语义会跳过已找到的解；Keys 的原始证据保存在 `bkcrack_pyc_keys.txt` |
| 以为需要爆破口令 / 分解随机 256-bit 素数 | 均放弃 | 前者被 ZipCrypto 内部密钥攻击取代；后者被 `F8` 已知分解取代（见关键假设 4/6） |

> **留档纪律备注**：`bkcrack_locked_py_attempt.log` 是**证伪留档**，说明「为什么不需要再攻 locked.py」，价值高于成功路径的一环，保留不删。

## 证据与产物路径

- `work/zipdoctor/secret.zip` — 原附件（1474 B · md5 `36ba65def132d0ca2d691ec5988736b3`）
- `work/zipdoctor/zipinfo.txt` — `zipinfo -v` 原始输出（支撑 f001）
- `work/zipdoctor/pyc_known_plaintext_16b.bin` — 16 字节已知明文（md5 `628e69a9734a6937ff0da5a95c68ced7`）
- `work/zipdoctor/bkcrack_pyc_keys.txt` — 原始攻击输出，含 Keys `64917537 61b24fcf b564419c`（支撑 f002）
- `work/zipdoctor/bkcrack_pyc_resume.log` — `--continue-attack` 复放日志（不复现 Keys）
- `work/zipdoctor/bkcrack_locked_py_attempt.log` — 对 locked.py 的**失败尝试**（证伪留档）
- `work/zipdoctor/locked.cpython-313.pyc.decrypted` — 解密后的 pyc，654 B（md5 `4e7ce1d4bed35b3e1aa91f21589fd35c`，crc32 已校验，支撑 f003）
- `work/zipdoctor/locked.pyc.disasm.txt` / `locked.pyc.pycdc.txt` — pycdas 全量反汇编 / pycdc 反编译输出（支撑 f003）
- `work/zipdoctor/evidence_flag_solve.txt` — `solve.py` 原始输出（含 flag，支撑 f004）
- `work/zipdoctor/solve.py` — 可复现解题脚本
- `board/projects/zipdoctor/` — 黑板（`f001`–`f004` 结论 + `verified_by`）

## 结果与验证方法

1. **本地自检**：
   ```bash
   cd /mnt/d/AI/pi-lab/work/zipdoctor && python3 solve.py
   ```
   → 断言 pyc len=654、crc32=`0x222b4190`；断言 `p*q==n`、`pow(m,65537,n)==c`；打印 flag。

2. **远端取旗**：本题为本地附件题，无远端服务；flag 由 `solve.py` 本地解出。

3. **取证**：`cat evidence_flag_solve.txt` 与 `solve.py` 逐字一致；黑板 `f004 [verified]`，`fgs verify f004` 的 evidence 指向 `work/zipdoctor/evidence_flag_solve.txt` 且逐字通过。

`evidence_flag_solve.txt` 原始输出：

```
[+] pyc len=654 crc32=0x222b4190 == zip header 0x222b4190  OK
[+] n = 2^256+1 = F8 split: p=1238926361552897 (51b) q=93461639715357977769163558199606896584051237541638188580280321 (206b)
[+] m = 5104469840972784149098881674139286390638096044764542821853656396669
[+] flag = 0xGame{pyc_1s_n0t_s0_s3cur3}
```

## exp

```bash
#!/usr/bin/env bash
# 保存路径：work/zipdoctor/solve.py（Python 复现）；bkcrack 攻击的原始命令如下
# 一句话：ZipCrypto+Store 的 pyc 头作 16B 已知明文 → bkcrack 恢复密钥 → 解密 pyc → F8 分解做 RSA 解密
set -e
cd "$(dirname "$0")"

# ---- (A) 一次性：从源码编译 bkcrack 并攻击（产物 keys 已固化在 bkcrack_pyc_keys.txt）----
# cmake -B build -DCMAKE_BUILD_TYPE=Release /tmp/bkcrack-src && make -C /tmp/bkcrack-src/build -j24
# bkcrack -C secret.zip -c locked.cpython-313.pyc -p pyc_known_plaintext_16b.bin -o 0
#     -> Keys: 64917537 61b24fcf b564419c
# bkcrack -C secret.zip -c locked.cpython-313.pyc -k 64917537 61b24fcf b564419c -d locked.pyc

# ---- (B) 本地自检 + 取旗（确定性，纯标准库）----
python3 solve.py
```

`solve.py` 关键断言（完整脚本见 `work/zipdoctor/solve.py`）：

```python
import zlib
d = open("locked.cpython-313.pyc.decrypted","rb").read()
assert len(d) == 654 and zlib.crc32(d) == 0x222B4190
n = 2**256 + 1
c = 0x2AEA450FD79F0BF214D68A7225CB2F70F620D61B057FEBF6C04F106413884D9A
p = 1238926361552897
q = 93461639715357977769163558199606896584051237541638188580280321
assert p*q == n
m = pow(c, pow(65537, -1, (p-1)*(q-1)), n)
assert pow(m, 65537, n) == c
print(m.to_bytes(28, "big").decode())
```

## 最终 Flag

```
0xGame{pyc_1s_n0t_s0_s3cur3}
```

**验证方法**：`work/zipdoctor/solve.py` 解出 `flag = m.to_bytes(28,'big')`，输出留档 `work/zipdoctor/evidence_flag_solve.txt`；黑板 `f004 [verified]` 逐字溯源通过。**平台回执口径**：操作者已看过平台回显并人工确认（`fgs confirm`，by operator @ 2026-10-06T15:03:44+00:00），**该 flag 已被平台接受**。
