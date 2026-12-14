# [SUSCTF@2026 280] suslogin — Writeup

## 题目与已知条件

- **题号 / 名称 / 分类 / 难度 / 分值**：280 suslogin / Reverse·Easy / **400**（平台赛题元数据 `game9-challenges.json`：`score_rule.initial=400`、`decay=25`、`minimum=200`，抓取时动态分 `score=200`；题面文件头部逐字写 `200分` —— 三个数字并列保留，不取平均）
- **赛事**：SUSCTF@2026 正赛（平台 `ctf.seusus.com`，`game_id=9`；队伍 Lucifer / team 239）
- **出题人**：bj777（逐字取自题面末行 `> 出题人：bj777`）
- **授权目标 / 附件**：`exp\seusus-ctf\chal\9\280-suslogin\EasyLogin.apk` — **21184 B**，SHA-256 `1d0ddb45ff6af24306df0ea14915e81d56292cc3a579b4597e171b16dd226d27`；解包后仅 4 个 Java 类 + 3 套 ABI 的 native 库：

  | 成员（`exp\seusus-ctf\280-suslogin\unzip\`） | 大小 | SHA-256（前 8 字节） | 作用 |
  |---|---|---|---|
  | `classes.dex` | 4816 | `92b21bd36bc1a936` | `MainActivity` / `AccountCheck` / `CryptoConfig` |
  | `lib\x86_64\libnative-lib.so` | 5832 | `4c33041f0843697f` | **本题主战场**（带 `.symtab`，符号未剥离） |
  | `lib\arm64-v8a\libnative-lib.so` | 6160 | `dd07938e29857d86` | 同逻辑、另一套编译器产物（带 `.symtab`，交叉验证用） |
  | `lib\armeabi-v7a\libnative-lib.so` | 4592 | `7d0b730c12172a60` | 32 位 ELF，**节表/符号已剥离**（按节表解析即越界） |
  | `res\layout\activity_main.xml` | 1528 | `7382b6c6c6cb8cbc` | 两个 EditText + Button + TextView |

- **题面原文**（逐字抄）：

  > # [280] suslogin  (Reverse/Easy) 200分
  >
  > ezlogin
  >
  > \> 提交 flag 请用小写前缀：`susctf{...}`（大小写敏感，只收小写；花括号内内容保持原样）
  >
  > \> 出题人：bj777

- **Flag 格式要求**：**只收小写前缀** `susctf{...}`，花括号内 32 位 md5 十六进制**保持原样**。注意 APK 内部自己拼的是**大写**前缀（`MainActivity.onLogin()` → `tvResult.setText("SUSCTF{" + md5Hex(user + pass) + "}")`）：两种形态只差前缀大小写，花括号内内容一致 —— 同批 281/282 题面是同一条规则（281 的平台机器期望即为大写 `SUSCTF{...}`、提交只收小写 `susctf{...}`），本篇一律按题面以小写提交。
- **提交状态备注（待验证）**：源 WP 头部记「提交用小写前缀；**已到账 200 分**」，而同一产物目录 `exp\seusus-ctf\280-suslogin\evidence.md` 记「**未提交**（主控独占提交通道）」—— 两处冲突，且平台提交回显未保留，因此「已计分」标**待验证**；flag 本身由下述多条互相独立的验证确定。

## 关键事实（初始盘点）

每条都是「命令/请求 → 回显 → 由此确定的事实」；引文按**空白归一化**抄录（原始 `.out`/`.asm` 用制表符与多空格对齐列），字节、指令、地址、数值逐字未改。

- `Select-String -Path exp\seusus-ctf\280-suslogin\jadxout\sources\com\susctf\easylogin\MainActivity.java -Pattern "SUSCTF|md5Hex|nativeCheckPassword"` → `62: this.tvResult.setText("SUSCTF{" + md5Hex(string + string2) + "}")`、`18: public static native boolean nativeCheckPassword(String str);` ⇒ **flag 不是藏起来的常量**，而是 `md5Hex(user + pass)`；整题实质是「求出让 Java 层与 native 层两条校验同时为真的 user 与 pass」。
- `AccountCheck.check()`（`jadxout\...\AccountCheck.java` 第 17–18 行原文）`int i2 = (bytes[i] & 255) ^ 90; if (((byte) (((i2 >>> 5) | (i2 << 3)) & 255)) != bArr[i]) return false;` ⇒ 逐字节 `ROTL8(b ^ 90, 3)` 对齐 `ACCOUNT_CIPHER`（常量 `{73,121,73,-55,113,-31,40,-39,-15,-71,-103,-95}`，`ROT=3`、`XOR_KEY=90`）⇒ 逆运算闭式即 `ROTR8(c, 3) ^ 90`。
- `python verify_flag.py` → `[0] APK opened, lib/x86_64/libnative-lib.so = 5832 bytes` ⇒ APK 内 x86_64 库 5832 B，与工作区落盘副本 `unzip\lib\x86_64\libnative-lib.so`（5832 B，`4c33041f…`）同尺寸。
- 同一条命令 → `[1] TEA_KEY   = b'TEAkey_SusCTF26!'`、`[2] PWD_CIPHER= 5668c86ecbe8c9bc65c2d69514b0dbcc`；`.symtab` 里 `TEA_KEY@vaddr 0x570 size=16`、`PWD_CIPHER@vaddr 0x580 size=16` ⇒ key 是 **16 字节**，密文紧跟其后。
- `python recheck_enc_equivalence.py` → `原始字节 0x570..0x58f : 54 45 41 6b 65 79 5f 53 75 73 43 54 46 32 36 21 56 68 c8 6e cb e8 c9 bc 65 c2 d6 95 14 b0 db cc` ⇒ `"TEAkey_SusCTF26!"` 之后**紧贴** `PWD_CIPHER` 首字节 `56 68`（ASCII `Vh`）；`strings` 会读成 17 字节的 `TEAkey_SusCTF26!Vh` ⇒ **一切以符号 size=16 为准**。
- 同一条命令 → `2*delta 0x3c6ef372 count=4  file 0x7cc -> vaddr 0x47cc, 0x803 -> 0x4803, 0x82b -> 0x482b, 0x863 -> 0x4863` / `delta 0x9e3779b9 count=0` / `32*delta 0xc6ef3720 count=0` ⇒ **机器码里 δ 一次都没出现，只出现 2δ**；四个立即数偏移与反汇编里 `47cb: mov eax,0x3c6ef372`、`4802: add eax,0x3c6ef372`、`482a`、`4862` 的立即数字段**四位全部对齐**（`mov eax,imm32`/`add eax,imm32` 都是 5 字节，立即数落在指令地址 +1）。
- `Select-String disasm\x86_64.asm -Pattern "ebx,0x20|0x3c6ef372"` → `47c6: bb 20 00 00 00 mov ebx,0x20`、`47cb: b8 72 f3 6e 3c mov eax,0x3c6ef372`、`4802: 05 72 f3 6e 3c add eax,0x3c6ef372`、`4825: bb 20 00 00 00 mov ebx,0x20`、`482a: b8 72 f3 6e 3c mov eax,0x3c6ef372`、`4862: 05 72 f3 6e 3c add eax,0x3c6ef372` ⇒ 两段结构相同的循环：**轮数 32**、**sum 初值 2δ**、**每轮 `+= 2δ`** ⇒ 实际用到的 sum 是 `2δ,4δ,…,64δ`，不是教科书的 `δ,2δ,…,32δ`。
- `Select-String disasm\arch_compare.txt -Pattern "movk|0xf372|add w15"` → `004784: 4f6e9e52 mov w15, #0xf372` + `004794: cf8da772 movk w15, #0x3c6e, lsl #16` + `0047cc: ef01160b add w15, w15, w22` ⇒ arm64 用两条指令**拼**出 `0x3c6ef372`，每轮再加同一个值 ⇒ 两套 ABI 的调度一致，判据是立即数而非直觉。
- `python sched2.py` → `x86_64 TEA_KEY=b'TEAkey_SusCTF26!'  PWD_CIPHER=5668c86ecbe8c9bc65c2d69514b0dbcc` / `arm64-v8a TEA_KEY=b'TEAkey_SusCTF26!'  PWD_CIPHER=5668c86ecbe8c9bc65c2d69514b0dbcc`（两 ABI 逐字节相同）；9 个候选调度族里**只有 `2d..64d (even)` 给出全可打印明文** `P@$$w0rd_Tea2026`，且直接打出 `>>> susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}`。
- `python uniqueness_check.py` → `starts 2*d, rounds=32 -> b'P@$$w0rd_Tea2026'` / `total printable: 1 out of 24 schedules` ⇒ 24 种「起始 k·δ × 轮数 30/31/32/33」调度里**唯一**可打印解。
- `python emu_definitive.py "P@$$w0rd_Tea2026"`（Unicorn 跑**真实** `.so` 的 `0x47a5→0x488a` 解密段）→ `[+] reached ptest` / `REAL code output (buf)  : 5668c86ecbe8c9bc65c2d69514b0dbcc` / `match: True` ⇒ 真机 `pxor` 结果为 0 ⇒ `ptest` 置 ZF ⇒ `sete r15b` ⇒ **原生校验函数真的接受该口令**。
- `python recheck_enc_equivalence.py` → `真机对 PWD_CIPHER 的输出（run_emu_definitive.out）: 599732a70b23047124eeccb26557fa07` 等于 `enc(PWD_CIPHER) : 599732a70b23047124eeccb26557fa07`（`一致: True`）⇒ 真机那段循环与「**加密方向** `+=` + 和式 `2δ..64δ`」逐字节等价 —— 这就是「按教科书 δ 去解 `PWD_CIPHER` 永远解不出可打印串」的根因。

## 关键假设（可证伪）

| # | 假设 | 验证方式 | 结论 |
|---|---|---|---|
| 1 | flag 是藏在 APK 里的常量串，`strings`/jadx 直接能捞 | jadx 反编译 `classes.dex`，读 `MainActivity.onLogin()` | ❌ **证伪**：第 62 行是 `tvResult.setText("SUSCTF{" + md5Hex(string + string2) + "}")` ⇒ flag 由两个输入算出，必须先求 `user`/`pass` |
| 2 | username 是 `AccountCheck` 的逐字节逆（`ROTR8(c,3) ^ 90`） | 逆运算输出与长度/可读性核验；`verify_flag.py [3]` 下 `assert` | ✅ **证实**：输出 `b'susctf_admin'`（12 B 全可打印、语义自然，`[3] username (AccountCheck inverse) = b'susctf_admin'`） |
| 3 | 用**教科书 TEA**（`sums = 1δ..32δ`）解 `PWD_CIPHER` 即得口令 | `sched2.py` 的 `1d..32d` 族 + `search_tea_variant.py` / `sweep_tea.py` 广扫 | ❌ **证伪**：解出 `5ff7a89cd22632ab806048b93b3d6b83` / `a4b5911a538ba1881b745c146ee9f2c6`，全不可打印；`sweep space: 53760 configs` → `printable hits: 0` |
| 4 | 机器码的 sum 调度是 **2δ 起步、每轮 `+= 2δ`、32 轮**（即 `2δ..64δ`） | ① 在 `.so` 里扫 LE 立即数并核偏移；② 与反汇编指令逐条对齐；③ arm64 对照 | ✅ **证实**：`0x3c6ef372` 出现 4 次、偏移正是 `47cb/4802/482a/4862` 的立即数字段；δ、32δ 出现 **0** 次；arm64 用 `mov/movk` 拼同一个值 |
| 5 | 口令应满足 `TEA_enc(P, 2δ..64δ) == PWD_CIPHER`（解 encrypt 方向，而不是对密文做同调度的减法解密） | ① 24 种调度族唯一性检验；② 真机 Unicorn 用它回吐 `PWD_CIPHER`；③ 反向对照复算 | ✅ **证实**：`total printable: 1 out of 24 schedules` 命中 `P@$$w0rd_Tea2026`；真机 `match: True`；`enc(PW) == PWD_CIPHER` 逐字节相等 |
| 6 | Unicorn 第一版「跑通且 `buf == PWD_CIPHER`」可以作为「真机接受该口令」的证据 | 看循环计数、缓冲区是否被写过、指令数 | ❌ **证伪（假阳性）**：`loop iterations: first half 0x4807 = 0  second half 0x4862 = 0`、`total instructions: 137`（`run_emu_counts.out`）/ `336`（`run_emu_true.out`）、`buf` 一字未改（等于输入）⇒ 比较天然成立，判据无效（详见「失败与调整」第 2 条） |
| 7 | 直接用 z3 位向量解「16 字节全可打印口令」可行 | `z3_solve.py`（`solver.set("timeout", 300000)`）三种编码 | ❌ **证伪**：`[A] unknown` / `[B] unknown` / `[C] unknown` ⇒ 32 轮 TEA × 2 块的位向量约束在 300 s 量级上不可解 |

## 实际步骤与命令

> 引文口径：本节与「失败与调整」里引用的反汇编/回显按**空白归一化**抄录（原始 `.asm` / `.out` 文件用制表符与多空格对齐指令列与数值列），**字节、指令、地址、数值一律逐字未改**；逐字比对时先把两侧空白折叠再比。

### 1. Java 层定性：flag 怎么来的

```powershell
Select-String -Path exp\seusus-ctf\280-suslogin\jadxout\sources\com\susctf\easylogin\MainActivity.java `
  -Pattern "SUSCTF|md5Hex|nativeCheckPassword"
```

观察：回显 4 条关键行 —— `18: public static native boolean nativeCheckPassword(String str);`、`39: private static String md5Hex(String str) {`、`57: boolean zNativeCheckPassword = nativeCheckPassword(string2);`、`62: this.tvResult.setText("SUSCTF{" + md5Hex(string + string2) + "}");` ⇒ 只有 `AccountCheck.check(user)` 与 `nativeCheckPassword(pass)` 同时为真才会拼 flag；`md5Hex` 是 `String.format("%02x")` 的小写十六进制 ⇒ 提交串 = `susctf{md5}`，与 APK 内的大写拼接**只差前缀大小写**。

### 2. 符号定位与 `.rodata` 原始字节

```bash
D:\AI\dsh\ctf-venv\Scripts\python.exe exp\seusus-ctf\280-suslogin\recheck_enc_equivalence.py
```

观察：`[A]` 段逐字给出 `lib/x86_64/libnative-lib.so = 5832 bytes`、`TEA_KEY @vaddr 0x570 size=16 = b'TEAkey_SusCTF26!'`、`PWD_CIPHER @vaddr 0x580 size=16 = 5668c86ecbe8c9bc65c2d69514b0dbcc`，以及 `0x570..0x58f` 的 32 字节 hexdump ⇒ 两个符号各占 16 B、**严格相邻**；密文首字节 `56 68` 会被 `strings` 粘到 key 上，key 长度必须以符号 size 为准。

### 3. 立即数判定（本题唯一的开关）

```powershell
Select-String -Path exp\seusus-ctf\280-suslogin\disasm\x86_64.asm -Pattern "ebx,0x20|0x3c6ef372" | ForEach-Object { $_.Line.Trim() }
Select-String -Path exp\seusus-ctf\280-suslogin\disasm\arch_compare.txt -Pattern "movk|0xf372|add w15" | ForEach-Object { $_.Line.Trim() }
```

观察：x86_64 打出 `47c6: bb 20 00 00 00 mov ebx,0x20`（32 轮计数）、`47cb: b8 72 f3 6e 3c mov eax,0x3c6ef372`、`4802: 05 72 f3 6e 3c add eax,0x3c6ef372`，以及第二块同构的 `4825/482a/4862`；arm64 打出 `004784: 4f6e9e52 mov w15, #0xf372` + `004794: cf8da772 movk w15, #0x3c6e, lsl #16` + `0047cc: ef01160b add w15, w15, w22` ⇒ 两个 ABI 都在用 `2δ = 0x3c6ef372` 起算、每轮自加一次、共 32 轮。同时 `recheck_enc_equivalence.py` 的 `[B]` 段证明教科书 δ 与 32δ 在文件里**出现 0 次** —— 出题人写的不是教科书 TEA。

### 4. 把搜索压到「调度族」里（而非自由穷举）

```bash
D:\AI\dsh\ctf-venv\Scripts\python.exe exp\seusus-ctf\280-suslogin\sched2.py
```

观察：先逐 ABI 打出 `TEA_KEY`/`PWD_CIPHER`（两套 64 位产物**完全相同**），再对 9 个候选和式逐族做「解密→重加密」往返校验并打印明文：`1d..32d roundtrip=True pw=5ff7a89cd22632ab806048b93b3d6b83`、`2d..64d (even) roundtrip=True pw=50402424773072645f54656132303236 b'P@$$w0rd_Tea2026' PRINTABLE` 并紧跟 `>>> susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}` ⇒ 只有 `2δ..64δ` 这一族给出可打印明文。

### 5. 口令唯一性

```bash
D:\AI\dsh\ctf-venv\Scripts\python.exe exp\seusus-ctf\280-suslogin\uniqueness_check.py
```

观察：`printable plaintexts across step-2d schedules (start_mult, rounds, pw):` 下只有一行 `starts 2*d, rounds=32 -> b'P@$$w0rd_Tea2026'`，收尾 `total printable: 1 out of 24 schedules`、`recovered password present: True`、`verification: md5('susctf_admin' + b'P@$$w0rd_Tea2026') = 85a1fa0c58991d4d1f4ed3c8941d4fbe` ⇒ 24 选 1，且命中值语义自然（`P@$$w0rd` + `Tea` + `2026`），排除「随机撞出可打印」。

### 6. 真机模拟：让真实 `.so` 自己接受这个口令

```bash
D:\AI\dsh\ctf-venv\Scripts\python.exe exp\seusus-ctf\280-suslogin\emu_definitive.py "P@$$w0rd_Tea2026"
```

观察：`candidate input: b'P@$$w0rd_Tea2026'` → `[+] reached ptest` → `REAL code output (buf)  : 5668c86ecbe8c9bc65c2d69514b0dbcc` → `PWD_CIPHER              : 5668c86ecbe8c9bc65c2d69514b0dbcc` → `match: True` ⇒ 真机把该口令变换成了内嵌密文，逐字节相等 ⇒ 校验返回 true（这是反证不了的一条）。

### 7. 端到端复算（验收）

```bash
D:\AI\dsh\ctf-venv\Scripts\python.exe exp\seusus-ctf\280-suslogin\verify_flag.py
```

观察：自 APK 起算逐条断言——`[0]` 5832 B、`[1]` key、`[2]` 密文、`[3]` `b'susctf_admin'`、`[4]` `b'P@$$w0rd_Tea2026'  (len=16, all printable=True)`、`[5] TEA_enc(password) == PWD_CIPHER`（`ROUND TRIP EXACT`）、`[6] flag = susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}`，末尾 `ALL ASSERTIONS PASSED`，退出码 `0`。

### 8. 反向对照（把模型与真机对齐）

```bash
D:\AI\dsh\ctf-venv\Scripts\python.exe exp\seusus-ctf\280-suslogin\recheck_enc_equivalence.py
```

观察：`[C]` 段显示真机对 `PWD_CIPHER` 的输出 `599732a70b23047124eeccb26557fa07` 与我们 `enc` 模型对同一输入的输出**逐字节相同**（`一致: True`），`enc(b'P@$$w0rd_Tea2026')` = `5668c86ecbe8c9bc65c2d69514b0dbcc` = `PWD_CIPHER`（`一致: True`），末尾 `ALL RECHECK ASSERTIONS PASSED` ⇒ 真机与「加密方向 + `2δ..64δ`」等价；`emu_definitive.py` 里那行 `MODEL == REAL: False` 只说明**脚本内那套 `-=` 模型**与真机不同向，不构成对口令结论的反例。

## 证据与产物路径

全部用 `Get-Item`＋`Get-FileHash`（等价 `Test-Path`）逐个核过存在，大小为字节；路径相对工作区根 `D:\AI\deepseek harness\dsh666\`：

- `exp\seusus-ctf\chal\9\280-suslogin\EasyLogin.apk` — 题目附件（21184 B，sha256 `1d0ddb45ff6af24306df0ea14915e81d56292cc3a579b4597e171b16dd226d27`）
- `exp\seusus-ctf\chal\9\280-suslogin\题面.md` — 题面原文（191 B，`f6439a9c0376e55b11dc45b0e12176de7d60a6d7b7019f207ceb0674c242261a`；头部逐字 `200分`）
- `exp\seusus-ctf\game9-challenges.json` — 平台赛题元数据（7207 B，`8806303524e3b10a…`；280 条目 = `Reverse/Easy`、`initial 400`、`decay 25`、`minimum 200`、`score 200`）
- `exp\seusus-ctf\280-suslogin\unzip\lib\x86_64\libnative-lib.so` — **本题主战场**（5832 B，`4c33041f0843697f82f6dc7ef48cfa54c3a8f70798a6892bd9e8f84b30393d4e`；`.text vaddr 0x46d0 / fileoff 0x6d0`）
- `exp\seusus-ctf\280-suslogin\unzip\lib\arm64-v8a\libnative-lib.so` — 交叉验证用（6160 B，`dd07938e29857d862feb78f8c9f3edcfd906c9d0df21820838faf886e2d70738`）
- `exp\seusus-ctf\280-suslogin\unzip\lib\armeabi-v7a\libnative-lib.so` — 32 位、节表已剥离（4592 B，`7d0b730c12172a60cba117a93fe6a4170544096a41c545fb635e62029f0bb3ef`）
- `exp\seusus-ctf\280-suslogin\unzip\classes.dex` — Java 侧（4816 B，`92b21bd36bc1a9361a0d6fc2bd90908cfb2ea1cfc3a0574a66aa34db64f0eb02`）
- `exp\seusus-ctf\280-suslogin\jadxout\sources\com\susctf\easylogin\MainActivity.java` — 反编译产物，flag 拼接处第 62 行（2339 B，`9819de65f3e850d9ea01f1215bf5c974535cd6afffd60211d1cb72b051aecb56`）
- `exp\seusus-ctf\280-suslogin\jadxout\sources\com\susctf\easylogin\AccountCheck.java` — 逐字节校验（684 B，`3268360c949a2fd8297ee168795fa8db12cfde17b743f3f802e091cc240cdf9b`）／`CryptoConfig.java` — 常量（293 B，`f35149620e48485ac2c7494c4b4df7e48f4517f86c24dc587b28d79ec8f9bde5`）
- `exp\seusus-ctf\280-suslogin\verify_flag.py` — **端到端验收脚本**（3689 B，`3b2e9d4d6dceca8598b616b9b7c925608f7434fa29b13f0b988d0568e63f39a4`）
- `exp\seusus-ctf\280-suslogin\evidence_verify.txt` — 验收回显（UTF-8+BOM，596 B，`4a788df66bdb23b11a4d3b3bed192fe0561848a19e2d0ee7081a6b37c12cc6f7`）／`run_verify_flag.out` — 同一次控制台回显（UTF-16LE，1188 B，`f3df17845f9c965c1ae2d17d5296e4e28f1e5c0097643ec7d8d150e1470dd159`）
- `exp\seusus-ctf\280-suslogin\emu_definitive.py` — **真机模拟脚本**（Unicorn 跑真实 `.so`）（3212 B，`e007843a8222296fdaf5e258c0cf1245708bd7abd0ee88bb3ea9d667712ec2d1`）
- `exp\seusus-ctf\280-suslogin\evidence_emu_accept.txt` — 真机接受该口令的回显（275 B，`e5720fcff040f9b02f93759248cf882d69a33f1c11775c2ade80c5057e7dcc0e`）／`run_emu_definitive.out` — 同脚本**无参数**那次（candidate = 密文本身）的回显（472 B，`a8f0e6047ca8637b12121038802b6686e14b94953b85a6244a6b43cdf408fd1f`）
- `exp\seusus-ctf\280-suslogin\recheck_enc_equivalence.py` — **本次 WP 重写新增的反向对照复算脚本**（5349 B，`1e5df777d7b77c9882e1c30f576011b2f2f54465eca4bfbb93587689647d13ab`）
- `exp\seusus-ctf\280-suslogin\run_recheck_enc_equivalence.out` — 上述脚本回显（UTF-8+BOM，1195 B，`6f8b2dfaf558f5f81dd09f5c7af384b329c0b5d86aea4e68633af85015a6088d`）
- `exp\seusus-ctf\280-suslogin\uniqueness_check.py` — 24 族唯一性检验（1675 B，`f85a85e7e0bf9d53b4572e6953e0e6256daed34b19a36ecbb3296c6932ce5e61`）／`run_uniqueness.out`（586 B，`60d0dd5367f70dd1fa0f812b93cc96df7c51004e5fd6e70ca51bbc71c617427e`）／`evidence_uniqueness.txt`（295 B，`c79129ff8e432527b0b35274ab0f72bb48e340fb1bbb9c420b7bf593a30440e4`）
- `exp\seusus-ctf\280-suslogin\sched2.py` — 调度族枚举 + 双 ABI 对照（3569 B，`60608b72b6abadc73b392c779c2328279f7810fbdf7b74666d7cc5d2bf0a8b41`）／`run_sched2.out`（2022 B，`4dc1ef1abaa5cca1e26aa74b3370f22d22840ca5710fc5f068944e6bb4576ae6`）
- `exp\seusus-ctf\280-suslogin\disasm\x86_64.asm` — x86_64 反汇编（10148 B，`76997ce01397565cf2d4c232c380fddd6daca3c96dbc5df029d87ac7881a16e2`；立即数四条见上）／`disasm\recheck.txt`（6901 B，`57d1becba2f562b0a6d629033f912bf2ad40078d2143f0a6e20561ca8f350333`）／`disasm\arch_compare.txt`（11896 B，`60ef851e7c488126fb6c3363abdce32e598ddaab78fcffb694214a5202d11b12`）／`disasm\arm64_jni.txt`（6772 B，`7c45d87d8407910675a46aa0fccdfbf0cb472a2dbb89dde76b7a5f8864d53947`）
- `exp\seusus-ctf\280-suslogin\run_emu_native.out`（602 B，`2b8f7703a0b7ee9ddb40c827e1bd32a9a36dc8ce36bf84cf4a2cf6915d96a892`）、`run_emu_counts.out`（582 B，`dd9576fcb1a14a6b5ee91e2e94c2743e6eb7aba65e68420e56f4005ed12218d0`）、`run_emu_true.out`（1304 B，`7bc3181aa084037ca396834895dbc453176630da6128889fb00dfb1ca76f3421`） — 三份**假阳性/失败轨迹**的原始回显
- `exp\seusus-ctf\280-suslogin\run_z3_solve.out`（80 B，`bf81b35e9bf627e2ebefb503202f8be47208c75986824eb1cb0018ecadb7e782`；`[A]/[B]/[C] unknown`）、`run_sweep_tea.out`（526 B，`d9ef85c4489fdf9146f6732b88d1f779e56d5863a9dd4654546831f64a1bc1fb`；`sweep space: 53760 configs` → `printable hits: 0`）、`run_solve_flag.out`（632 B，`3b1c4f8f5a8f4556b80cdfb29b9ab4ae49d154b9963af39835f4a999eeb986`；教科书 TEA 出的**错误**候选）、`run_search_variant.out`（2722 B，`f0fa4eb0b2d51c17dff31006d911df2a8de3b00f6a226955e79db261399cb100`）
- `exp\seusus-ctf\280-suslogin\solved.txt` — 正确结论落盘（215 B，`fa0c960a88566c382ad7b95d1796eedcbce05d7aafd8a95ef05c0526459d421e`；`flag = susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}`）
- `exp\seusus-ctf\280-suslogin\solved_flag.txt` — ⚠ **早期错误候选**落盘（42 B，`0789940fe970f64e5398fe089fd6287eed36a43aad2af0fadc77d5fe12617f15`；内容是教科书 TEA 那次的 `susctf{26b0066f695afc3bf114cb94f5bb1318}` + CRLF，**不是**最终 flag，仅作死路证据）
- `exp\seusus-ctf\280-suslogin\evidence.md`（4664 B，`be14b04cb5cc58bda77772e580fb7b86615d64676c376ca623101e89dbe0b6e8`）／`README.md`（1556 B，`c7149348161489fd780d4c69826704b5484d548e78a5591d408109a75fd2bf00`） — 原题证据索引与产物说明
- 台账：`flag-ledger.md`（13859 B，`56ccc40278fc6dceff00bacd1da4b91694724aee6adf438a00d594e61ba48b59`，第 17 行为 280 条目）
- **源记录未保留（不列为证据）**：`emu_true.py` / `emu_native.py` / `schedules.py` / `key_hypotheses.py` 等中间脚本本体（只剩其控制台回显 `run_emu_true*.out`、`run_schedules.out`、`run_key_hypotheses.out`）；`brute2.c` 的编译运行回显（C 源码在，输出未落盘，见「失败与调整」第 4 条）；台账 `flag-ledger.md` 里引用的 `run_verify_emu_pw.out` **在工作区实际不存在**（`Test-Path` = False），同一段回显的权威文件是 `evidence_emu_accept.txt`。

## 有效路线

一句话链路：`jadx 读 MainActivity` 确定 flag = `md5Hex(user+pass)` → `AccountCheck` 逆 ROTR3^90 得 `susctf_admin` → `.symtab` 取 16 B `TEA_KEY` 与 `PWD_CIPHER` → **立即数 `0x3c6ef372 == 2δ`** 认出非教科书 TEA（2δ 起步、每轮 +2δ、32 轮 = `2δ..64δ`）→ 把搜索约束到有限调度族、解 `TEA_enc(P, 2δ..64δ) == PWD_CIPHER` 得 `P@$$w0rd_Tea2026` → Unicorn 跑真实 `.so` 确认被接受 → 端到端 `md5` 得旗。

## 失败与调整

- **按教科书 TEA（`1δ..32δ`）解 `PWD_CIPHER`**：得到不可打印串 `5ff7a89cd22632ab806048b93b3d6b83` / `a4b5911a538ba1881b745c146ee9f2c6`，并据此算出**错误**候选 `SUSCTF{26b0066f695afc3bf114cb94f5bb1318}`（`run_solve_flag.out`，还落盘成 `solved_flag.txt`）；`sweep_tea.py` 广扫 53760 组配置仍是 `printable hits: 0` ⇒ 调整：不再自由穷举，改为把搜索压到「出题人可能写出来的有限调度族」（起始 `k·δ`、步长 `j·δ`、轮数 ∈ {30,31,32,33}、方向）——`sched2.py` 9 族 + `uniqueness_check.py` 24 族，唯 `2δ..64δ` 给出可打印明文。
- **Unicorn 第一版按文件偏移把整个 ELF 铺到 `vaddr 0` 就跑**：`[!] emulation stopped: Invalid memory read (UC_ERR_READ_UNMAPPED)`、`instruction trace length: 1`、缓冲区还是全 0（`run_emu_native.out`）—— 因为 `.text` 的 **fileoff 0x6d0 ≠ vaddr 0x46d0**，代码根本没被正确加载；改成按 section 表映射后**表面跑通了**，却是**假阳性**：`total instructions: 336`、`loop iterations: first half 0x4807 = 0  second half 0x4862 = 0`、`buf compared vs PWD_CIPHER: 5668c86ecbe8c9bc65c2d69514b0dbcc` 与 `PWD_CIPHER               : 5668c86ecbe8c9bc65c2d69514b0dbcc` 全等 ⇒ `EQUAL: True`，并顺势吐出假旗 `susctf{4f9197675add2df58de42a8d3c17041e}`（`run_emu_true.out`；`run_emu_counts.out` 里各循环头计数 `0x4807: 0`、`0x488a: 0` 同证）⇒ 调整：① 解析 section header，把**每个 section 写到它自己的 `addr`**；② 跑之前加锚点断言 `vaddr 0x4740 == 0x55`（`push rbp`）；③ **体检输出：输出恰好等于输入、缓冲区一字未改、循环体 0 次、没有反向跳转 ⇒ 先怀疑映射而不是庆祝**；④ 只想验纯算法时直接跳到 JNI 调用之后（`0x47a5`），手工摆好 `[rsp]` 缓冲与 `rbx/rdx`，比搭一整套 JNI stub 省得多。
- **`emu_definitive.py` 打出 `MODEL == REAL: False`**：真机对输入 `PWD_CIPHER` 的输出是 `599732a70b23047124eeccb26557fa07`，而脚本内那套「`-=` + `K[0],K[1]` 配 `v0`」的模型给出 `37eb75085b298e8338c5756831a2ce08`（`run_emu_definitive.out`）⇒ 调整：做**反向对照**——按「`+=` 方向 + `K[0],K[1]` 配 `v1`」的 `enc` 模型复算同一输入，得到与真机**逐字节相同**的 `599732a7…`（本次重写新增 `recheck_enc_equivalence.py`，`一致: True`）⇒ 真机那段循环与 `enc` 同向，`MODEL == REAL: False` 是脚本内模型选错，不是口令结论的反例；只有当 `candidate = b'P@$$w0rd_Tea2026'` 时 `match: True` 才是指标。
- **对「最后一轮 sum」做 32 位暴力 + 可打印过滤**：刚开跑前几百个候选就凑出一堆「全可打印」的 16 字节垃圾（`HIT inc=delta s1=00a2f8ef pw=-Uk'5wsl]vT~f".l` 等；C 程序 `brute2.c`，**原始回显未落盘**）⇒ 调整：算一下量级就明白——两个 8 字节块合起来只有 128 bit 约束，而「全可打印」的 16 字节有 `95^16 ≈ 4.4×10^31` 种，**过滤器在 16 字节尺度上没有筛选力**；改为在有限调度族里做加解密往返验证（唯一性 + 语义自然），而不是放开 sum 自由穷举。
- **z3 直接解 16 字节可打印口令**：`z3_solve.py`（`solver.set("timeout", 300000)`）三种建模方式全部 `unknown`（`run_z3_solve.out`）⇒ 调整：32 轮 TEA × 2 块的位向量 + 非线性移位在 300 s 量级不可解，别在这烧时间，回到调度枚举 + 真机模拟的路线。
- **`objdump -d` 反汇编 arm64 `.so` 直接失败**：只报 `can't disassemble for architecture UNKNOWN`（MinGW 版 objdump 2.47）⇒ 调整：改用 `ctf-venv` 的 capstone（`CS_ARCH_AARCH64` + `CS_MODE_ARM`），自己解析 ELF section 再 `md.disasm`（`disasm_arm64.py` → `disasm\arm64_jni.txt`）。
- **对「全部三个 ABI」跑符号解析**：x86_64 与 arm64-v8a 都有 `.symtab`，但 32 位 `armeabi-v7a` 的**节表本身被剥离**（`e_shoff` 指向文件外，按节表解析直接越界读）⇒ 上一版脚本在 `.symtab` 上抛 `StopIteration`（`run_schedules.out` 的 `schedules.py` traceback）⇒ 调整：只对两个带符号的 64 位产物做交叉验证（`sched2.py`），32 位那份只当「同逻辑的另一套 codegen」看，不参与提取。
- **同一路上的两个环境坑**：MinGW `gcc` 报 `cannot find crt2.o` —— 其真实安装路径含非 ASCII 用户名（`C:\Users\幺零零\…`），sysroot 解析失败 ⇒ 把 `mingw64` 整目录复制到纯 ASCII 路径 `D:\AI\dsh\aigongju\mingw64` 后编译正常；另有中间脚本 `key_hypotheses.py` 报 `SyntaxError: Non-UTF-8 code starting with '\xe2'`（含中文注释却未声明编码，脚本本体未保留）⇒ 后续脚本统一以 UTF-8 落盘/声明编码。

## 结果及验证方法

- **结果**：`susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}`（**40** 字符；花括号内 32 位 md5 = `md5('susctf_admin' + 'P@$$w0rd_Tea2026')`）
- **验证 ①（真实原生代码执行，最强）**：Unicorn 跑**真实** `libnative-lib.so` 的 `nativeCheckPassword` 解密段（`0x47a5 → 0x488a`），喂入解出的口令 → `REAL code output (buf)  : 5668c86ecbe8c9bc65c2d69514b0dbcc` 与 `PWD_CIPHER` 逐字节相等，`match: True` ⇒ `pxor` 结果为 0 ⇒ `ptest` 置 ZF ⇒ `sete r15b` ⇒ 校验函数返回 true。本次重跑 `emu_definitive.py "P@$$w0rd_Tea2026"` **逐字复现**该回显（`evidence_emu_accept.txt`）。
- **验证 ②（端到端独立复算）**：`verify_flag.py` 从 APK 起算，7 条 `assert`（库尺寸 / key / 密文 / username / password / 加解密往返 / flag）全过，打印 `ALL ASSERTIONS PASSED`，退出码 `0`；本次重跑结果与 `evidence_verify.txt` 逐字一致。
- **验证 ③（口令唯一性）**：24 种「步长 2δ」调度里只有 `starts 2*d, rounds=32` 给出全可打印明文（`total printable: 1 out of 24 schedules`），且命中值 `P@$$w0rd_Tea2026` 语义自洽 ⇒ 排除「可打印只是碰巧」。
- **验证 ④（反向对照：模型 ↔ 真机）**：真机对 `PWD_CIPHER` 的变换输出 = `599732a70b23047124eeccb26557fa07`，与我们 `enc(sums = 2δ..64δ, 方向 +=)` 模型对**同一输入**的输出逐字节相同；同一模型 `enc('P@$$w0rd_Tea2026') = 5668c86ecbe8c9bc65c2d69514b0dbcc` = `PWD_CIPHER`（`recheck_enc_equivalence.py`，`ALL RECHECK ASSERTIONS PASSED`）⇒ 两条路径（真机执行 / 纯数论复算）互相印证，且解释了「教科书 δ 解不出可打印串」。
- **验证 ⑤（双 ABI 交叉）**：`x86_64` 与 `arm64-v8a` 是两套编译器产物，但 `TEA_KEY` / `PWD_CIPHER` **逐字节相同**，且两边都是 32 轮、增量 `0x3c6ef372 = 2δ`（x86 `add eax,0x3c6ef372`；arm64 `mov`+`movk` 拼出后 `add w15,w15,w22`）⇒ 解读不是某一套 codegen 的偶然。
- **验证 ⑥（字节级核验）**：① flag **40 字节**，hex `7375736374667b38356131666130633538393931643464316634656433633839343164346662657d`（首 7 B `7375736374667b` = `susctf{`，末 B `7d` = `}`）；② `libnative-lib.so` 文件大小 **5832 B**，与 `verify_flag.py` 打印的 `5832 bytes` 逐字一致；③ `.rodata` `0x570..0x58f` 的 32 字节十六进制与符号表 `size=16 / 16` 严格对齐（`…46 32 36 21 | 56 68 c8 6e …`，key 与密文的分界就在 `21` 与 `56` 之间）；④ `2δ` 立即数 4 次出现的文件偏移（`0x7cc/0x803/0x82b/0x863`）与反汇编指令地址 +1（`47cb/4802/482a/4862`）**四位全部对齐**，而教科书 δ/32δ 出现 **0** 次。
- **提交口径**：按题面以小写前缀提交（花括号内 32 位十六进制原样），即 `susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}`；APK 内部显示形态是大写 `SUSCTF{85a1fa0c58991d4d1f4ed3c8941d4fbe}`（题面未给本题机器侧期望，平台无回显 ⇒ 该形态**待验证**，提交以题面小写为准）。
- **台账口径**：源记录里「已到账 200 分」（源 WP 头部）与「未提交」（`evidence.md`）冲突，平台回显未保留 ⇒ **待验证**，不影响上述 ①–⑥ 对 flag 本身的判定。

## exp

主脚本 `exp\seusus-ctf\280-suslogin\verify_flag.py`（自 APK 起算、逐条 `assert`、退出码 0 即验收通过），逐字如下（仅新增 `保存路径` 注释行）：

```python
#!/usr/bin/env python3
# 保存路径: exp/seusus-ctf/280-suslogin/verify_flag.py
"""FINAL VERIFICATION for SUSCTF 2026 #280 'suslogin'.
Re-derives everything from the APK on disk and asserts each step. Exit 0 == verified.
"""
import struct, hashlib, zipfile, io, sys

APK = r"D:\AI\deepseek harness\dsh666\exp\seusus-ctf\chal\9\280-suslogin\EasyLogin.apk"
M = 0xFFFFFFFF
DELTA = 0x9E3779B9

z = zipfile.ZipFile(APK)
so = z.read("lib/x86_64/libnative-lib.so")
print("[0] APK opened, lib/x86_64/libnative-lib.so = %d bytes" % len(so))

# --- locate TEA_KEY / PWD_CIPHER via .symtab ---
e_shoff, = struct.unpack_from("<Q", so, 0x28)
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", so, 0x3A)
secs = []
for i in range(e_shnum):
    o = e_shoff + i * e_shentsize
    nm, typ, flags, addr, off, size = struct.unpack_from("<IIQQQQ", so, o)[:6]
    secs.append(dict(nm=nm, addr=addr, off=off, size=size))
ss = secs[e_shstrndx]
for s in secs:
    end = so.index(b"\x00", ss["off"] + s["nm"])
    s["name"] = so[ss["off"] + s["nm"]:end].decode()
sy = next(s for s in secs if s["name"] == ".symtab")
st = next(s for s in secs if s["name"] == ".strtab")
syms = {}
for i in range(sy["size"] // 24):
    o = sy["off"] + i * 24
    nm, info, other, shndx, val, size = struct.unpack_from("<IBBHQQ", so, o)
    end = so.index(b"\x00", st["off"] + nm)
    syms[so[st["off"] + nm:end].decode()] = (val, size)

TEA_KEY = so[syms["TEA_KEY"][0]:syms["TEA_KEY"][0] + 16]
PWD_CIPHER = so[syms["PWD_CIPHER"][0]:syms["PWD_CIPHER"][0] + 16]
print("[1] TEA_KEY   = %r" % TEA_KEY)
print("[2] PWD_CIPHER= %s" % PWD_CIPHER.hex())
assert TEA_KEY == b"TEAkey_SusCTF26!"
assert PWD_CIPHER == bytes.fromhex("5668c86ecbe8c9bc65c2d69514b0dbcc")

# --- account ---
ACCOUNT_CIPHER = [73, 121, 73, -55, 113, -31, 40, -39, -15, -71, -103, -95]
rotr8 = lambda v, n: ((v >> n) | (v << (8 - n))) & 0xFF
username = bytes((rotr8(c & 0xFF, 3) ^ 90) for c in ACCOUNT_CIPHER)
print("[3] username (AccountCheck inverse) = %r" % username)
assert username == b"susctf_admin"

# --- password: the schedule the native decrypt actually uses is 2d,4d,...,64d ---
K = list(struct.unpack("<4I", TEA_KEY))
SUMS = [(2 * i * DELTA) & M for i in range(1, 33)]


def enc(v0, v1, k, sums):
    for s in sums:
        v0 = (v0 + ((((v1 << 4) + k[0]) & M) ^ ((v1 + s) & M) ^ ((v1 >> 5) + k[1]) & M)) & M
        v1 = (v1 + ((((v0 << 4) + k[2]) & M) ^ ((v0 + s) & M) ^ ((v0 >> 5) + k[3]) & M)) & M
    return v0, v1


def dec_of_enc(v0, v1, k, sums):
    for s in reversed(sums):
        v1 = (v1 - ((((v0 << 4) + k[2]) & M) ^ ((v0 + s) & M) ^ ((v0 >> 5) + k[3]) & M)) & M
        v0 = (v0 - ((((v1 << 4) + k[0]) & M) ^ ((v1 + s) & M) ^ ((v1 >> 5) + k[1]) & M)) & M
    return v0, v1


password = b"".join(
    struct.pack("<2I", *dec_of_enc(*struct.unpack_from("<2I", PWD_CIPHER, o), K, SUMS))
    for o in (0, 8))
print("[4] password = %r  (len=%d, all printable=%s)" %
      (password, len(password), all(32 <= c < 127 for c in password)))
assert password == b"P@$$w0rd_Tea2026"

# --- round trip through the encrypt direction must reproduce the stored cipher ---
recomputed = b"".join(
    struct.pack("<2I", *enc(*struct.unpack_from("<2I", password, o), K, SUMS))
    for o in (0, 8))
print("[5] TEA_enc(password) = %s" % recomputed.hex())
print("    PWD_CIPHER        = %s" % PWD_CIPHER.hex())
assert recomputed == PWD_CIPHER, "round trip failed"
print("    ROUND TRIP EXACT -> nativeCheckPassword(password) returns TRUE")

# --- flag ---
digest = hashlib.md5(username + password).hexdigest()
FLAG = "susctf{%s}" % digest
print("[6] flag = %s" % FLAG)
print("    upper-prefix form: SUSCTF{%s}" % digest)
assert FLAG == "susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}"
print("\nALL ASSERTIONS PASSED")
```

运行输出（`evidence_verify.txt` 逐字；`run_verify_flag.out` 为同一次的控制台副本）：

```text
[0] APK opened, lib/x86_64/libnative-lib.so = 5832 bytes
[1] TEA_KEY   = b'TEAkey_SusCTF26!'
[2] PWD_CIPHER= 5668c86ecbe8c9bc65c2d69514b0dbcc
[3] username (AccountCheck inverse) = b'susctf_admin'
[4] password = b'P@$$w0rd_Tea2026'  (len=16, all printable=True)
[5] TEA_enc(password) = 5668c86ecbe8c9bc65c2d69514b0dbcc
    PWD_CIPHER        = 5668c86ecbe8c9bc65c2d69514b0dbcc
    ROUND TRIP EXACT -> nativeCheckPassword(password) returns TRUE
[6] flag = susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}
    upper-prefix form: SUSCTF{85a1fa0c58991d4d1f4ed3c8941d4fbe}

ALL ASSERTIONS PASSED
```

最强证据脚本 `exp\seusus-ctf\280-suslogin\emu_definitive.py`（直接跳进 `0x47a5`，只验纯算法；跑真实 `.so`），逐字如下（仅新增 `保存路径` 注释行）：

```python
# 保存路径: exp/seusus-ctf/280-suslogin/emu_definitive.py
"""DEFINITIVE test of my reading of the loop.
Jump straight into the TEA section at 0x47a5 (after both JNI calls), seed [rsp] with
PWD_CIPHER as the candidate input, run to the ptest, and read what the REAL code
produced. Compare with my Python reconstruction. If they agree, the model is right.
"""
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_MEM_UNMAPPED
from unicorn.x86_const import *
import struct, sys

SO = r"D:\AI\deepseek harness\dsh666\exp\seusus-ctf\280-suslogin\unzip\lib\x86_64\libnative-lib.so"
data = open(SO, "rb").read()

# --- ELF sections ---
e_shoff, = struct.unpack_from("<Q", data, 0x28)
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
secs = []
for i in range(e_shnum):
    o = e_shoff + i * e_shentsize
    nm, typ, flags, addr, off, size = struct.unpack_from("<IIQQQQ", data, o)[:6]
    secs.append(dict(nm=nm, addr=addr, off=off, size=size))
ss = secs[e_shstrndx]
for s in secs:
    end = data.index(b"\x00", ss["off"] + s["nm"])
    s["name"] = data[ss["off"] + s["nm"]:end].decode()

CIPHER = data[0x580:0x590]
KEY_ADDR, STACK, GOTBUF = 0x402000, 0x500000, 0x403000
rsp = STACK + 0x3000

uc = Uc(UC_ARCH_X86, UC_MODE_64)
uc.mem_map(0, 0x10000)
for s in secs:
    if s["size"] and s["addr"] and s["name"] != ".bss":
        uc.mem_write(s["addr"], data[s["off"]:s["off"] + s["size"]])
uc.mem_map(KEY_ADDR, 0x1000)
uc.mem_map(GOTBUF, 0x1000)
uc.mem_write(KEY_ADDR, data[0x570:0x580])          # TEA_KEY relocated
uc.mem_write(0x8aa8, struct.pack("<Q", KEY_ADDR))   # GOT: TEA_KEY
uc.mem_write(0x8ab0, struct.pack("<Q", 0x580))      # GOT: PWD_CIPHER
uc.mem_map(STACK, 0x4000)

uc.reg_write(UC_X86_REG_RSP, rsp)
candidate = sys.argv[1].encode() if len(sys.argv) > 1 else CIPHER
assert len(candidate) == 16, "native code requires strlen == 16"
print("candidate input:", candidate)
uc.mem_write(rsp, candidate)               # the 16 candidate bytes
uc.reg_write(UC_X86_REG_RDX, GOTBUF)       # rdx (upper half of the load)
uc.reg_write(UC_X86_REG_RBX, GOTBUF)       # rbx (unused in this range)

def on_unmapped(u, access, addr, size, value, _):
    print("[!] unmapped %d at %#x rip=%#x" % (access, addr, u.reg_read(UC_X86_REG_RIP)))
    return False
uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)

try:
    uc.emu_start(0x47a5, 0x488a, count=1000000)
    print("[+] reached ptest")
except Exception as e:
    print("[!] stopped:", e)

buf = bytes(uc.mem_read(rsp, 16))
print("REAL code output (buf)  :", buf.hex())
print("PWD_CIPHER              :", CIPHER.hex())
print("match:", buf == CIPHER)

# --- my Python model, same input ---
M = 0xFFFFFFFF
D = 0x9E3779B9
K = list(struct.unpack("<4I", data[0x570:0x580]))


def dec(v0, v1, base, inc):
    s = base
    for _ in range(32):
        v1 = (v1 - ((((v0 << 4) + K[0]) & M) ^ ((v0 + s) & M) ^ ((v0 >> 5) + K[1]) & M)) & M
        v0 = (v0 - ((((v1 << 4) + K[2]) & M) ^ ((v1 + s) & M) ^ ((v1 >> 5) + K[3]) & M)) & M
        s = (s + inc) & M
    return v0, v1


py = b""
for off in (0, 8):
    a, b = struct.unpack_from("<2I", CIPHER, off)
    d0, d1 = dec(a, b, 2 * D, 2 * D)
    py += struct.pack("<2I", d0, d1)
print("PYTHON model output     :", py.hex())
print("MODEL == REAL:", py == buf)
```

运行输出（`evidence_emu_accept.txt` 逐字，即 `python emu_definitive.py "P@$$w0rd_Tea2026"`；本次重跑逐字一致）：

```text
candidate input: b'P@$$w0rd_Tea2026'
[+] reached ptest
REAL code output (buf)  : 5668c86ecbe8c9bc65c2d69514b0dbcc
PWD_CIPHER              : 5668c86ecbe8c9bc65c2d69514b0dbcc
match: True
PYTHON model output     : 37eb75085b298e8338c5756831a2ce08
MODEL == REAL: False
```

> 末两行是脚本内那套「`-=` 方向、`K[0]/K[1]` 配 `v0`」模型的输出，与 `candidate` 的判定无关；判定口令是否被接受只看 `match`。该模型与真机不同向这一点由下一条的「反向对照」定位（真机输出 = `enc` 模型输出）。

反向对照脚本 `exp\seusus-ctf\280-suslogin\recheck_enc_equivalence.py`（**本次 WP 重写新增**：核 `.rodata` 字节、核立即数偏移、核「真机 = `enc` 模型」），逐字如下：

```python
#!/usr/bin/env python3
# 保存路径: exp/seusus-ctf/280-suslogin/recheck_enc_equivalence.py
"""280 suslogin —— 反向对照复算（本次 WP 重写时新增，用于消解 emu_definitive.py 里
`MODEL == REAL: False` 这条不一致）。

[A] 从 lib/x86_64/libnative-lib.so 的 .symtab 取 TEA_KEY / PWD_CIPHER，并核 0x570..0x58f 原始十六进制；
[B] 扫机器码里的 TEA 立即数：2δ(=0x3c6ef372) 的 LE 字节出现在哪些文件偏移、
    这些偏移是否正好落在 .text 内且对应 `mov/add eax,imm32` 的立即数字段；并统计教科书 δ 出现次数；
[C] 用「和式 2δ,4δ,…,64δ、方向 +=」的模型复算：
      enc(PWD_CIPHER) 应逐字节等于 run_emu_definitive.out 里真机跑出的字节串
      （该回显是 Unicorn 跑真实 .so 的 nativeCheckPassword 解密段留下的）；
      enc(b'P@$$w0rd_Tea2026') 应逐字节等于 PWD_CIPHER。
"""
import hashlib
import io
import struct
import sys
import zipfile

APK = r"D:\AI\deepseek harness\dsh666\exp\seusus-ctf\chal\9\280-suslogin\EasyLogin.apk"
EMU_OUT = r"D:\AI\deepseek harness\dsh666\exp\seusus-ctf\280-suslogin\run_emu_definitive.out"
OUT = r"D:\AI\deepseek harness\dsh666\exp\seusus-ctf\280-suslogin\run_recheck_enc_equivalence.out"


class _Tee:
    """同时写控制台与 UTF-8 回显文件（控制台码页不可靠，落盘副本才是权威）。"""

    def __init__(self, path):
        # 与同目录 evidence_*.txt 一致：UTF-8 + BOM
        self.f = io.open(path, "w", encoding="utf-8-sig", newline="\n")

    def write(self, s):
        self.f.write(s)
        sys.__stdout__.write(s)

    def flush(self):
        self.f.flush()
        sys.__stdout__.flush()


sys.stdout = _Tee(OUT)
M = 0xFFFFFFFF
DELTA = 0x9E3779B9

so = zipfile.ZipFile(APK).read("lib/x86_64/libnative-lib.so")


def sections(d):
    e_shoff, = struct.unpack_from("<Q", d, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x3A)
    secs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        nm, typ, flags, addr, off, size = struct.unpack_from("<IIQQQQ", d, o)[:6]
        secs.append(dict(nm=nm, addr=addr, off=off, size=size))
    ss = secs[e_shstrndx]
    for s in secs:
        end = d.index(b"\x00", ss["off"] + s["nm"])
        s["name"] = d[ss["off"] + s["nm"]:end].decode()
    return secs


secs = sections(so)
by_name = {s["name"]: s for s in secs}
sy, st = by_name[".symtab"], by_name[".strtab"]
text = by_name[".text"]
syms = {}
for i in range(sy["size"] // 24):
    o = sy["off"] + i * 24
    nm, info, other, shndx, val, size = struct.unpack_from("<IBBHQQ", so, o)
    end = so.index(b"\x00", st["off"] + nm)
    syms[so[st["off"] + nm:end].decode()] = (val, size)

TEA_KEY = so[syms["TEA_KEY"][0]:syms["TEA_KEY"][0] + syms["TEA_KEY"][1]]
PWD_CIPHER = so[syms["PWD_CIPHER"][0]:syms["PWD_CIPHER"][0] + syms["PWD_CIPHER"][1]]

print("[A] lib/x86_64/libnative-lib.so = %d bytes" % len(so))
print("    TEA_KEY    @vaddr 0x%x size=%d = %r" % (syms["TEA_KEY"][0], syms["TEA_KEY"][1], TEA_KEY))
print("    PWD_CIPHER @vaddr 0x%x size=%d = %s" % (syms["PWD_CIPHER"][0], syms["PWD_CIPHER"][1], PWD_CIPHER.hex()))
print("    原始字节 0x570..0x58f : %s" % so[0x570:0x590].hex(" "))

print("[B] .text vaddr=0x%x fileoff=0x%x size=0x%x" % (text["addr"], text["off"], text["size"]))


def scan(pat):
    out, i = [], so.find(pat)
    while i >= 0:
        out.append(i)
        i = so.find(pat, i + 1)
    return out


for tag, val in [("2*delta 0x3c6ef372", 0x3C6EF372), ("delta 0x9e3779b9", 0x9E3779B9),
                 ("32*delta 0xc6ef3720", 0xC6EF3720)]:
    offs = scan(struct.pack("<I", val))
    detail = ", ".join("file 0x%x -> vaddr 0x%x" % (o, text["addr"] + o - text["off"]) for o in offs)
    print("    %-20s count=%d  %s" % (tag, len(offs), detail or "(none)"))

print("[C] 模型 enc(sums = 2d..64d, 方向 +=)：")
K = list(struct.unpack("<4I", TEA_KEY))
SUMS = [(2 * (i + 1) * DELTA) & M for i in range(32)]


def enc(v0, v1, k, sums):
    for s in sums:
        v0 = (v0 + ((((v1 << 4) + k[0]) & M) ^ ((v1 + s) & M) ^ ((v1 >> 5) + k[1]) & M)) & M
        v1 = (v1 + ((((v0 << 4) + k[2]) & M) ^ ((v0 + s) & M) ^ ((v0 >> 5) + k[3]) & M)) & M
    return v0, v1


def apply_enc(data):
    return b"".join(struct.pack("<2I", *enc(*struct.unpack_from("<2I", data, o), K, SUMS)) for o in (0, 8))


real = ""
for line in io.open(EMU_OUT, encoding="utf-16"):
    if "REAL code output" in line:
        real = line.split(":")[-1].strip()
enc_ct = apply_enc(PWD_CIPHER).hex()
print("    真机对 PWD_CIPHER 的输出（run_emu_definitive.out）: %s" % real)
print("    enc(PWD_CIPHER)                                    : %s" % enc_ct)
print("    一致: %s" % (real == enc_ct))
assert real == enc_ct, "real native transform != enc model"

PW = b"P@$$w0rd_Tea2026"
enc_pw = apply_enc(PW)
print("    enc(%r) = %s" % (PW, enc_pw.hex()))
print("    PWD_CIPHER  = %s  一致: %s" % (PWD_CIPHER.hex(), enc_pw == PWD_CIPHER))
assert enc_pw == PWD_CIPHER

FLAG = "susctf{%s}" % hashlib.md5(b"susctf_admin" + PW).hexdigest()
print("    md5('susctf_admin' + %r) -> %s" % (PW, FLAG))
print("    flag 长度 = %d 字节, hex = %s" % (len(FLAG.encode()), FLAG.encode().hex()))
assert FLAG == "susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}"
print("\nALL RECHECK ASSERTIONS PASSED")
```

运行输出（`run_recheck_enc_equivalence.out` 逐字）：

```text
[A] lib/x86_64/libnative-lib.so = 5832 bytes
    TEA_KEY    @vaddr 0x570 size=16 = b'TEAkey_SusCTF26!'
    PWD_CIPHER @vaddr 0x580 size=16 = 5668c86ecbe8c9bc65c2d69514b0dbcc
    原始字节 0x570..0x58f : 54 45 41 6b 65 79 5f 53 75 73 43 54 46 32 36 21 56 68 c8 6e cb e8 c9 bc 65 c2 d6 95 14 b0 db cc
[B] .text vaddr=0x46d0 fileoff=0x6d0 size=0x1ec
    2*delta 0x3c6ef372   count=4  file 0x7cc -> vaddr 0x47cc, file 0x803 -> vaddr 0x4803, file 0x82b -> vaddr 0x482b, file 0x863 -> vaddr 0x4863
    delta 0x9e3779b9     count=0  (none)
    32*delta 0xc6ef3720  count=0  (none)
[C] 模型 enc(sums = 2d..64d, 方向 +=)：
    真机对 PWD_CIPHER 的输出（run_emu_definitive.out）: 599732a70b23047124eeccb26557fa07
    enc(PWD_CIPHER)                                    : 599732a70b23047124eeccb26557fa07
    一致: True
    enc(b'P@$$w0rd_Tea2026') = 5668c86ecbe8c9bc65c2d69514b0dbcc
    PWD_CIPHER  = 5668c86ecbe8c9bc65c2d69514b0dbcc  一致: True
    md5('susctf_admin' + b'P@$$w0rd_Tea2026') -> susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}
    flag 长度 = 40 字节, hex = 7375736374667b38356131666130633538393931643464316634656433633839343164346662657d

ALL RECHECK ASSERTIONS PASSED
```

复现三连（工作目录 `exp\seusus-ctf\280-suslogin\`）：

```bash
D:\AI\dsh\ctf-venv\Scripts\python.exe verify_flag.py                    # ALL ASSERTIONS PASSED (exit 0)
D:\AI\dsh\ctf-venv\Scripts\python.exe emu_definitive.py "P@$$w0rd_Tea2026"   # match: True
D:\AI\dsh\ctf-venv\Scripts\python.exe uniqueness_check.py               # total printable: 1 out of 24 schedules
D:\AI\dsh\ctf-venv\Scripts\python.exe recheck_enc_equivalence.py        # ALL RECHECK ASSERTIONS PASSED
```

## 最终 Flag

```text
susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}
```
