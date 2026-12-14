# [SUSCTF@2026 282] sustee — Writeup

## 题目与已知条件

- **题号 / 名称 / 分类 / 难度 / 分值**：282 sustee / Reverse·Hard / 平台台账 **800**（题面附件标注 652 分，疑为动态分值衰减前后；本机旧记录写 600 —— 以台账 800 为准）
- **出题人**：bj777
- **赛事**：SUSCTF@2026 正赛（平台 `ctf.seusus.com`，game_id=9，队伍 Lucifer / team 239）
- **授权目标 / 附件**：`exp/seusus-ctf/chal/9/282-sustee/sustee.zip`（20,251,437 B，sha256 `e46a43add1b8141c945c573bad64db55419cc7edf33de64ad8e46d0af299e76d`），解开后：

| 文件 | 大小 | 说明 |
|---|---|---|
| `run.sh` / `run.bat` | 2,017 / 1,324 B | QEMU 启动脚本（`run.sh` sha256 `cc3994c93e7b538dc00bebff702cfeda12f540649544537ba3cc514d85c8beed`） |
| `flash0.img` | 8,388,608 B | TF-A(BL31) + OP-TEE(BL32) flash 镜像 |
| `Image` | 34,955,776 B | Linux 内核（Normal World） |
| `rootfs.cpio.gz` | 7,310,999 B | 根文件系统（已解到 `extracted/rootfs/`） |

- **两个角色**（都在 rootfs 里）：

| 角色 | 路径 | 大小 / sha256 |
|---|---|---|
| 客户端 | `extracted/rootfs/usr/bin/trust-capsule-rs` | 260,168 B，`3bc8e7bfccf89de37df69880cb941dcaeb577b9c7ab34a7561c2122e766fdc0c`（Rust，ELF aarch64） |
| 自定义 TA | `extracted/rootfs/lib/optee_armtz/8a1e7f3b-4c2d-4e6f-9a0b-1c2d3e4f5a6b.ta` | 236,480 B，`94da9f9bb1617c0ed93010e68e56b77da115a34f563e654c91b5897d905b530b`（`HSTO` 头 + 内嵌 ELF，已抽出 `ta_inner.elf` 236,152 B `a404d3ac97a155fd7f0a5e2eee0003bc290d8c6c448af7064227153522d892df`） |

  其它 28 个 `.ta` 都是 `optee_example_*` 样例（~88–93 KB），236 KB 这个就是题目 TA。
- **题面原文**（逐字，`chal/9/282-sustee/题面.md`，207 B，sha256 `57c91e62c657fdb5878c06b10cba19cf4a141e0ec2de35dda5197d5a28d5f620`）：

  > # [282] sustee  (Reverse/Hard) 652分
  >
  > target：trust-capsule-rs
  >
  > > 提交 flag 请用小写前缀：`susctf{...}`（大小写敏感，只收小写；花括号内内容保持原样）
  >
  > > 出题人：bj777

- **Flag 格式要求（★本题关键口径）**：**只小写前缀、花括号内原样**。TA 二进制里真正被校验的 16 字节 token 逐字是 `SUSCTF{n0t_s4fe}`（大写），**平台提交值必须写成 `susctf{n0t_s4fe}`**。同场的 281 suslua 完全同款口径（281 机器期望大写 `SUSCTF{...}`、提交用小写 `susctf{...}`）—— 这类「机器内判定值 ≠ 平台提交值」的题，**不要按直觉统一大小写，读题面那句话**。
- **`run.sh` 关键部分（逐字）**：

```sh
# OP-TEE 3.18 (TF-A 2.6) only boots on QEMU 7.x.  On QEMU >= 9 the guest hangs
# right after BL31 -- BL32 never prints anything -- so warn loudly instead of
# leaving the player staring at a frozen screen.
...
exec "$QEMU" -display none -monitor none -smp 2 \
    -machine virt,secure=on,mte=off,gic-version=3,virtualization=false \
    -cpu max,sve=off -m 1057 \
    -bios "$HERE/flash0.img" -kernel "$HERE/Image" -initrd "$HERE/rootfs.cpio.gz" \
    $ACPI_FLAG \
    -append 'console=ttyAMA0,38400 keep_bootcon root=/dev/vda2' \
    -serial stdio -serial "file:$HERE/sw.log" "$@"
```

- 串口 0 = Normal World 控制台（`root` 无密码）；串口 1 → `sw.log` = Secure World 日志。
- **本题全程没跑 QEMU**（本机 Windows/WSL 都没有 `qemu-system-aarch64`）—— 见「结果及验证方法」：不需要。

## 关键事实（初始盘点）

- `unzip sustee.zip` → 得到 `flash0.img` / `Image` / `rootfs.cpio.gz` / `run.sh` ⇒ 固件三件套 + 启动脚本，**目标 `trust-capsule-rs` 在 rootfs 里**，先解 cpio 不先跑 QEMU。
- `ls rootfs/lib/optee_armtz/` → 31 个 `.ta`，其中 28 个 ~88–93 KB（`optee_example_*`），`8a1e7f3b-…-1c2d3e4f5a6b.ta` = **236,480 B**，头部 `48 53 54 4f 01 00 00 00` = `HSTO` ⇒ 题目 TA 就是它，**标准签名 TA、非畸形文件**。
- `strings trust-capsule-rs` → `usage:  <16-byte token>` / `error: token must be exactly 16 bytes (got ` / `src/main.rs` / `assertion failed: key != 0` ⇒ **调用形式 `trust-capsule-rs <16 字节 token>`**，走标准 TEE Client API，token 长度硬性 16。
- `python re2.py` → `=== .ta_head raw === 3b7f1e8a 2d4c6f4e 9a0b1c2d 3e4f5a6b 00100000 …`、`stack_size=0x1000`、`.rela.dyn 307 entries`（**全部 type=1027 = `R_AARCH64_RELATIVE`**）、`wrote full_disasm.txt 31334 instructions` ⇒ TA 已 strip，**只能靠 ADRP 交叉引用 + 数据流**，但 307 条相对重定位的 `r_addend` 直接就是 `.rodata` 的 VA，等于白送一张「引用了哪些字符串」清单。
- `python re1.py xref 0x21b10` → 全 TA 只有 **`0x0003d4  ADRP+ADD  x0`** 一条精确命中 ⇒ IV `0x21b10` 只有一个消费者，就在校验函数 `0x368` 里。
- `strings`/二进制扫描 4 个常量（VA 对照 `RECON.md` 的 file↔VA 换算表）：`0x21b00` = `h4lf_key_t4_rs!?`、`0x21b10` = `iv_2026_abcdefgh`、`0x21b20` = `21e589aa3149063d79af972c5553b710`、客户端 `.rodata 0x34e50` = `k3yca_2026_!@#$%` ⇒ **两个 16 字节明文常量 + 一个 16 字节高熵块 + 一个客户端硬编码串**，全部就位。
- `python re_cli2.py` → 客户端 `.dynsym` 80 条、`.rela.plt` 75 条：`GOT 0x04eea8 <- TEEC_InvokeCommand  PLT stub ~0x4ae0`、`~0x4cc0 TEEC_InitializeContext`、`~0x4cd0 TEEC_OpenSession` ⇒ **拿到 PLT 名字表，`grep "bl 0x4ae0"` 就是全部 TA 调用点**。
- `grep "bl.*0x4ae0" cli_main.txt` → 只有两处：`0x007494`（`w1=wzr` → cmd0）与 `0x0074e4`（`w1=#1` → cmd1）⇒ 命令面只有两条，逐个看 `TEEC_Operation` 打包值即可定性。

## 关键假设（可证伪）

| # | 假设 | 验证方式 | 结论 |
|---|---|---|---|
| 1 | 常量块 `21e589aa…b710` 是「胶囊密文」，key 由用户 token 参与拼出 | 穷举 `AES-128/192/256 × CBC/ECB × {half, iv, half‖iv, iv‖half, half‖half} × {iv, iv2[:16], iv2[1:], 全零}`（`dec_capsule.py`，30+ 组合） | ❌ **证伪**（无任何组合产出可打印明文；反汇编显示该块**只出现在 `ldrb/cmp/b.eq` 比较循环**里，从不进 `TEE_CipherInit/DoFinal` → 它是**比对面**，不是密文） |
| 2 | 字符串名 `h4lf_key_t4_rs!?` 说明 `key = half‖token`（AES-256 式） | Unicorn 真跑 TA 的 `0x180`，读 `x0:x1` 返回值 | ❌ **证伪**（返回 `030715053e3457496d426b7e3250051a` == `k3yca_2026_!@#$%` XOR `h4lf_key_t4_rs!?`；`0x180` 就是 16 次 XOR，**token 不参与、它是被加密的明文**；字符串名只是出题人写的提示，不是规格） |
| 3 | 算法指纹是 OP-TEE `libutee` 的 TEE Crypto API，而非「自定义密码」 | 反汇编 `0x240` 抓 `TEE_*` 立即数：`0xA0000010` / `0xC0000000` / `0x10000210` + `0x3f4`/`0x428` 的 `TEE_CipherInit/DoFinal` 调用序列 | ✅ **证实**（三个立即数逐字命中；`0x240` 的调用骨架完全等于 `AllocateTransientObject→InitRefAttribute→Populate→AllocateOperation→SetOperationKey`） |
| 4 | 满足 `AES_CTR_K(IV)(token) == const` 的 16 字节 token 唯一 | 32 个单字节变异（`^1` / `^0x20`）+ 8 种 CTR 计数器约定/密钥组合对照 | ✅ **证实**（`32 个单字节变异命中数 = 0`；8 路里只有 `block0 = E_K(IV)` 给出 `printable=True flagshape=True`，其余 7 条全乱码） |
| 5 | 必须跑 QEMU 7.x 真机才能出 flag | `qemu-system-aarch64` 存在性探测（Windows/WSL 均无） | ❌ **证伪**（方程两侧全是静态可读常量：key 的两个分量各来自一个二进制的 `.rodata`，链路里**唯一需要真执行**的只有 TA 的密钥派生函数 `0x180`，用 Unicorn 只跑那一个函数即可覆盖——1 秒跑完，不需要伺候「≥9 卡在 BL31」） |
| 6 | 小写形态 `susctf{n0t_s4fe}` 也能满足机器判定（大小写可任选） | 把两种写法分别代进方程，比 `==const` | ✅ **证实「两者不是一回事」**（`SUSCTF{n0t_s4fe} -> 21e589aa…b710 ==const? True`；`susctf{n0t_s4fe} -> 01c5a98a1169063d79af972c5553b710 ==const? False`）⇒ 机器要大写、平台只收小写，按题面提交 |

## 实际步骤与命令

### 1. 解包附件、定位两个角色

```bash
unzip -o sustee.zip -d extracted/
ls -l extracted/                                   # flash0.img / Image / rootfs.cpio.gz / run.sh / run.bat
python recon282.py                                 # cpio 解包（按 hdr[14:22] 的 mode 判类型）→ extracted/rootfs/（440+ 文件）
ls -l extracted/rootfs/lib/optee_armtz/ | sort -k5 -n | tail -3
```

观察：31 个 `.ta` 里 28 个是 88–93 KB 的 `optee_example_*`，`8a1e7f3b-4c2d-4e6f-9a0b-1c2d3e4f5a6b.ta` 是 236,480 B ⇒ 题目 TA 定位于此；客户端 `usr/bin/trust-capsule-rs` 260,168 B。⇒ **目标锁定为这一对 client/TA，不再看别的 TA**。

### 2. 客户端：建 PLT 名字表，抓两个 `TEEC_InvokeCommand`

```bash
python re_cli.py        # → cli_disasm.txt（全代码反汇编）+ 带 VA 的 .rodata 串
python re_cli2.py       # → cli_syms.txt（.dynsym 80 条 + .rela.plt 75 条 → PLT 名字表）
grep -n "bl.*0x4ae0" cli_disasm.txt | head
```

观察：`GOT 0x04eea8 <- TEEC_InvokeCommand  PLT stub ~0x4ae0`，且全代码只有 `0x007494` / `0x0074e4` 两处 `bl 0x4ae0` ⇒ **命令面只有 cmd0/cmd1**。

```bash
python re1.py dump 0x71f0 0x7580        # 客户端 main 的两段调用（cli_main.txt）
```

观察（逐字，`cli_main.txt`）：

```
0x00720c  cmp        x1, #0x10                     # argv[1] 长度必须 16
0x007228  str        q0, [sp, #0x20]               # ★ 用户 token 落在 sp+0x20
...
0x007444  adrp       x10, 0x34000
0x007448  add        x10, x10, #0xe50             # "k3yca_2026_!@#$%"（.rodata 0x34e50）
0x00744c  mov        x11, #0x500000000            # started=0 | paramTypes=0x5（MEMREF_INPUT）
0x007450  stp        x11, x10, [sp, #0x80]        # op.params[0].buffer = 0x34e50
0x007470  str        x10, [sp, #0x90]             # op.params[0].size = 16
0x007490  mov        w1, wzr
0x007494  bl         0x4ae0                       # ★ cmd0 输入 = 客户端硬编码串
...
0x0074b4  mov        x8, #0x6500000000            # paramTypes = 0x65（IN + OUT）
0x0074c4  stp        x8, x9, [sp, #0x80]          # x9 = sp+0x20 = ★用户 token
0x0074ac  stp        x9, x8, [sp, #0xa0]          # op.params[1] = 16B 输出缓冲
0x0074e0  mov        w1, #1
0x0074e4  bl         0x4ae0                       # ★ cmd1 输入 = 用户 token
0x007570+ 把输出缓冲按 C 串打印 → "right" / "wrong"
```

⇒ **`TEEC_Operation = {uint32 started; uint32 paramTypes; TEEC_Param params[4];}`**（`TEEC_Param` 16 B），编译器把前 8 字节打包成**一个 64 位 store**：`#0x5_0000_0000` = 「一个 IN memref」、`#0x65_0000_0000` = 「IN+OUT memref」。**本题胜负手在此**：cmd0 的输入是客户端硬编码串（不是用户 token），cmd1 才是用户 token ⇒ **key 完全已知、方程可离线求逆**。

### 3. 先扫「算法指纹」——得到一条误导性的负结论

```bash
python find_aes.py        # 标准 S-box / 逆 S-box / Te0 / Td0 常量表
python find_aesinsn.py    # aese/aesd/aesmc/aesimc / sha256h / sha1c / pmull
```

观察（逐字）：

```
标准 AES S-box 命中: 0
逆 S-box 命中: 0
Te0 命中: 0
Td0 命中: 0
256 字节置换表: 无
aese/aesd/aesmc/aesimc 命中: 0
sha256h/sha1c 命中: 0
pmull 命中: 0
```

⇒ 三路排除全 0，当时误判「这不是标准 AES，是自定义密码，得硬逆 SPN 轮数/密钥调度」。**这条负结论是本题最大的坑**（见「失败与调整」①）。

### 4. TA：全量反汇编 + 段/重定位解析

```bash
python re2.py             # .text 全量线性反汇编 + .ta_head + .rela.dyn
python re3.py > rodata_str.txt
python re1.py xref 0x21b00 0x21b10 0x21b20 0x22cbf > re1_xref.txt
python re1.py func 0x180  > d_180.txt
python re1.py func 0x368  > cli_cmd1.txt
python re1.py func 0x13e44 > d_13e44.txt
python re1.py func 0x4c4  > d_4c4.txt
```

观察：`.ta_head` = `3b7f1e8a2d4c6f4e9a0b1c2d3e4f5a6b00100000…`（`stack_size=0x1000`、`depr_entry=-1`）、`.rela.dyn` 307 条**全是 `R_AARCH64_RELATIVE`(1027)**、`full_disasm.txt` 写 31,334 条指令。`xref 0x21b10` 只有 `0x0003d4 ADRP+ADD x0` 精确命中 ⇒ 校验函数就是 `0x368`，IV 只在那里用一次。

### 5. ★ 30 秒定性：TA 用的是 OP-TEE TEE Crypto API（`TEE_ALG_AES_CTR`）

```bash
grep -n -E "0x10000210|0xa0000010|-0x40000000|movk" d_4c4.txt | head -20
grep -n -E "0x240|0x368|0x13d64|0x13e44" d_4c4.txt
```

观察（逐字，`d_4c4.txt` / `FINAL_EVIDENCE.md` D 段）：

```
0x00026c  mov  w0, #0x10 / 0x274 movk w0, #0xa000, lsl #16   # 0xA0000010 = TEE_TYPE_AES
0x0002a8  mov  w1, #-0x40000000                              # 0xC0000000 = TEE_ATTR_SECRET_VALUE
0x0002d0  mov  w1, #0x210 / 0x2d8 movk w1, #0x1000, lsl #16   # 0x10000210 = TEE_ALG_AES_CTR
0x0002e0  mov  w2, wzr                                       # TEE_MODE_ENCRYPT
0x0003d4  adrp x0, 0x21000 / 0x3d8 add x0, x0, #0xb10         # &iv_2026_abcdefgh
0x0003f4  bl   0x13d64                                       # TEE_CipherInit(op, IV, 16)
0x000428  bl   0x13e44                                       # TEE_CipherDoFinal(op, token, 16, sp, &len16)
0x000448  add  x24, x24, #0xb20                               # &const 21e589aa…b710
0x00046c  ldrb w9, [x23, x8] / 0x470 ldrb w8, [x24, x8]
0x000474  cmp  w9, w8 / 0x478 b.eq 0x454                       # 全 16 字节相等 → "right"
```

⇒ `0x240` 的函数骨架逐条对上 `TEE_AllocateTransientObject → TEE_InitRefAttribute → TEE_PopulateTransientObject → TEE_AllocateOperation → TEE_SetOperationKey`；`0x180` 只做 `input[i] ^ h4lf_key_t4_rs!?[i]`（i=0..15，常量在 `0x21b00`）并按 Rust `[u8;16]` 走 `x0:x1` 返回。**「TA 里没有 AES S-box」的根因是 OP-TEE 的 AES 实现在 Secure World 内核（BL32）里**，用户 TA 只是 `libutee` 薄封装 —— **「没有 S-box」推不出「不是 AES」**。

### 6. 关键常量落表（VA ↔ 内容）

```bash
python re3.py str 0x21b00 0x21b10 0x21b20
```

观察：

```
0x21b00 : b'h4lf_key_t4_rs!?'      hex=68346c665f6b65795f74345f7273213f
0x21b10 : b'iv_2026_abcdefgh'      hex=69765f323032365f6162636465666768
0x21b20 : 21e589aa3149063d79af972c5553b710
0x34e50 (客户端) : b'k3yca_2026_!@#$%'
```

⇒ 校验方程成型：`AES_128_CTR_K(IV)(token)[0:16] == 21e589aa3149063d79af972c5553b710`，其中 `K = k3yca_2026_!@#$% XOR h4lf_key_t4_rs!?`、`IV = iv_2026_abcdefgh`。

### 7. Unicorn 真跑 TA 的 `0x180`（证明 key 派生）

```bash
D:\AI\dsh\ctf-venv\Scripts\python.exe solve282.py > solve282_out.txt
```

观察（逐字，本次复跑同一回显）：

```
Unicorn 实跑 TA 0x180 → 返回 key (x0:x1) = 030715053e3457496d426b7e3250051a
python  K3 XOR half_key          = 030715053e3457496d426b7e3250051a  一致: True
```

⇒ 密钥派生**经真实执行**坐实（映射两个 PT_LOAD、假 LR 放未映射页触发 stop，只跑这一个函数，1 秒完成）。

### 8. 求逆：CTR 单分组 ⇒ `token = 常量块 XOR AES_ECB_K(IV)`

```python
python -c "from Crypto.Cipher import AES; ..."   # 等价代码见 solve282.py / exp 段
```

观察（逐字）：

```
keystream E_K(IV) = 72b0dae9650f7d5349dbc85f6135d26d
=> required token = 5355534354467b6e30745f733466657d b'SUSCTF{n0t_s4fe}'
回代 AES-CTR(token) == const ? True 21e589aa3149063d79af972c5553b710
pycryptodome AES-CTR 复算 == const ? True 21e589aa3149063d79af972c5553b710
```

⇒ 只有 16 字节 = CTR 的**第一个** counter block，`keystream = AES_ECB_Enc(K, IV)`，**与计数器自增是大端/小端、从哪个字节进位完全无关**；CTR 在固定 `(K,IV)` 下是双射 ⇒ 解唯一。解出来的正好是「16 字节 + 合法 flag 语法」`SUSCTF{n0t_s4fe}` ⇒ 题面要求只小写前缀：**`susctf{n0t_s4fe}`**。

### 9. 从零实现 AES-128 第三路复算 + 字节级核验

```bash
D:\AI\dsh\ctf-venv\Scripts\python.exe solve282_nolib.py > solve282_nolib_out.txt
powershell -c "Get-FileHash ...\ws\iv.bin, ...\ws\ks.bin, ...\ws\ct.bin"
```

观察（逐字，`solve282_nolib_out.txt`）：

```
AES-128 KAT: 69c4e0d86a7b0430d8cdb78070b4c55a expect 69c4e0d86a7b0430d8cdb78070b4c55a PASS
KEY  = 030715053e3457496d426b7e3250051a
KS   = 72b0dae9650f7d5349dbc85f6135d26d
TOKEN= 5355534354467b6e30745f733466657d b'SUSCTF{n0t_s4fe}'
回代 == const : True 21e589aa3149063d79af972c5553b710
FLAG = susctf{n0t_s4fe}
```

观察（字节级，本机实测）：

```
ct.bin  len=16  hex=21E589AA3149063D79AF972C5553B710
iv.bin  len=16  hex=69765F323032365F6162636465666768   # "iv_2026_abcdefgh"
ks.bin  len=16  hex=72B0DAE9650F7D5349DBC85F6135D26D
```

⇒ token 16 字节 = `53 55 53 43 54 46 7b 6e 30 74 5f 73 34 66 65 7d`，与 `ct.bin XOR ks.bin` 逐字节相等。

## 证据与产物路径

> 下列路径均在工作区**真实存在**（`Test-Path` 逐条核过，大小取自 `Get-Item`）。

| 路径 | 大小 | sha256 / 说明 |
|---|---|---|
| `exp/seusus-ctf/chal/9/282-sustee/sustee.zip` | 20,251,437 B | `e46a43add1b8141c945c573bad64db55419cc7edf33de64ad8e46d0af299e76d` 原附件 |
| `exp/seusus-ctf/chal/9/282-sustee/题面.md` | 207 B | `57c91e62c657fdb5878c06b10cba19cf4a141e0ec2de35dda5197d5a28d5f620` 题面逐字（含小写前缀要求） |
| `exp/seusus-ctf/chal/9/282-sustee/extracted/run.sh` | 2,017 B | `cc3994c93e7b538dc00bebff702cfeda12f540649544537ba3cc514d85c8beed` QEMU 7.x 警告 + 启动参数 |
| `exp/seusus-ctf/chal/9/282-sustee/extracted/rootfs/usr/bin/trust-capsule-rs` | 260,168 B | `3bc8e7bfccf89de37df69880cb941dcaeb577b9c7ab34a7561c2122e766fdc0c` 客户端（cmd0 硬编码串来源） |
| `exp/seusus-ctf/chal/9/282-sustee/extracted/rootfs/lib/optee_armtz/8a1e7f3b-4c2d-4e6f-9a0b-1c2d3e4f5a6b.ta` | 236,480 B | `94da9f9bb1617c0ed93010e68e56b77da115a34f563e654c91b5897d905b530b` 题目 TA（HSTO + 内嵌 ELF） |
| `exp/seusus-ctf/282-sustee/ta_inner.elf` | 236,152 B | `a404d3ac97a155fd7f0a5e2eee0003bc290d8c6c448af7064227153522d892df` 抽出的内嵌 ELF（求解脚本直接读它） |
| `exp/seusus-ctf/282-sustee/solve282.py` | 4,115 B | `7c9e8ac9e8bbef7dcf7278cce1a34540ae7a7d8df22a494647cbb89d6cf66ca4` Unicorn 真跑 + pycryptodome 双路 |
| `exp/seusus-ctf/282-sustee/solve282_out.txt` | 768 B | 逐字回显（本次复跑一致） |
| `exp/seusus-ctf/282-sustee/solve282_nolib.py` | 4,142 B | `3565cd74ba14be1e89825ca51f45774b496dbca7ed0776560d98c1ee3453ed80` 零依赖自写 AES-128 |
| `exp/seusus-ctf/282-sustee/solve282_nolib_out.txt` | 322 B | FIPS-197 KAT + `FLAG = susctf{n0t_s4fe}` |
| `exp/seusus-ctf/282-sustee/ws/ct.bin` | 16 B | `94f08f28094fab8a2b9d5ece12dd0dab2a213d44dcace9ce6275041aa167e8e9` = TA 比对面常量块 |
| `exp/seusus-ctf/282-sustee/ws/iv.bin` | 16 B | `5aeee58a0510bffd0b8cf39aefe39f7c921d6ffd391a01919c210c77678d4e8e` = `iv_2026_abcdefgh` |
| `exp/seusus-ctf/282-sustee/ws/ks.bin` | 16 B | `6b8dd8d7112fb8b98cfd8dde2a92e4988f542029330672dcc2534f1aad2ffdda` = `E_K(IV)`（OpenSSL 导出的同一 keystream） |
| `exp/seusus-ctf/282-sustee/full_disasm.txt` | 1,037,700 B | TA `.text` 全量 31,334 条指令线性反汇编 |
| `exp/seusus-ctf/282-sustee/cli_disasm.txt` | 1,675,136 B | 客户端全量反汇编（PLT `0x4ae0` 两处调用点在此定位） |
| `exp/seusus-ctf/282-sustee/re1.py` / `re2.py` / `re3.py` | 5,865 / 2,421 / 1,830 B | 段映射 + 区间反汇编 + ADRP/ADRP+ADD 交叉引用 + callers；全量反汇编 + `.ta_head`/`.rela.dyn`；`.rodata` 串与任意 VA 读取 |
| `exp/seusus-ctf/282-sustee/re_cli.py` / `re_cli2.py` | 2,005 / 1,789 B | 客户端反汇编；`.dynsym` + `.rela.plt` → PLT 名字表 |
| `exp/seusus-ctf/282-sustee/re1_xref.txt` | 9,045 B | ADRP 交叉引用清单（`0x21b10` 只有 `0x3d4` 一条精确命中） |
| `exp/seusus-ctf/282-sustee/re2_out.txt` | 1,830 B | `.ta_head raw` + `307 entries / types: Counter({1027: 307})` + `31334 instructions` |
| `exp/seusus-ctf/282-sustee/cli_syms.txt` | 10,414 B | `GOT 0x04eea8 <- TEEC_InvokeCommand PLT stub ~0x4ae0` 等 75 条 PLT 映射 |
| `exp/seusus-ctf/282-sustee/d_4c4.txt` / `d_180.txt` / `d_13e44.txt` | 2,936 / 8,234 / 5,507 B | 命令分发 / 密钥派生 / `CipherDoFinal` 相关函数反汇编（本次「实际步骤」引用的逐字片段来源） |
| `exp/seusus-ctf/282-sustee/cli_main.txt` / `cli_cmd1.txt` | 8,760 / 9,414 B | 客户端 main 两段调用 / TA 校验函数 `0x368` |
| `exp/seusus-ctf/282-sustee/SOLUTION.md` / `verify.md` / `FINAL_EVIDENCE.md` / `RECON.md` | 8,213 / 6,259 / 4,251 / 12,647 B | 解法 / 独立复核记录 / 逐字证据汇总 / 侦察交接（含 file↔VA 换算表与三路排除负结论） |
| `exp/seusus-ctf/chal/9/282-sustee/find_aes.py` / `find_aesinsn.py` / `ta_disasm.py` / `ta_probe.py` / `ta_syms.py` / `ta_xref.py` / `dec_capsule.py` / `recon282.py` | 2,662 / 1,773 / 2,814 / 2,589 / 2,086 / 3,966 / 2,633 / 2,673 B | 侦察期脚本：算法指纹三路排除、TA 探测/符号/交叉引用、胶囊穷举（死路，见「失败与调整」⑥）、cpio 解包 |
| `exp/seusus-ctf/chal/9/282-sustee/*_out.txt`（`find_aes_out` / `find_aesinsn_out` / `ta_disasm_out` / `ta_probe_out` / `ta_syms_out` / `ta_xref_out` / `dec_capsule_out` / `recon_out`） | 644 / 730 / 11,038 / 29,250 / 2,736 / 1,200 / 1,054 / 24,646 B | 上述脚本的原始回显（负结论与解包结果都落盘） |
| 台账 | — | `flag-ledger.md` 第 20 行（282 行，状态 verified） |

## 有效路线

一句话链路：`解开 sustee.zip → 解 cpio 定位 TA(236KB)+客户端 → 客户端 .rela.plt 建 PLT 名字表 → 抓两处 TEEC_InvokeCommand：cmd0 传客户端硬编码串、cmd1 传用户 token → TA 里认 TEE_* 立即数定算法 = TEE_ALG_AES_CTR → key = 客户端串 XOR TA half_key（Unicorn 真跑 0x180 坐实）→ IV = iv_2026_abcdefgh，比对面 = 0x21b20 常量块 → CTR 只有 1 个分组 ⇒ token = 常量块 XOR AES_ECB_K(IV) = SUSCTF{n0t_s4fe} → 按题面只小写前缀提交 susctf{n0t_s4fe}`（全程离线，不需要 QEMU）。

## 失败与调整

- **「TA 里没有 AES S-box / 没有 `aese/aesd/pmull` / 没有 256 字节置换表」⇒ 判定为「自定义密码」**（三路排除全 0，脚本 `find_aes.py` / `find_aesinsn.py` 输出全 0，于是写下「得硬逆算法结构（SPN 轮数/密钥调度）」）
  ⇒ 调整：**先 grep `TEE_*` 立即数再谈算法结构**。`0xA0000010` = `TEE_TYPE_AES`、`0xC0000000` = `TEE_ATTR_SECRET_VALUE`、`0x10000210` = `TEE_ALG_AES_CTR` 一亮出来即定性：OP-TEE 用户 TA 只是 `libutee` 薄封装，AES 真现在 Secure World 内核（BL32）里，**「没有 S-box」推不出「不是 AES」**。这条误判把题推向过一条注定烧时间的路。
- **把「比对面」当密文解 —— 方向全反**（`dec_capsule.py` 对 `0x31c68`(VA `0x21b20`) 的 16 字节高熵块穷举 `AES-128/192/256 × CBC/ECB × {half, iv, half‖iv, iv‖half, half‖half} × {iv, iv2[:16], iv2[1:], 全零}` 共 30+ 组 → 无一产出可打印明文）
  ⇒ 调整：**先确认数据流方向（谁是输入、谁是判据）再动手解密**。反汇编显示该块只出现在 `ldrb/cmp/b.eq` 比较循环（`0x454`–`0x478`）里，从不作为 `TEE_CipherInit/DoFinal` 的输入 ⇒ 它是 `CipherDoFinal` 输出的**比对面**，真正的输入是**用户 token**、真正的 key 部分来自**客户端硬编码串**。
- **信了字符串名 `h4lf_key_t4_rs!?` 的字面暗示**（名字写 "half key"，自然推 `key = half ‖ token`，AES-256、32 字节 key）
  ⇒ 调整：**字符串名是出题人写的，不是规格**。Unicorn 真跑 `0x180` 得 `key = k3yca_2026_!@#$% XOR h4lf_key_t4_rs!?`（16 字节），token 不参与 key、只是被加密的明文。
- **TA 被 strip（`.dynsym` 仅 3 条且全 UNDEF、无 `.symtab`），靠符号名定位失败**
  ⇒ 调整：**ADRP 交叉引用扫描必须带 lookahead**（编译器常写 `adrp Xd,page` …（隔 1–3 条）… `add Xd,Xd,#imm`；只匹配「下一条就是 ADD」会漏掉一半——本题 `0x21b20` 的引用就在 `adrp` 之后第 3 条）；另外解析 `.rela.dyn`（307 条全是 `R_AARCH64_RELATIVE`=1027，`r_addend` 直接就是 `.rodata` 的 VA）⇒ 一眼拿到「这个 TA 引用了哪些字符串」。附注：`.ta_head` 里的 uuid 字节序与磁盘文件名**相反**（`3b7f1e8a…` ↔ `8a1e7f3b-….ta`），不是异常。
- **cpio 解包把目录写成 0 字节文件，随后 `makedirs` 报 `FileExistsError`**、**`| Select-Object -First N` 截断 Python 输出触发 broken pipe，把解包循环打断只写一半文件**
  ⇒ 调整：按 cpio 头的 `mode` 字段（`hdr[14:22]`）判类型而不是靠尾部 `/`；**别用管道截断 Python 长输出**。另注：PowerShell 读写 Python 源码会按 ANSI 破坏中文注释，改脚本一律用编辑工具。
- **把「直接算出的 token」当成平台提交值（大写）**
  ⇒ 调整：题面明写「只收小写；花括号内内容保持原样」，且反例测试证明**两种写法不是同一个东西**（`SUSCTF{n0t_s4fe} -> 21e589aa…b710 ==const? True`；`susctf{n0t_s4fe} -> 01c5a98a1169063d79af972c5553b710 ==const? False`）⇒ 机器判定用大写、平台提交用小写，**同名不同物**，不矛盾。

## 结果及验证方法

- **结果**：TA 期望的 16 字节 token = `SUSCTF{n0t_s4fe}`；**平台提交值 `susctf{n0t_s4fe}`**（题面要求只小写前缀）。
- **验证（多路相互独立）**：
  1. **真实执行回显（Unicorn 真跑 TA 的密钥派生 `0x180`）**：映射 PT_LOAD、假 LR 放未映射页触发 stop，寄存器读回 `x0:x1 = 030715053e3457496d426b7e3250051a`，与纯 python 的 `k3yca_2026_!@#$% XOR h4lf_key_t4_rs!?` **逐字符相等**（`一致: True`）。
  2. **pycryptodome 独立实现**：手算 CTR 首块 `KS = E_K(IV) = 72b0dae9650f7d5349dbc85f6135d26d` 得 `token = 5355534354467b6e30745f733466657d`，再回代 `AES.MODE_CTR` 复算 == `21e589aa3149063d79af972c5553b710`（`True`，逐字节）。
  3. **从零实现 AES-128（零依赖）**：S-box 由 GF(2^8) 求逆 + 仿射变换**生成**（非抄表），先过 FIPS-197 官方向量 `69c4e0d86a7b0430d8cdb78070b4c55a PASS`，再算得同一 `TOKEN`/`KS`，回代 == const（`True`）。
  4. **第三条工具链：OpenSSL 3.5.5（WSL）**：`openssl enc -aes-128-ecb -K 030715053e3457496d426b7e3250051a -nopad -nosalt -in iv.bin` → `72b0dae9650f7d5349dbc85f6135d26d`，与 python 的 KS 一致，XOR 后 ascii 为 `SUSCTF{n0t_s4fe}`。
  5. **字节级核验**：`ws/ct.bin` = `21e589aa3149063d79af972c5553b710`（**16 字节**，与 TA `.rodata 0x21b20` 常量块逐字节同）、`ws/iv.bin` = `69765f323032365f6162636465666768`（= `iv_2026_abcdefgh`，**16 字节**）、`ws/ks.bin` = `72b0dae9650f7d5349dbc85f6135d26d`（**16 字节**）；token 长度 **16 字节**、hex `5355534354467b6e30745f733466657d`，与 `ct.bin XOR ks.bin` 逐字节相等。
  6. **反向对照 / 反例矩阵（主动找反驳，全部失败 ⇒ 结论稳）**：32 个单字节变异（`^1` / `^0x20`）命中数 = **0**；换 8 种 CTR 计数器约定或密钥组合（`E_K(IV BE +1)`、`E_K(IV LE +1)`、`E_K(IV[:12]‖0)`、`ks=AES_ECB(cli,iv)` 丢 half_key、`swap: E_IV(K)` 等）**只有主张的 `block0 = E_K(IV)` 给出 `printable=True flagshape=True`**，其余全部乱码。
- **唯一缺口**：没跑真机 QEMU 回显（本机 Windows/WSL 都没有 `qemu-system-aarch64`；该镜像还需 QEMU **7.x**，≥9 会卡在 BL31 后）。补法：WSL 装 QEMU 7.x 跑 `run.sh`，串口 0 执行 `trust-capsule-rs SUSCTF{n0t_s4fe}` 应打印 `right`。
- 已按题面要求以小写前缀提交。

## exp

```python
#!/usr/bin/env python3
"""282 sustee —— TA 密钥派生真执行 + AES-128-CTR 方程离线求逆
保存路径: exp/seusus-ctf/282-sustee/solve282.py
依赖: pycryptodome + unicorn（D:\\AI\\dsh\\ctf-venv 已装）
"""
import os, struct
from Crypto.Cipher import AES
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_SP, UC_ARM64_REG_LR

HERE = os.path.dirname(os.path.abspath(__file__))
TAELF = os.path.join(HERE, "ta_inner.elf")
CLI = r"D:\AI\deepseek harness\dsh666\exp\seusus-ctf\chal\9\282-sustee\extracted\rootfs\usr\bin\trust-capsule-rs"

# ---------- TA：按 program header 做 VA→off，取三个 16 字节常量 ----------
d = open(TAELF, "rb").read()
e_phoff = struct.unpack_from("<Q", d, 32)[0]
e_phnum = struct.unpack_from("<H", d, 56)[0]
SEGS = []
for i in range(e_phnum):
    o = e_phoff + i * 56
    t, fl = struct.unpack_from("<II", d, o)
    off, va = struct.unpack_from("<QQ", d, o + 8)
    fsz, msz = struct.unpack_from("<QQ", d, o + 32)
    if t == 1:
        SEGS.append((off, va, fsz, msz, fl))

def ta(va, n):
    for off, v, fsz, msz, fl in SEGS:
        if v <= va < v + fsz:
            return d[off + va - v: off + va - v + n]
    raise KeyError(hex(va))

HALF = ta(0x21b00, 16)
IV   = ta(0x21b10, 16)
CONST= ta(0x21b20, 16)
print("TA half_key @0x21b00 =", HALF)
print("TA iv       @0x21b10 =", IV)
print("TA const    @0x21b20 =", CONST.hex())

# ---------- Unicorn：真跑 TA 的 0x180（key = input XOR half_key，走 x0:x1 返回） ----------
BASE = 0x0
SIZE = 0x40000
uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
uc.mem_map(BASE, SIZE)
off, va, fsz, msz, fl = SEGS[0]
uc.mem_write(va, d[off:off + fsz])
off2, va2, fsz2, msz2, fl2 = SEGS[1]
uc.mem_write(va2, d[off2:off2 + fsz2])
SCRATCH = 0x30000
c = open(CLI, "rb").read()
K3 = c[0x34e50:0x34e50 + 16]              # 客户端 .rodata 硬编码串（cmd0 的输入）
print("client k3yca @0x34e50 =", K3)
uc.mem_write(SCRATCH, K3)
uc.mem_write(SCRATCH + 0x100, b"\0" * 0x100)
uc.reg_write(UC_ARM64_REG_X0, SCRATCH)
uc.reg_write(UC_ARM64_REG_X1, 16)
uc.reg_write(UC_ARM64_REG_SP, 0x38000)
uc.reg_write(UC_ARM64_REG_LR, 0x3FFFF0)   # 假返回地址（未映射 → 触发 stop）
stop = [False]
def hook(uc, addr, size, ud):
    if addr == 0x3FFFF0:
        stop[0] = True
        uc.emu_stop()
uc.hook_add(UC_HOOK_CODE, hook)
try:
    uc.emu_start(0x180, 0x3FFFF0, count=100000)
except Exception as e:
    print("emu note:", e)
ret_x0 = uc.reg_read(UC_ARM64_REG_X0)
ret_x1 = uc.reg_read(UC_ARM64_REG_X1)
emu_key = struct.pack("<QQ", ret_x0, ret_x1)
print("Unicorn 实跑 TA 0x180 → 返回 key (x0:x1) =", emu_key.hex())

py_key = bytes(a ^ b for a, b in zip(K3, HALF))
print("python  K3 XOR half_key          =", py_key.hex(), " 一致:", py_key == emu_key)
KEY = emu_key

# ---------- 解方程：CTR 只加密 16 字节 ⇒ 首块 keystream = AES_ECB_K(IV) ----------
ks = AES.new(KEY, AES.MODE_ECB).encrypt(IV)
print("keystream E_K(IV) =", ks.hex())
token = bytes(a ^ b for a, b in zip(CONST, ks))
print("=> required token =", token.hex(), repr(token))
back = bytes(a ^ b for a, b in zip(token, ks))
print("回代 AES-CTR(token) == const ?", back == CONST, back.hex())

# ---------- 独立实现路径：pycryptodome MODE_CTR 整链复算 ----------
ctr = AES.new(KEY, AES.MODE_CTR, nonce=b"", initial_value=IV)
out = ctr.encrypt(token)
print("pycryptodome AES-CTR 复算 == const ?", out == CONST, out.hex())

print()
print("TOKEN (TA 期望的 16 字节) = %s" % token.decode())
print("平台 flag (小写前缀)      = %s" % token.decode().replace("SUSCTF{", "susctf{", 1))
```

运行输出（`solve282_out.txt` 逐字；重定向文件里中文因控制台编码按 GBK 字节落盘，此处按 UTF-8 归一显示，**ASCII 回显部分一字未改**）：

```text
TA half_key @0x21b00 = b'h4lf_key_t4_rs!?'
TA iv       @0x21b10 = b'iv_2026_abcdefgh'
TA const    @0x21b20 = 21e589aa3149063d79af972c5553b710
client k3yca @0x34e50 = b'k3yca_2026_!@#$%'
Unicorn 实跑 TA 0x180 → 返回 key (x0:x1) = 030715053e3457496d426b7e3250051a
python  K3 XOR half_key          = 030715053e3457496d426b7e3250051a  一致: True
keystream E_K(IV) = 72b0dae9650f7d5349dbc85f6135d26d
=> required token = 5355534354467b6e30745f733466657d b'SUSCTF{n0t_s4fe}'
回代 AES-CTR(token) == const ? True 21e589aa3149063d79af972c5553b710
pycryptodome AES-CTR 复算 == const ? True 21e589aa3149063d79af972c5553b710

TOKEN (TA 期望的 16 字节) = SUSCTF{n0t_s4fe}
平台 flag (小写前缀)      = susctf{n0t_s4fe}
```

零依赖那一路（`exp/seusus-ctf/282-sustee/solve282_nolib.py`，S-box 由 GF(2^8) 生成 + FIPS-197 自检）运行输出（`solve282_nolib_out.txt` 逐字）：

```text
AES-128 KAT: 69c4e0d86a7b0430d8cdb78070b4c55a expect 69c4e0d86a7b0430d8cdb78070b4c55a PASS
KEY  = 030715053e3457496d426b7e3250051a
KS   = 72b0dae9650f7d5349dbc85f6135d26d
TOKEN= 5355534354467b6e30745f733466657d b'SUSCTF{n0t_s4fe}'
回代 == const : True 21e589aa3149063d79af972c5553b710
FLAG = susctf{n0t_s4fe}
```

## 最终 Flag

```text
susctf{n0t_s4fe}
```
