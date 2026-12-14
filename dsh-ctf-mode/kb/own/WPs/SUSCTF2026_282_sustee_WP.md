# SUSCTF@2026 正赛 282 «sustee»（Reverse/Hard 600）完整题解

**flag：`susctf{n0t_s4fe}`**
（TA 内部实际期望的 16 字节 token 逐字为 `SUSCTF{n0t_s4fe}`；题面要求**只把前缀小写、花括号内原样**。
平台侧已由主控提交到账 **459 分** —— 本会话未直接接触任何平台接口，全部结论来自本地真实执行回显。）

---

## 0. 题面与附件

**题面**（`exp/seusus-ctf/chal/9/282-sustee/题面.md` 逐字）：

```
# [282] sustee  (Reverse/Hard) 652分
target：trust-capsule-rs
> 提交 flag 请用小写前缀：`susctf{...}`（大小写敏感，只收小写；花括号内内容保持原样）
> 出题人：bj777
```

**附件**：`exp/seusus-ctf/chal/9/282-sustee/sustee.zip`（20,251,437 B），解开后：

| 文件 | 大小 | 说明 |
|---|---|---|
| `run.sh` / `run.bat` | 2,017 / 1,324 B | QEMU 启动脚本 |
| `flash0.img` | 8,388,608 B | TF-A(BL31) + OP-TEE(BL32) flash 镜像 |
| `Image` | 34,955,776 B | Linux 内核（Normal World） |
| `rootfs.cpio.gz` | 7,310,999 B | 根文件系统（已解到 `extracted/rootfs/`） |

`run.sh` 关键部分（**逐字**）：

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

- **必须 QEMU 7.x**：≥9 会卡在 BL31 后（BL32 永不启动）；脚本自己也带 `-no-acpi` 探测 + 版本警告。
- 串口 0 = Normal World 控制台（`root` 无密码）；串口 1 → `sw.log` = Secure World 日志。
- **本题全程没跑 QEMU**（本机 Windows/WSL 都没有 `qemu-system-aarch64`）—— 见 §5 结论：不需要。

**两个角色**（都在 rootfs 里）：

| 角色 | 路径 | 大小 |
|---|---|---|
| 客户端 | `rootfs/usr/bin/trust-capsule-rs` | 260,168 B（Rust，ELF aarch64） |
| 自定义 TA | `rootfs/lib/optee_armtz/8a1e7f3b-4c2d-4e6f-9a0b-1c2d3e4f5a6b.ta` | 236,480 B（`HSTO` 头 + **内嵌 ELF**，已抽出为 `ta_inner.elf`） |

其它 28 个 `.ta` 都是 `optee_example_*` 样例（~88–93 KB），这个 236 KB 的就是题目 TA。

---

## 1. 一句话定性

**TA 是标准的 OP-TEE 用户 TA，用的是 `libutee` 的 TEE Crypto API（`TEE_ALG_AES_CTR`），不是什么自定义密码。**

判据是三个立即数（在 TA 反汇编里 30 秒就能 grep 到）：

| 立即数 | 含义 |
|---|---|
| `0xA0000010` | `TEE_TYPE_AES`（喂 `TEE_AllocateTransientObject`） |
| `0xC0000000` | `TEE_ATTR_SECRET_VALUE`（喂 `TEE_InitRefAttribute`） |
| `0x10000210` | **`TEE_ALG_AES_CTR`**（喂 `TEE_AllocateOperation`） |

> ★ **这条推翻了侦察阶段的误判**：TA 里**确实没有 AES S-box、没有 `aese/aesd/pmull` 指令、没有 256 字节置换表** ——
> 但根因不是「自定义密码」，而是 **OP-TEE 的 AES 实现跑在 Secure World 内核（BL32）里**，
> 用户 TA 只是 `libutee` 薄封装（`TEE_CipherInit/DoFinal` 内部走 syscall）。
> **「TA 里没有 S-box」推不出「不是 AES」。**

---

## 2. 完整链条（可照抄）

### 2.1 客户端：两个 `TEEC_InvokeCommand`，输入不一样

客户端 `main` 的 PLT（从 `.rela.plt` + `.dynsym` 反查）：
`0x4cc0`=TEEC_InitializeContext、`0x4cd0`=TEEC_OpenSession、**`0x4ae0`=TEEC_InvokeCommand**、
`0x4b40`=TEEC_CloseSession、`0x4910`=TEEC_FinalizeContext。

```
0x7204  bl 0x34244                       ; argv[1] 取 &str
0x720c  cmp x1, #0x10 / b.ne → "error: token must be exactly 16 bytes (got "
0x7218  ldr q0,[x0] / 0x7228 str q0,[sp,#0x20]     ; ★ 用户 token 落在 sp+0x20
0x7234  bl TEEC_InitializeContext（context = sp+0x40，uuid 初始化）
0x7430  bl TEEC_OpenSession（UUID = 客户端 .rodata 0x35612 "8a1e7f3b-…-1c2d3e4f5a6b"）

0x7444  adrp x10,0x34000 / 0x7448 add x10,x10,#0xe50  ; → 客户端 .rodata VA 0x34e50
0x744c  mov x11, #0x500000000      ; started=0 | paramTypes=0x5  (MEMREF_INPUT)
0x7450  stp x11, x10, [sp, #0x80]  ; op.params[0].buffer = 0x34e50
0x7470  str x10(0x10),[sp,#0x90]   ; op.params[0].size   = 16
0x7490  mov w1, wzr / 0x7494 bl TEEC_InvokeCommand   ; ★ cmd0 输入 = 0x34e50（硬编码串）

0x74b4  mov x8, #0x6500000000      ; started=0 | paramTypes=0x65 (IN + OUT)
0x74c4  stp x8, x9, [sp, #0x80]    ; x9 = sp+0x20 = ★用户 token
0x74a8  str x8(0x10),[sp,#0x90]    ; params[0].size = 16
0x74ac  stp x9(sp+0x50), x8, [sp,#0xa0]   ; op.params[1] = 16B 输出缓冲
0x74e0  mov w1, #1 / 0x74e4 bl TEEC_InvokeCommand    ; ★ cmd1 输入 = 用户 token
0x7570+ 把输出缓冲按 C 串打印 → "right" / "wrong"
```

`TEEC_Operation` 布局是 `{uint32 started; uint32 paramTypes; TEEC_Param params[4];}`，
`TEEC_Param` = 16 B（`{void* buffer; size_t size;}`）。
编译器把前 8 字节（`started|paramTypes`）**打包成一个 64 位 store**：
`mov x11,#0x5_0000_0000` 读作「低 32 位 started=0，高 32 位 paramTypes=0x5」——
**看到这种常量就能一眼读出参数类型，不用逐字段猜。**

**30 秒结论**：`cmd0` 的输入是**客户端硬编码串** `k3yca_2026_!@#$%`（不是用户 token！），
`cmd1` 的输入才是用户 token。→ **key 完全已知，方程可以离线求逆。**

### 2.2 TA：建 key / 建操作（cmd0，函数 `0x240`）

```
0x244  ldr x8,[x0,#8] / cmp #0x10 / b.ne → 长度必须 16
0x260  bl 0x26b8(ptr,16)   ; → 0x2cf4 → 0x2d10 / 0x2d14 都是 ret 空桩：原样返回 (x0=ptr, x1=len)
0x264  bl 0x180            ; ★ = input[i] ^ h4lf_key_t4_rs!?[i]，i=0..15（常量在 VA 0x21b00）
                           ;   返回值按 Rust [u8;16] 走 x0:x1（函数尾 0x1f8 "ldp x0,x1,[sp]"）
0x26c  w0 = 0xa0000010     ; TEE_TYPE_AES
0x284  bl 0x11a60          ; TEE_AllocateTransientObject(TEE_TYPE_AES, 0x80, &obj)
0x2a8  w1 = 0xC0000000     ; TEE_ATTR_SECRET_VALUE
0x2b0  bl 0x11d20          ; TEE_InitRefAttribute(&attr, 0xC0000000, key16, 16)
0x2c8  bl 0x11c1c          ; TEE_PopulateTransientObject(obj, &attr, 1)
0x2d0  w1 = 0x210 / 0x2d8 movk w1,#0x1000,lsl#16   ; 0x10000210 = TEE_ALG_AES_CTR
0x2e4  bl 0x12a0c          ; TEE_AllocateOperation(&op, TEE_ALG_AES_CTR, TEE_MODE_ENCRYPT(0), 0x80)
0x2f4  bl 0x137a4          ; TEE_SetOperationKey(op, obj)
0x358  [0x29550] = op,  [0x29558] = obj
```

### 2.3 TA：校验（cmd1，函数 `0x368`）

```
0x394..0x3a8  输入 memref 长度 >= 16；输出 memref 长度 >= 6
0x3d4  adrp x0,0x21000 / 0x3d8 add x0,x0,#0xb10   ; &iv_2026_abcdefgh（VA 0x21b10）
0x3dc  mov w1,#0x10
0x3f4  bl 0x13d64(op, IV, 16)                     ; ★ TEE_CipherInit(op, IV, IVLen)
0x3fc  stp xzr,xzr,[sp] / 0x408 str x24(16),[sp,#0x28]
0x410  bl 0x41c0(sp,16) / mov x3,x0 / add x4,sp,#0x28
0x428  bl 0x13e44(op, token, 16, dst=sp, &len=16) ; ★ TEE_CipherDoFinal
0x448  add x24, x24, #0xb20                       ; &常量块（VA 0x21b20）
0x46c  ldrb w9,[x23,x8] / 0x470 ldrb w8,[x24,x8] / 0x474 cmp w9,w8 / 0x478 b.eq 0x454
0x480  拷 6 字节到输出缓冲：全等 → "right"(0x220de)；不等 → "wrong"(0x220e4)
```

指令点处的字面量（`.rodata`）：

| VA | 16 字节 |
|---|---|
| `0x21b00` | `h4lf_key_t4_rs!?` |
| `0x21b10` | `iv_2026_abcdefgh` |
| `0x21b20` | `21 e5 89 aa 31 49 06 3d 79 af 97 2c 55 53 b7 10` |
| `0x220de` / `0x220e4` | `right` / `wrong` |

### 2.4 求逆（只有 1 个分组，直接可解）

验证方程：

```
AES_128_CTR_{K}(IV)(token)[0:16]  ==  21e589aa3149063d79af972c5553b710
其中  K = k3yca_2026_!@#$%  XOR  h4lf_key_t4_rs!?     （客户端常量 XOR TA 常量）
      IV = iv_2026_abcdefgh
      输入 = 用户 16 字节 token
```

只有 16 字节 = CTR 的**第一个** counter block → 首块 keystream `= AES_ECB_Enc(K, IV)`
（**与计数器自增是大端/小端、从哪个字节进位完全无关** —— 单分组时这个约定问题自动消失）：

```
K     = 030715053e3457496d426b7e3250051a
KS    = AES_ECB_Enc(K, "iv_2026_abcdefgh") = 72b0dae9650f7d5349dbc85f6135d26d
token = 常量块 XOR KS
      = 5355534354467b6e30745f733466657d
      = "SUSCTF{n0t_s4fe}"        ← 正好 16 字节、正好是合法 flag
```

CTR 在固定 `(K, IV)` 下是双射 ⇒ 满足方程的 16 字节输入**有且仅有一个**。
得到 `SUSCTF{n0t_s4fe}`；题面要求只小写前缀 ⇒ **提交 `susctf{n0t_s4fe}`**。

> **正确性信号**：解出来的 token 正好是「16 字节 + 合法 flag 语法」，这不是巧合能凑出来的。
> 如果解出乱码，几乎一定是方向反了（密文↔明文、key↔IV、或 tap 到了错的常量）。

---

## 3. 证据链（四路互证 + 反例矩阵）

| # | 路径 | 原始回显（逐字） |
|---|---|---|
| 1 | **Unicorn 真跑 TA 的函数 `0x180`**（映射 PT_LOAD，假 LR 放未映射页触发 stop） | `Unicorn 实跑 TA 0x180 → 返回 key (x0:x1) = 030715053e3457496d426b7e3250051a`<br>`python  K3 XOR half_key          = 030715053e3457496d426b7e3250051a  一致: True` |
| 2 | pycryptodome（ECB 手算首块 + `MODE_CTR` 整链） | `keystream E_K(IV) = 72b0dae9650f7d5349dbc85f6135d26d`<br>`=> required token = 5355534354467b6e30745f733466657d b'SUSCTF{n0t_s4fe}'`<br>`回代 AES-CTR(token) == const ? True 21e589aa3149063d79af972c5553b710`<br>`pycryptodome AES-CTR 复算 == const ? True` |
| 3 | **从零实现 AES-128**（S-box 由 GF(2^8) 求逆 + 仿射变换**生成**，非抄表；FIPS-197 官方向量自检） | `AES-128 KAT: 69c4e0d86a7b0430d8cdb78070b4c55a expect 69c4e0d86a7b0430d8cdb78070b4c55a PASS`<br>`TOKEN= 5355534354467b6e30745f733466657d b'SUSCTF{n0t_s4fe}'`<br>`回代 == const : True` / `FLAG = susctf{n0t_s4fe}` |
| 4 | **OpenSSL 3.5.5（WSL）** —— 完全不同的工具链 | `wsl -e bash -lc "openssl enc -aes-128-ecb -K 030715053e3457496d426b7e3250051a -nopad -nosalt -in iv.bin"`<br>→ `72b0dae9650f7d5349dbc85f6135d26d`<br>`openssl-derived keystream : 72b0dae9650f7d5349dbc85f6135d26d`<br>`XOR  -> ascii            : SUSCTF{n0t_s4fe}`<br>`platform flag (lower pfx): susctf{n0t_s4fe}` |

**反例矩阵**（主动找反驳，全部失败 ⇒ 结论稳）：

| 试探 | 原始回显 | 判定 |
|---|---|---|
| 小写 token 代进方程 | `SUSCTF{n0t_s4fe} -> 21e589aa3149063d79af972c5553b710 ==const? True`<br>`susctf{n0t_s4fe} -> 01c5a98a1169063d79af972c5553b710 ==const? False` | **机器要的是大写**；小写只用于平台提交（题面明说这句话）。两者不是一回事，不矛盾 |
| 32 个单字节变异（`^1` / `^0x20`） | `32 个单字节变异命中数 = 0 (应为 0)` | **唯一性成立** |
| 换 8 种 CTR 约定 / 密钥组合 | 主张的那条：`block0 = E_K(IV) [主张] -> b'SUSCTF{n0t_s4fe}' printable=True flagshape=True`<br>其余 7 条**全部** `printable=False flagshape=False`，例如<br>`E_K(IV BE +1) -> b'J=\xf1\x87q\x81/\xf6\x83\xe0\xf7"NM7T'`<br>`E_K(IV LE +1) -> b'$\xfc\x1fA\x8f\xb1V:\x17H\xf4\x03\x1d\xa6a\x9e'`<br>`E_K(IV[:12]\|\|0) -> b'yb\x85\x03H\xe6\xad\x9d\xbb+\xe0N7\x93\x00g'`<br>`ks=AES_ECB(cli,iv)（丢 half_key）-> b':r\x1c\x02ux)\xc4\x15\xf2\x11\x9e\x02\xcd\x167'`<br>`swap: E_IV(K) as ks -> b'\x8b \xcc\xed\xaf>\xd79\x8b\x0b\xb4\xe6\t\xb5=\xf1'` | **没找到反例**；CTR 首块 = `E_K(IV)` 被 8 路排除法反证坐实 |

**落盘**：`exp/seusus-ctf/282-sustee/` 下 `SOLUTION.md`、`verify.md`、`FINAL_EVIDENCE.md`、
`solve282.py` / `solve282_out.txt`、`solve282_nolib.py` / `solve282_nolib_out.txt`、
`full_disasm.txt`（TA 全 31,334 条指令）、`cli_disasm.txt`（客户端全量）、
`re1.py`/`re2.py`/`re3.py`/`re_cli.py`/`re_cli2.py`。

---

## 4. 踩坑（重点）

1. **「TA 里没有 AES 表/指令 ⇒ 是自定义密码」是误判**（本题最大的坑）。
   侦察脚本三路排除全 0：标准 S-box/逆 S-box/Te0/Td0 常量表 → 0 处；
   `aese/aesd/aesmc/aesimc/sha256h/sha1c/pmull` → 0 处；256 字节置换表 → 0 处。
   于是写下「是自定义密码，得硬逆算法结构（SPN 轮数/密钥调度）」。
   **根因**：OP-TEE 用户 TA 链接 `libutee`，`TEE_ALG_AES_*` 的真实现在 **OP-TEE core（BL32）**里。
   ⇒ 修正规则：**先 grep `TEE_*` 立即数（`0xA0000010`/`0xC0000000`/`0x10000x10`），再谈算法结构。**
   代价：把题推向了一条注定烧时间的路。

2. **把「比对面」当密文解 —— 方向全反**（前人 30+ 组尝试全废）。
   TA 里 key/iv 后面紧跟一个 16 字节高熵块 `21e589aa…b710`，很自然被当成「胶囊密文」，
   于是穷举 `AES-128/192/256 × CBC/ECB × {half, iv, half‖iv, iv‖half, half‖half} × {iv, 各种零}`
   → 全无可打印明文。
   **真相**：这块常量只出现在 `ldrb/cmp/b.eq` **比较循环**里，从不作为 `TEE_CipherInit/DoFinal` 的输入
   ⇒ 它是 `CipherDoFinal` 输出的**判据（比对面）**，真正的输入是**用户 token**、
   真正的 key 来自**客户端硬编码串**。
   ⇒ 规则：**先确认数据流方向（谁是输入、谁是判据），再动手解密。**

3. **`h4lf_key_t4_rs!?` 这个字符串名在骗人**：名字写 "half key"，暗示 `key = half ‖ token`（AES-256 式）。
   实际是 `key = 客户端常量 XOR half`，token 只是**被加密的明文**。
   ⇒ **字符串名是出题人写的，不是规格。**

4. **TA 被 strip 了**：`.dynsym` 只有 3 条（且全 UNDEF）、没有 `.symtab`。
   只能靠 **ADRP 交叉引用 + 数据流**，不能靠符号名。
   两个具体技巧：
   - **ADRP 交叉引用扫描必须带 lookahead**：编译器常写成 `adrp Xd,page` …（隔 1–3 条）… `add Xd,Xd,#imm`。
     只匹配「下一条就是 ADD」会漏掉一半（本题 `0x21b20` 的引用就在 `adrp` 之后第 3 条）。
   - 解析 `.rela.dyn`（307 条，全是 `R_AARCH64_RELATIVE`=1027，`r_addend` 直接就是 `.rodata` 的 VA）
     ⇒ 一眼拿到「这个 TA 引用了哪些字符串」。
   另注：`.ta_head` 里的 uuid 字节序与磁盘文件名**相反**（`3b7f1e8a…` ↔ `8a1e7f3b-…ta`），不是异常。

5. **cpio 解包：目录条目不带尾部 `/`** —— 必须按 cpio 头的 `mode` 字段（`hdr[14:22]`）判类型；
   否则目录会被写成 0 字节文件，后续 `makedirs` 直接 `FileExistsError`。
   （另外 PowerShell 读写 Python 源码会按 ANSI 破坏中文注释，改脚本一律用编辑工具。）

6. **别用管道截断 Python 输出**：`| Select-Object -First N` 会 broken pipe，把解包循环打断、只写一半文件。

---

## 5. 结论：这题不需要 QEMU

- 密码学在 Secure World 核里，但**输入与 key 全能从静态字节推出**，方程可直接离线求逆。
- 真正需要真机的只有**跨 Secure World syscall 边界**的那一小段；边界两侧的纯计算都能
  用「**Unicorn 只跑那一个函数** + python 复算」覆盖。本题 1 秒跑完。
- 推广：固件/TA 类题先问「**哪一段是真的必须真机**」——答案往往是「很少」，
  那就不必去装 QEMU 7.x、更不必伺候「≥9 卡在 BL31」。
- 唯一缺口：**没跑真机回显**（本机无 `qemu-system-aarch64`）。补法：WSL 装 QEMU **7.x** 跑 `run.sh`，
  串口 0 执行 `trust-capsule-rs SUSCTF{n0t_s4fe}` 应打印 `right`。
  **平台回显已由主控提交补上（459 分到账）。**

---

## 6. 可复用手法（抄这段就够）

### 6.1 ★ OP-TEE 用户 TA 的 30 秒判据

反汇编里 grep 这几个立即数（都是 `mov w0,#imm` + `movk w0,#hi,lsl#16` 形态）：

| 常量 | 含义 |
|---|---|
| `0xA0000010` | `TEE_TYPE_AES`（→ `TEE_AllocateTransientObject`） |
| `0xA0000000` / `0xA0000001` | `TEE_TYPE_GENERIC_SECRET` / `TEE_TYPE_HMAC_MD5` |
| `0xC0000000` | `TEE_ATTR_SECRET_VALUE`（→ `TEE_InitRefAttribute`） |
| `0x10000010 / 0x10000110 / 0x10000210 / 0x10000310` | `TEE_ALG_AES_ECB / CBC / **CTR** / CTS`（NOPAD） |
| `0x30000110` | AES-CBC-PKCS5 |

配套调用骨架：

```
TEE_AllocateTransientObject(type, maxbits, &obj)
  → TEE_InitRefAttribute(&attr, 0xC0000000, buf, len)
  → TEE_PopulateTransientObject(obj, &attr, 1)
  → TEE_AllocateOperation(&op, alg, mode, maxbits)
  → TEE_SetOperationKey(op, obj)
… 另一侧：TEE_CipherInit(op, IV, IVLen) → TEE_CipherDoFinal(op, src, srcLen, dst, &dstLen)
```

**见到这套就立刻知道：算法是白盒已知的（ECB/CBC/CTR/CTS + 分组长度），别去逆「自定义密码」。**

### 6.2 从客户端反查 `TEEC_Operation` 打包值

- 先建 **PLT 名字表**：解析 `.rela.plt` + `.dynsym` → 「GOT 槽 ↔ 符号名 ↔ PLT stub 地址」，
  然后 `grep "bl 0x<stub>"` 就找到了所有 `TEEC_InvokeCommand` / `TEEC_OpenSession` 调用点。
- `TEEC_Operation = {uint32 started; uint32 paramTypes; TEEC_Param params[4];}`，
  `TEEC_Param` 16 B。编译器常把前 8 字节打包成**一个 64 位 store**：
  `mov x11,#0x5_0000_0000` = `started=0 | paramTypes=0x5`（低 32 位 started、高 32 位 paramTypes）。
  看到 `0x5_0000_0000` / `0x65_0000_0000` 就是「一个 IN memref」/「IN+OUT memref」。
- **这一步是本题的胜负手**：它揭穿了「cmd0 传的是用户 token」这个直觉假设，
  实际 cmd0 传的是客户端里的硬编码串 → key 已知 → 全部离线可解。

### 6.3 CTR 单分组求逆

只加密 16 字节 ⇒ 只用 counter block #0 ⇒ `keystream = AES_ECB_Enc(K, IV)`。
**计数器自增约定（大端/小端、从哪个字节进位）在单分组时完全无关** —— 省掉一整类「实现细节考古」。
`明文 = 密文 XOR AES_ECB_K(IV)`。

### 6.4 结果形状当作正确性信号

解出的东西**正好是「16 字节 + 合法 flag 语法」** ⇒ 比任何自检都强的正确性信号。
反过来说：解出乱码时不要加自检硬凑，先回头查方向（密文↔明文、key↔IV、tap 错常量）。

### 6.5 平台口径

同一个 CTF 里 280 是 `susctf{...}`、281 是 `SUSCTF{...}`、本题机器要 `SUSCTF{...}` 而题面要 `susctf{...}`
⇒ **不要按直觉统一大小写，读题面那句话**（本题：「只收小写；花括号内内容保持原样」）。

---

## 7. 一句话结论

TA 用 `TEE_ALG_AES_CTR`，key = 客户端硬编码串 `k3yca_2026_!@#$%` XOR TA 里的 `h4lf_key_t4_rs!?`，
IV = `iv_2026_abcdefgh`；校验 = 「用户 token 的 CTR 密文 == 常量块 `21e589aa…b710`」，
单分组求逆得唯一解 → **`susctf{n0t_s4fe}`**。

**flag：`susctf{n0t_s4fe}`**
