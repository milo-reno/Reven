# SUSCTF@2026 正赛 280 «suslogin»（Reverse/Easy 400）完整题解

**flag：`susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}`**（提交用小写前缀；已到账 200 分）

## 0. 一句话定性

APK 里的 JNI 库 `libnative-lib.so` 用了**非教科书 TEA**：解密循环的 sum 从 `2δ` 起步、
**每轮 `+= 2δ`**、共 **32 轮**，实际用到的是 `2δ,4δ,…,64δ` 而不是教科书的 `δ,2δ,…,32δ`；
判据是机器码里的立即数 **`0x3c6ef372 == 2 × 0x9e3779b9`**（教科书 δ）。
按教科书 TEA 去解 `PWD_CIPHER` 只会得到不可打印串 —— 必须反过来，解满足
`TEA_encrypt(P, 2δ..64δ) == PWD_CIPHER` 的明文 P。

## 1. 题面与附件

* 题号/分值：**280 suslogin，Reverse/Easy，400 分**（出题人 bj777）
* 题面原文（仅两行）：

  ```
  # [280] suslogin  (Reverse/Easy) 400分

  ezlogin
  ```

  另有格式说明：「提交 flag 请用小写前缀：`susctf{...}`（大小写敏感，只收小写；花括号内内容保持原样）」
* 附件：`EasyLogin.apk`，**21184 字节**
  * 本题取用路径：`exp/seusus-ctf/chal/9/280-suslogin/EasyLogin.apk`
  * 解包后仅 4 个 Java 类 + 3 个 ABI 的 native 库：

    | 成员 | 大小 | 作用 |
    |---|---|---|
    | `classes.dex` | 4816 | `MainActivity` / `AccountCheck` / `CryptoConfig` |
    | `lib/x86_64/libnative-lib.so` | 5832 | **本题主战场**（带 `.symtab`，符号未剥离） |
    | `lib/arm64-v8a/libnative-lib.so` | 6160 | 同逻辑、另一套编译器产物（交叉验证用） |
    | `lib/armeabi-v7a/libnative-lib.so` | 4592 | 32 位 ELF，已剥离符号 |
    | `res/layout/activity_main.xml` | 1528 | 两个 EditText + Button + TextView |

## 2. Java 层：三分钟读完的骨架

`MainActivity.onLogin()`（jadx 反编译，`classes.dex`）：

```java
String user = etUser.getText().toString();
String pass = etPass.getText().toString();
boolean z1 = AccountCheck.check(user);            // 账号校验
boolean z2 = nativeCheckPassword(pass);           // 口令校验（JNI）
if (!z1 || !z2) { tvResult.setText("Login failed"); return; }
tvResult.setText("SUSCTF{" + md5Hex(user + pass) + "}");   // ← flag 生成方式
```

**结论先行：flag 不是被藏起来的常量，而是 `md5Hex(user + pass)`。**
所以整道题的实质是「求出让两条校验同时为真的 `user` 与 `pass`」，两个值都是 16 字节级别的小空间。

`AccountCheck.check()` 与 `CryptoConfig`：

```java
public static final byte[] ACCOUNT_CIPHER = {73,121,73,-55,113,-31,40,-39,-15,-71,-103,-95};
public static final int ROT = 3;
public static final int XOR_KEY = 90;

// check(user): 每个字节 b -> i2 = (b ^ 90) & 0xff; 要求 ROTL8(i2, 3) == ACCOUNT_CIPHER[i]
```

`nativeCheckPassword` 是 `public static native`，`System.loadLibrary("native-lib")` 装载。

## 3. 完整推导链（可照抄）

### 第 1 步：逆 `AccountCheck` 得 username

`check` 是逐字节独立变换，直接取逆即可：`user[i] = ROTR8(ACCOUNT_CIPHER[i], 3) ^ 90`。

```python
ACCOUNT_CIPHER = [73,121,73,-55,113,-31,40,-39,-15,-71,-103,-95]
rotr8 = lambda v,n: ((v>>n) | (v<<(8-n))) & 0xFF
username = bytes(rotr8(c & 0xFF, 3) ^ 90 for c in ACCOUNT_CIPHER)
# -> b'susctf_admin'
```

**username = `susctf_admin`**（12 字节）。

### 第 2 步：从 `.so` 里取出密钥与目标密文

`libnative-lib.so` **没剥符号**，`TEA_KEY` / `PWD_CIPHER` 都在 `.symtab` 里，两者相邻：

```
0000000000000570 g  O .rodata  16  TEA_KEY
0000000000000580 g  O .rodata  16  PWD_CIPHER
```

```
0x570: 54 45 41 6b 65 79 5f 53 75 73 43 54 46 32 36 21   "TEAkey_SusCTF26!"
0x580: 56 68 c8 6e cb e8 c9 bc 65 c2 d6 95 14 b0 db cc   PWD_CIPHER
```

* `TEA_KEY = "TEAkey_SusCTF26!"` → 4 个小端 u32：`0x6b414554, 0x535f7965, 0x54437375, 0x21363246`
* `PWD_CIPHER = 5668c86ecbe8c9bc65c2d69514b0dbcc`

> **易踩的边界坑**：字符串常量在 `.rodata` 里是**连排**的，`"TEAkey_SusCTF26!"` 后面紧跟 `PWD_CIPHER` 的首字节 `56 68`（`Vh`）。第一眼看 `strings` 会以为 key 是 `TEAkey_SusCTF26!Vh`（17 字节）。**以符号大小为准（16）**，别按「读到下一个可打印串为止」切。

### 第 3 步：精读 native 校验逻辑

`Java_com_susctf_easylogin_MainActivity_nativeCheckPassword`（x86_64，`0x4740` 起，共 `0x17a`）：

```
4740  push rbp / push r15..rbx / sub rsp,0x10
474c  test rdx,rdx ; je 0x48a7            ; jstring 为 NULL 直接 false
4766  call [rax+0x548]                    ; GetStringUTFChars(env, jstr, 0)
476c  test rax,rax ; je 0x48aa
4775  mov r12,rax ; mov rdi,rax
477b  call strlen@plt
4780  cmp rax,0x10 ; jne 0x4895           ; ★ 口令长度必须 == 16
478a  movups xmm0,[r12] ; movaps [rsp],xmm0   ; 16 字节拷到栈缓冲（原地）
479f  call [rax+0x550]                    ; ReleaseStringUTFChars
47a5  mov rax,[rip+0x42fc]                ; -> GOT 槽 0x8aa8 = TEA_KEY
47ac  mov r8d,[rax]   ; k0
47af  mov r9d,[rax+4] ; k1
47b3  mov r10d,[rax+8]  ; k2
47b7  mov r11d,[rax+0xc]  ; k3
47bb  mov rdx,[rsp]                       ; v0|v1 两个 8 字节块
...                                       ; ↓ 两段结构相同的 TEA 循环
47c6  mov ebx,0x20                        ; ★ 32 轮
47cb  mov eax,0x3c6ef372                  ; ★★ sum 初值 = 0x3c6ef372 = 2*delta
47d0  ...（轮函数）...
4802  add eax,0x3c6ef372                  ; ★★ 每轮 sum += 0x3c6ef372 = 2*delta
4807  add ebx,-1 ; jne 0x47d0
480c  shl rdi,0x20 ; or rax,rdi ; mov [rsp],rax     ; 写回高 32 位/低 32 位
4819  mov rdi,[rsp+8]                     ; 第二块，独立再来一遍
4825  mov ebx,0x20 ; 482a mov eax,0x3c6ef372 ; ... ; 4862 add eax,0x3c6ef372
487a  movdqa xmm0,[rsp]
487f  mov rax,[rip+0x422a]                ; -> GOT 槽 0x8ab0 = PWD_CIPHER
4886  pxor xmm0,[rax]                     ; ★ 与 PWD_CIPHER 异或
488a  ptest xmm0,xmm0 ; sete r15b          ; 全等则 true
48aa  mov eax,r15d ; ... ; ret
```

单块轮函数的语义（与标准 TEA 逐字同构）：

```
v1 -= ((v0<<4)+k0) ^ (v0+s) ^ ((v0>>5)+k1)
v0 -= ((v1<<4)+k2) ^ (v1+s) ^ ((v1>>5)+k3)
s  += 2*delta            ; 下一轮
```

（`rax` 里的 sum 被交替用作 `s`：`lea esi,[rcx+rax]` 与 `lea ebp,[rax+rdx]`，即两个式子里都是同一个 `s`。）

**逻辑总结**：`strlen(pass) == 16` → 用密钥 `TEAkey_SusCTF26!` 对 16 字节**原地** TEA 解密 →
结果与 `PWD_CIPHER` 逐字节比较 → 全等返回 true。

### 第 4 步：反解 password —— 关键一步

因为校验是「解密后 == PWD_CIPHER」，所以**出题人手上的密文 `PWD_CIPHER` 就是出题人加密端对真实口令加密的产物**。
于是口令 P 满足：

```
TEA_encrypt(P, sums = 2δ,4δ,6δ,…,64δ) == PWD_CIPHER
```

用与解密端**完全一致的调度**求逆即可（对同一调度加密就是解密的逆）：

```python
M, DELTA = 0xFFFFFFFF, 0x9E3779B9
K = [0x6b414554, 0x535f7965, 0x54437375, 0x21363246]
CT = bytes.fromhex("5668c86ecbe8c9bc65c2d69514b0dbcc")
SUMS = [(2*i*DELTA) & M for i in range(1, 33)]      # 2δ,4δ,…,64δ

def dec_inv(v0, v1, k, sums):                        # 加密的逆
    for s in reversed(sums):
        v1 = (v1 - ((((v0<<4)+k[2]) & M) ^ ((v0+s) & M) ^ ((v0>>5)+k[3]) & M)) & M
        v0 = (v0 - ((((v1<<4)+k[0]) & M) ^ ((v1+s) & M) ^ ((v1>>5)+k[1]) & M)) & M
    return v0, v1

password = b"".join(struct.pack("<2I", *dec_inv(*struct.unpack_from("<2I", CT, off), K, SUMS))
                    for off in (0, 8))
# -> b'P@$$w0rd_Tea2026'
```

**password = `P@$$w0rd_Tea2026`**（正好 16 字节，全可打印 —— 这既是长度约束的必然，也是「解对了」的第一印象）。

### 第 5 步：算 flag

flag = `md5Hex(username + password)`：

```
md5("susctf_adminP@$$w0rd_Tea2026") = 85a1fa0c58991d4d1f4ed3c8941d4fbe
```

```
susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}
```

## 4. 证据链（全部落盘，可复核）

### 证据 1（最强）：真实原生代码执行

不靠「我读懂了汇编」这类自证，而是**把真实的 `libnative-lib.so` 跑起来**（Unicorn 模拟
`nativeCheckPassword` 的解密段 `0x47a5 → 0x488a`），喂入解出的口令，看它是否吐出 `PWD_CIPHER`：

```
$ python emu_definitive.py "P@$$w0rd_Tea2026"
candidate input: b'P@$$w0rd_Tea2026'
[+] reached ptest
REAL code output (buf)  : 5668c86ecbe8c9bc65c2d69514b0dbcc
PWD_CIPHER              : 5668c86ecbe8c9bc65c2d69514b0dbcc
match: True
```

`match: True` ⇒ `pxor` 结果为 0 ⇒ `ptest` 置 ZF ⇒ `sete r15b` ⇒ **校验函数返回 true**。
即：这道题的原生校验代码**真的接受** `P@$$w0rd_Tea2026`。回显见 `evidence_emu_accept.txt`。

### 证据 2：加解密往返逐字节相等 + 端到端复算

`verify_flag.py` 从 APK 起算重做全链，每条都 `assert`：

```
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

ALL ASSERTIONS PASSED      (EXIT=0)
```

回显见 `evidence_verify.txt`。

### 证据 3：口令唯一性（排除「凑巧可打印」）

把「步长 2δ」这一族的**合理变体全试一遍**（起始 `0δ..5δ` × 轮数 `30/31/32/33`，共 24 种），
统计哪些能给出全可打印的 16 字节：

```
printable plaintexts across step-2d schedules (start_mult, rounds, pw):
   starts 2*d, rounds=32 -> b'P@$$w0rd_Tea2026'

total printable: 1 out of 24 schedules
```

**24 选 1，且命中值语义自然**（`P@$$w0rd_Tea2026` = "P@$$w0rd" + "Tea" + "2026"），
排除了「随机撞出可打印」的可能。回显见 `evidence_uniqueness.txt`。

### 证据 4：两个 ABI 交叉验证

`x86_64` 与 `arm64-v8a` 两个产物是**不同编译器**编的，但两边的 `TEA_KEY` / `PWD_CIPHER`
**完全相同**，且循环结构一致，说明我的解读不是某一套 codegen 的偶然：

```
x86_64       TEA_KEY=b'TEAkey_SusCTF26!'  PWD_CIPHER=5668c86ecbe8c9bc65c2d69514b0dbcc
arm64-v8a    TEA_KEY=b'TEAkey_SusCTF26!'  PWD_CIPHER=5668c86ecbe8c9bc65c2d69514b0dbcc
```

arm64 的 sum 增量是显式的一条 `add w15,w15,w22`，而 `w22 = 0x3c6ef372` 一眼可见，
比 x86 的 `add eax,imm32` 更直观 —— **多 ABI 对照是读 TEA 变体最省力的手段**。

## 5. 踩坑（本题最值得记的部分）

### 坑 1（代价最大）：Unicorn 按**文件偏移**映射整 ELF → 假阳性

我第一版模拟器图省事，直接把整个 `.so` 文件从 `vaddr 0` 开始 `mem_write(0, data[:0x10000])`，
然后从 `0x4778` 跑。结果它「成功」跑完并输出：

```
buf compared vs PWD_CIPHER: 5668c86ecbe8c9bc65c2d69514b0dbcc
PWD_CIPHER               : 5668c86ecbe8c9bc65c2d69514b0dbcc
EQUAL: True          ← 假的！
```

这看起来像「模拟器确认校验通过」，**完全是假成功**。两个致命细节：

1. **`.text` 的 `file offset ≠ vaddr`**。本例 `.text` 是 `fileoff 0x6d0` / `vaddr 0x46d0`。
   按偏移映射后，`0x47a5` 处的指令其实读到了**未初始化的零字节**，代码根本没进循环。
   识别特征：① 循环体只执行 1 次、trace 里**没有反向跳转**；
   ② 遇到 `UC_ERR_INSN_INVALID`；③ 缓冲区前后**一字未变**。
   最阴的是 ③ —— 缓冲没变意味着 `buf` 仍是最初写入的 `CIPHER`，于是 `buf == PWD_CIPHER`
   天然成立，`pxor` 结果为 0，给出**看似铁证的假阳性**。

2. 修正后立刻暴露真情况：真机代码算出的输出与我的模型**不一致**：

   ```
   REAL code output (buf)  : 599732a70b23047124eeccb26557fa07
   PYTHON model output     : 37eb75085b298e8338c5756831a2ce08
   MODEL == REAL: False
   ```

   **这一条 diff 才是本题的转折点** —— 它证明「按教科书 TEA 解 `PWD_CIPHER`」这条路走错了。
   顺着它把模型改成 `sum = 2δ 起步、每轮 += 2δ`，`MODEL == REAL` 立刻为真，
   再照此反解就得到了可打印口令。

> 通用判据（见 §6）：**模拟器的输出如果「正好等于输入」，先怀疑映射错了，而不是先庆祝。**
> 正确做法是解析 ELF section header，把**每个 section 写到它自己的 `addr`**，而不是整文件按偏移铺。

同一条路上另外两个小坑（一并记下，省得下次再撞）：

* **PLT 的 GOT 槽在重定位前全是 0**：`strlen@plt` 一跳就跳到地址 0。要按 `.rela.plt` / `.rela.dyn`
  手工把 GOT 槽填上（或塞 stub）。
* **`rbx` 是 `JNIEnv*`，要两层解引用**：`[rbx]` 才是 `JNINativeInterface*`，
  `[[rbx]+0x548]` = `GetStringUTFChars`、`+0x550` = `ReleaseStringUTFChars`。
  只想验证纯算法时**直接跳到 JNI 调用之后**（本例 `0x47a5`）、手工摆好 `[rsp]` 缓冲和 `rbx/rdx`，
  比搭一整套 JNI stub 省得多。另外 stub 若用 `add rax,6` 修返回地址会**污染 `rax`**，
  后面 `cmp rax,0x10` / `test rax,rax` 会走错分支；且 `je rel32`（6 字节）与 `jne rel8`（2 字节）
  长度不同，「`xor [rsp],delta` 翻分支」的写法必须把 delta 算准。

### 坑 2：对「最后一轮 sum」做 32 位暴力 + 可打印过滤，为什么无效

思路听起来很合理：轮函数只依赖当轮的 `s`，所以把最后一轮的 `s32` 当 32 位未知量穷举，
再用「明文必须全可打印」筛出唯一解。写了个 C 程序（`brute2.c`，`gcc -O2`）跑，结果：

```
HIT inc=delta s1=00a2f8ef pw=-Uk'5wsl]vT~f".l
HIT inc=delta s1=014143ae pw=KcWAA)eT,(w-'a./
HIT inc=delta s1=017028dc pw=Ayiw#sBv,w00-59L
HIT inc=delta s1=01d02cb9 pw=w6BCy%|/"(Z7\rss
HIT inc=delta s1=0361773f pw=b4i~A)uCU^=Wp~{$ ...
```

**前几百个候选就凑出一堆「全可打印」的 16 字节垃圾**。原因是组合算术：

* 两个 8 字节块各只提供 **64 位**约束，合起来 128 位；
* 而「全可打印」的 16 字节明文有 **95¹⁶ ≈ 4.4 × 10³¹** 种。

约束数远小于解空间维度 ⇒ **几乎所有候选都能凑出可打印明文**，「可打印」这个过滤器
在 16 字节尺度上**没有任何筛选力**。这类「检查某个 16 字节值像不像口令」的暴力注定发散。

**正确姿势**：不要放开 sum 自由穷举，而是把搜索限制在**出题人可能写出来的有限调度族**里
（起始 `k·δ`、步长 `j·δ`、轮数 ∈ {8,16,32,64}、加/减方向），逐族做**加解密往返验证**，
用「唯一性 + 语义自然」定位。本案 24 种调度里恰好只有 1 种给出可打印明文（见证据 3）。

（另外试过 z3 直接解「16 字节全可打印口令」：32 轮 TEA × 2 块的位向量约束下
300000 ms 超时仍返回 `unknown`，位向量 + 非线性移位在 32 轮量级上太难，别在这烧时间。）

### 坑 3：`objdump` 反汇编 arm64 直接失败

MinGW 的 `objdump -d` 对 arm64 `.so` 只报 `can't disassemble for architecture UNKNOWN`。
改用 `ctf-venv` 的 **capstone**（`CS_ARCH_AARCH64` + `CS_MODE_ARM`），自己解析 ELF section
再 `md.disasm`。

（附带一条环境坑：MinGW `gcc` 报 `cannot find crt2.o` —— 其真实安装路径含非 ASCII 用户名
`C:\Users\幺零零\…`，sysroot 解析失败。把 `mingw64` 整目录复制到纯 ASCII 路径后编译正常。）

### 坑 4：字符串常量连排导致的 key 切片错位

见 §3 第 2 步的提示框：`strings` 会把 `TEA_KEY` 和紧跟其后的 `PWD_CIPHER` 首字节连成一行，
容易误判 key 长度。**以符号表里的 size（16）为准**。

## 6. 可复用手法

### 手法 A：「符号错位型假阳性」的通用判据 —— 模拟/插桩输出的三项体检

当用模拟器（Unicorn/QEMU）或插桩去验证逆向结论时，**先怀疑自己的内存布局**，再庆祝结果。
以下任一出现即高度可疑，必须先排除映射问题：

1. **输出恰好等于输入**（尤其「缓冲区一字未改」）。这是最高危的假阳性形态 ——
   因为后续比较天然成立，会给出「完全吻合」的假铁证。体检方式：
   在比较前**打印缓冲区内容**，确认它真的被写过了。
2. **控制流异常**：循环体只执行 1 次、trace 里没有反向跳转、执行指令数远少于预期。
3. **`UC_ERR_INSN_INVALID` 或跳到 0 附近**：多为 PLT/GOT 未重定位，或代码段没被正确加载。

根因通常是 **`file offset ≠ vaddr`**（本例 `.text`：`0x6d0` vs `0x46d0`）。
**纪律**：`readelf -S` / 解析 section header，把**每个 section 写到它自己的 `addr`**，
并在跑之前做一次**自检锚点** —— 例如断言「`vaddr 0x4740` 处的字节是 `0x55`（`push rbp`）」。
一个字节的锚点断言，能省掉上面那半小时的假成功。

### 手法 B：TEA 变体枚举框架

遇到自定义/魔改 TEA（判据：出现 `((v<<4)+k0) ^ (v+s) ^ ((v>>5)+k1)` 这一形状），
按下面 6 个自由度做小规模枚举，**永远优先相信机器码里的立即数**：

| 自由度 | 取值范围 | 本案取值 |
|---|---|---|
| sum 初值 | `k·δ`，k ∈ 0..33 | **2δ**（`mov eax,0x3c6ef372`） |
| sum 步长 | `±j·δ`，j ∈ 1..4；或 1 / 0 | **+2δ**（`add eax,0x3c6ef372`） |
| 轮数 | 8 / 16 / 32 / 64 | **32**（`mov ebx,0x20`） |
| 方向 | 加密（`+=`）/ 解密（`-=`） | 解密端 `+=`（非标准） |
| key 字数序 | 4! 排列 × 小端/大端 | 小端顺序 |
| 分块 | 两块独立跑同一调度 / CBC 串联 | **两块独立**（`[rsp]`、`[rsp+8]` 各自一遍） |

**立即数速查**：看到 `0x9e3779b9` = δ（教科书）；`0xc6ef3720` = 32δ（教科书解密初值）；
**`0x3c6ef372` = 2δ**；`0x7bde6e72` = 3δ —— 后两个出现就说明 δ 被乘过，**这是本题的开关**。
arm64 上还会出现 `mov w15,#0xf372` + `movk w15,#0x3c6e,lsl #16` 这种**分两条立即数拼**
的写法，不熟悉会误读，需按 `movk` 拼接。

**方向的判断技巧**：不要靠「加密都是 `+=`」的直觉。本案解密端用的是 `+=`（相当于
「加密的逆」被写成了「另一个方向的加密」）。**唯一可靠的判据是往返一致性**：
选定调度后，`dec(enc(P)) == P` 与 `enc(dec(C)) == C` 必须同时成立。

### 手法 C：口令/明文类题目的验证三段式

对「已知密文 + 已知算法，求口令」这类题，解出来之后用三段式自证，缺一不可：

1. **往返**：把解出的明文重新加密，必须**逐字节等于**原密文（本案 `TEA_enc(password) == PWD_CIPHER`）。
2. **真机执行**：让**真实二进制**跑一遍并接受该输入（本案 Unicorn 跑真 `.so` → `match: True`）。
   这一步把「我理解对了算法」升级为「程序确实接受」，是反证不了的证据。
3. **唯一性**：在算法的**合理变体族**里，只有这一个解满足「格式合法」（本案 24 选 1）。
   它排除的是「可打印只是碰巧」。

只做第 1 步容易在「变体选错但自洽」时自欺；只做第 3 步则可能被噪声误导（见坑 2）。

## 7. 结论

`MainActivity` 的 flag 是 `md5Hex(user + pass)` 直接拼出来的，两个输入都是可逆小空间：
`AccountCheck` 逆 ROTR3+XOR90 得 `susctf_admin`；native 层对 16 字节做**非教科书 TEA**
（`sum = 2δ` 起步、每轮 `+= 2δ`、32 轮）后与 `PWD_CIPHER` 比较，反解得
`P@$$w0rd_Tea2026`，且该口令在真实 `.so` 上实测通过。

**flag：`susctf{85a1fa0c58991d4d1f4ed3c8941d4fbe}`**

## 8. 复现

```
$ cd exp/seusus-ctf/280-suslogin
$ python verify_flag.py                              # 端到端，ALL ASSERTIONS PASSED
$ python emu_definitive.py "P@$$w0rd_Tea2026"        # 真机模拟，match: True
$ python uniqueness_check.py                         # 24 选 1
```

产物目录：`exp/seusus-ctf/280-suslogin/`

| 文件 | 作用 |
|---|---|
| `verify_flag.py` | 最终验收：自 APK 重算 username/password/flag，逐条 assert |
| `emu_definitive.py` | 最强证据：Unicorn 跑真实 `.so` 的 `nativeCheckPassword` |
| `sched2.py` / `uniqueness_check.py` | 调度族穷举与唯一性检验 |
| `compare_arch.py` / `recheck_disasm.py` / `disasm/` | 反汇编与 x86_64↔arm64 对照 |
| `brute2.c` / `brute_sum.c` | 走不通的暴力尝试（保留为死路证据） |
| `evidence_emu_accept.txt` / `evidence_verify.txt` / `evidence_uniqueness.txt` | 证据回显（逐字） |
| `evidence.md` / `README.md` | 证据索引 / 产物说明 |
