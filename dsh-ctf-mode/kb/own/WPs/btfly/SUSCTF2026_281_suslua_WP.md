# [SUSCTF@2026 281] suslua — Writeup

## 题目与已知条件

- **题号 / 名称 / 分类 / 难度 / 分值**：281 suslua / Reverse·Medium / 600（平台动态分值 `score_rule = {initial: 600, minimum: 300, decay: 25}`；题面页快照显示 411 分，收题时平台记录 `score = 300`）
- **赛事 / 平台**：SUSCTF@2026 正赛（ctf.seusus.com，`game_id = 9`）；队伍 Lucifer / `team_id = 239`
- **出题人**：bj777
- **授权目标 / 附件**：`exp/seusus-ctf/chal/9/281-suslua/suslua.zip`（98833 B，SHA-256 `1b5b6410…9934`）解出两个文件：
  - `exp/seusus-ctf/281-suslua/blackloader` — 224776 B，Mach-O 64-bit ARM64 可执行文件，SHA-256 `8c3715c2…7a83`
  - `exp/seusus-ctf/281-suslua/flagcheck.lpak` — 2994 B，自研 `LPK\x01` 容器，SHA-256 `4a45f6e3…285e`
- **题面原文**（逐字）：

  > `./blackloader flagcheck.lpak <输入>`
  >
  > 提交 flag 请用小写前缀：`susctf{...}`（大小写敏感，只收小写；花括号内内容保持原样）
  >
  > 出题人：bj777

- **Flag 格式要求（本题最大的坑，281/282 同款）**：二进制内部的 `MAGIC_HEAD` 是**大写** `SUSCTF{`，把 `susctf{...}` 喂给真字节码得到 `WRONG`；但**平台提交只收小写前缀**。两件事必须分开：
  - 二进制内部判定值：`SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}`
  - 平台提交值：`susctf{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}`（同一个 30 字节 inner，只改前缀大小写）
  本机负控里那条 `susctf{...} -> WRONG` 是**二进制行为**，不代表平台拒收，别被它误导成「前缀抄错了」。

## 关键事实（初始盘点）

- `python parse_macho.py` → `magic feedfacf cputype 16777228 ftype 2 ncmds 17 sizeofcmds 1216`，四段 `__PAGEZERO / __TEXT / __DATA_CONST / __LINKEDIT` ⇒ 文件首 4 字节 `cf fa ed fe` 是 MH_MAGIC_64，cputype `16777228 = 0x0100000C` = CPU_TYPE_ARM64 ⇒ macOS/ARM64 上跑的 Lua 加载器，本机无法执行，只能静态逆 + 本地重建解释器（同款输出落盘 `macho_dump.txt`）。
- `Select-String -LiteralPath strings_blackloader.txt -Pattern 'luaopen|Lua 5\.3|lock|libSystem'` → 第 701 行 `$LuaVersion: Lua 5.3.6  Copyright (C) 1994-2020 Lua.org, PUC-Rio $`、第 731 行 `lock`、第 490 行 `/usr/lib/libSystem.B.dylib`、第 1153 行 `luaopen_%s` ⇒ 二进制内嵌**整份 Lua 5.3.6** 并注册自定义 C 模块 `lock`，除系统库外零外部依赖。
- `macho_dump.txt` 的 `__cstring` 段 → `'LPK\x01'`、`'bad magic\n'`、`'unsupported version %u\n'`、`'length mismatch (%u vs %ld)\n'`、`'chunk checksum mismatch\n'`、`'usage: %s <chunk.lpak> [input]\n'`、`'input 缺省时从 stdin 读取（去掉行尾换行）'`、`'mix'` ⇒ 容器自带 magic / 版本 / 长度 / 校验四道自检（**校验和是免费 oracle**），`lock` 模块对外注册的字段名是 `mix`。
- `python decode_lpak.py` → `ver=1 length=2978 crc=e20c2c2c bodylen=2978 filelen=2994` ⇒ 16 B 头 + 2978 B body，`16 + 2978 = 2994` 与文件大小自洽。
- 同一条回显的头部 hex `1b4c7561530019930d0a1a0a04080408` ⇒ `\x1bLua` + `S`（0x53）+ 格式 0 + `LUAC_DATA = 19 93 0d 0a 1a 0a` ⇒ 解出来的是**货真价实的 Lua 5.3 预编译块**。
- `/tmp/luacbin -l -l flagcheck.luac` → `main </Users/bj777/mt/susctf/lua-blackloader/build/challenge.lua:0,0> (89 instructions …)`、`0+ params, 37 slots, 1 upvalue, 12 locals, 68 constants, 4 functions` ⇒ 官方 `luac` 直接吃下这块字节码，连出题人本机源路径都带出来了。
- 复算 `mix(3356137937 + 51) = 1586983809`，正好等于字节码里的 `T[1]`；而 `51 = ord('3') = inner[14]`、`P[1] = 15` ⇒ 一次命中同时印证 `lock.mix` 的语义和 `P` 表的取值方式。
- 平台侧 `exp/mcp-browser/solve_raw.txt` → `{"id":18352,…,"challenge_id":281,"challenge_name":"suslua","team_id":239,"team_name":"Lucifer","solved":true,"score":300}` ⇒ 平台确认本题已解。

## 关键假设（可证伪）

| # | 假设 | 验证方式 | 结论 |
|---|---|---|---|
| 1 | 容器 body 的混淆可逆，且头部偏移 12 的 u32 就是 body 的 CRC32（自带免费 oracle） | 按 Mach-O `0x100000904` 反汇编出的公式重写解码，再复算 `zlib.crc32(plain)` 与头部字段比对 | ✅ **证实** —— `computed crc32 = e20c2c2c  expected e20c2c2c  match=True`，且前 4 字节 `1b4c7561` = `\x1bLua` |
| 2 | 那段 `neg / and #7 / ushl / ushl / orr` 的 NEON 拼写是**左**旋 8 位（肉眼看像左旋） | 左旋、右旋各跑一遍，比 CRC32 | ❌ **证伪** —— `rol crc=b0e3dc41 match=False`；`ror crc=e20c2c2c match=True`（`try_rot.py`） |
| 3 | 解出体是**标准** Lua 5.3 预编译块，可用官方 luac 反汇编 | WSL 自建 Lua 5.3.6 跑 `luac -l -l`；同时自检头字段 `LUAC_INT = 0x5678`、`LUAC_NUM = 370.5` | ✅ **证实** —— `main <…/build/challenge.lua:0,0> (89 instructions …, 68 constants, 4 functions)` |
| 4 | chain 每步 `mix(st + v[i]) == T[i]` 的字节唯一 ⇒ 30 个字节各自独立可解，不必搜整串 | 每步枚举 `c ∈ [0,255]` 并断言解数 == 1 | ✅ **证实** —— `solve4.py` 里 `assert len(sols) == 1` 30 步全过；`replay permute+chain == T : True` |
| 5 | `P` 表可以按 `luac -l -l` 的常量**列出顺序**（`K[36..65]`，显示成 `-37..-65`）照抄 | 用该表反推候选，喂给真实解码出的字节码 | ❌ **证伪** —— 错表候选 `SUSCTF{dH3_uPtUmUK5rL340ml_pcc1_br_4N}` 与「完全不套 permute」候选 `SUSCTF{3mupbU45_K_0m__1rLrtdlc34cHUPN}` 全 `WRONG`；且 `sorted(P) == 1..30` 在错表上照样成立，自检抓不住 |
| 6 | `lock` 是普通表，chunk 里写的是 `lock.mix(st + v[i])` | 看 `chain` 函数体（`challenge.lua:62,71`）里的 `CALL` 实参个数（B 字段），再用真字节码执行 | ✅ **证实** —— `disasm.txt` 第 215 行 `10 [65] CALL 6 2 2`（B=2 ⇒ **单实参**，即 `lock(st + v[i])`），只有把 `lock` 做成挂 `__call` 的**可调用表**才能跑通（`runreal.lua`） |
| 7 | 自己重写一遍算法 / 自己写 replay 就能充当验证 | 用 `verify.lua` 的自写实现与 `solve_final.py` 的自洽 replay 对照真字节码 | ❌ **证伪** —— `verify.lua` 自写 gate 写成 `#s == 30 + 7`，把 38 B 的正确 flag 判成 `looks_like_flag = false`；`solve_final.py` 的 replay 断言**全过**却推出错 flag。裁判只能是真字节码回显 |

## 实际步骤与命令

### 1. 附件体检：确认是 ARM64 macOS 加载器 + 内嵌 Lua 5.3

```bash
python parse_macho.py
```

观察：首行 `magic feedfacf cputype 16777228 ftype 2 ncmds 17 sizeofcmds 1216` —— 首 4 字节 `cf fa ed fe` = MH_MAGIC_64，cputype `16777228 = 0x0100000C` = CPU_TYPE_ARM64 ⇒ macOS/M 系列上的加载器，本机没有执行环境；段表只有 `__TEXT/__DATA_CONST/__LINKEDIT`，只链 `/usr/lib/libSystem.B.dylib` ⇒ 逻辑全部自包含，可以纯静态逆。

```powershell
Select-String -LiteralPath strings_blackloader.txt -Pattern 'luaopen|Lua 5\.3|lock|libSystem'
```

观察：命中 `$LuaVersion: Lua 5.3.6 …`、`luaopen_%s`、`lock`、`/usr/lib/libSystem.B.dylib` ⇒ 解题面锁定为「自研容器 + Lua 5.3 预编译字节码 + 自研 C 模块 `mix`」。

### 2. 逆容器解码：先定旋向，再用头部 CRC32 一票定案

```bash
python decode_lpak.py
```

观察：`ver=1 length=2978 crc=e20c2c2c bodylen=2978 filelen=2994`；`computed crc32 = e20c2c2c  expected e20c2c2c  match=True`；头部 `1b4c7561530019930d0a1a0a04080408` ⇒ 解码公式正确、产物是 Lua 5.3 预编译块，2978 B 与容器声明长度一致。

```bash
python try_rot.py
```

观察：`rol crc=b0e3dc41 match=False`、`ror crc=e20c2c2c match=True` —— NEON 那段 `neg / and #7 / ushl / ushl / orr` 肉眼像左旋，实际是**右旋 8 位**；拿 CRC32 当 oracle 一票定死，不用猜。

### 3. 自建真 Lua 5.3.6，把「跑不了的 loader」换成「能反汇编的 luac」

```bash
# WSL 里 3 条命令自建（Windows 上用 mingw 直接编会因缺 -lkernel32/-lmingw32 失败）
tar xzf lua-5.3.6.tar.gz && cd lua-5.3.6/src
SRCS=$(ls *.c | grep -v '^luac\.c$' | grep -v '^lua\.c$')
gcc -O1 -w -o /tmp/luabin  lua.c  $SRCS -lm -ldl
gcc -O1 -w -o /tmp/luacbin luac.c $SRCS -lm -ldl
```

观察：`/tmp/luabin -v` 回 `Lua 5.3.6  Copyright (C) 1994-2020 Lua.org, PUC-Rio`（本次重写时在 WSL 里重建过一次，回显相同）。

```bash
/tmp/luacbin -l -l flagcheck.luac | head -6
```

观察：`main </Users/bj777/mt/susctf/lua-blackloader/build/challenge.lua:0,0> (89 instructions at 0x5aee3e5e2d10)`、`0+ params, 37 slots, 1 upvalue, 12 locals, 68 constants, 4 functions` ⇒ 真解释器认这块字节码，反汇编能力到手（全量落盘 `disasm.txt`）。

### 4. 从字节码里按「LOADK 目标寄存器」取 T / P 两张表

```bash
python maincode.py > maincode.txt
```

观察：`sizecode=89 nk=68`；`LOADK` 块 insn `41..70` 是 `A=7..36`，值序列 `15,9,5,21,26,8,16,12,25,30,11,28,…`，其中 **insn 50 是 `A=16  K[4]=30`（编译器复用了常量 30），不是 `K[45]=11`** ⇒ 只有 `P[A-6] = K[x]` 是真表；照 `-37…-65` 的列出顺序抄会错三格，而 `sorted(P) == 1..30` 依旧成立（错位后还是排列），语法自检抓不住。该命令的输出与工作区已有 `maincode.txt` 逐字节一致（sha256 同为 `E593BD62…93D5`）。

### 5. 逆 `lock.mix`，用「单字节 + T[0]」一次命中

```python
# 与 solve4.py 里的 mix 逐行一致
M1, M2, MASK = 0xD6E8FEB9, 0x27D4EB2F, 0xFFFFFFFF
def mix(x):
    w = x & MASK
    w ^= w >> 15
    w = (w * M1) & MASK
    w ^= w >> 13
    w = ((w >> 21) | (w << 11)) & MASK     # ARM: ror w8, #21 == 左旋 11
    w = (w * M2) & MASK
    return (w ^ (w >> 16)) & MASK

print(mix(3356137937 + 51), 1586983809)
```

观察：`1586983809 1586983809` —— `mix(SEED + 51) == T[1]`；且 `51 = ord('3') = inner[14]`、`P[1] = 15` ⇒ 纯函数语义正确、无隐藏状态，`lock(st + v[i])` 就是 `mix` 本体（先「单字节试解 + 与目标值比对」再谈整串，一次匹配即证明）。

### 6. 链式反推：每个位置只有唯一字节

```bash
python solve4.py
```

观察：`inner = lU4_uNdUmP_5tr34m_c1pH3r_bL0cK`、`FLAG  = SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK} (len 38)`、`permute(inner) = 3mupbU45_K_0m__1rLrtdlc34cHUPN`、`replay permute+chain == T : True`、`wrote flag.txt`；脚本里 30 步 `assert len(sols) == 1` 全过 ⇒ 反推即出 flag，不需要暴力搜整串。

### 7. 用**真实解码出的字节码**做接受 / 拒绝试验（唯一裁判）

```bash
wsl -e bash accept.sh
```

观察：`flag.txt content : SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}` / `output of chunk  : CORRECT` —— 读求解器自己写出的 `flag.txt`，喂给 `loadfile(flagcheck.luac)` + 忠实 `lock` stub，逐字回 `CORRECT`。

```bash
wsl -e bash verify_final.sh
```

观察：接受 1 组 → `CORRECT`；8 组负控（单字节变异 ×2、少一字符、多一字符、多一 `}`、小写前缀、全 `A`、`SUSCTF{}`、空串）全 → `WRONG`。

### 8. 平台提交

提交值**只改前缀大小写**：`susctf{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}`（花括号内 30 字节原样）。观察：平台记录 `solve_raw.txt` 里 `challenge_id = 281 … solved: true, score: 300`；本机把 `susctf{...}` 喂真字节码是 `WRONG`（`MAGIC_HEAD` 大写），两者不冲突 —— 二进制判大写，平台收小写。

## 证据与产物路径

工作区根 = `D:\AI\deepseek harness\dsh666\`；以下相对路径均已 `Test-Path` 核过，大小与 SHA-256 为实测值。

**附件与解出物**

- `exp/seusus-ctf/chal/9/281-suslua/suslua.zip` — 98833 B，sha256 `1b5b641060fb8af696363bbc267ba67215ae71bd92c3ba2fce47037d98519934`
- `exp/seusus-ctf/chal/9/281-suslua/题面.md` — 221 B，sha256 `a01c149004001c49bfd1256e854e9bf0feea531bf5cb794d0464d2b220fd874b`
- `exp/seusus-ctf/281-suslua/blackloader` — 224776 B，sha256 `8c3715c2dbfcafa18fa82e7f72821c260d29012327c950f13eceac71d2427a83`
- `exp/seusus-ctf/281-suslua/flagcheck.lpak` — 2994 B，sha256 `4a45f6e3dbd91912c94b336f3fd12b98a7294823a3691356495f17ce012f285e`
- `exp/seusus-ctf/281-suslua/flagcheck.luac` — 2978 B（== 容器声明长度），sha256 `0dd5b1e265fa4279754be3ae31e7fb533374238ba6b996f2f2440c5411804f59`

**求解与验证脚本**

- `exp/seusus-ctf/281-suslua/decode_lpak.py` — 2370 B，sha256 `5f5ceb225cafe3f15e92cc8c2f55a4a13f53bd505b50318aeb86569298a83eea`（容器解码 + CRC32 断言）
- `exp/seusus-ctf/281-suslua/solve4.py` — 1838 B，sha256 `fa99ef7e3bea5682bedead708e63f4b24cd6532b550ee281c261ff59a53174bd`（最终求解器）
- `exp/seusus-ctf/281-suslua/solve_final.py` — 4624 B，sha256 `20c642804dbcdf064b09238d8a09d201e3dcfeb37c968f1715391ebdb62e5ff3`（**错 P 表版**，反面证据）
- `exp/seusus-ctf/281-suslua/try_rot.py` — 1115 B，sha256 `a0c65478e1f5a1ce63ddf62662070ec2284ff8c55ec820bbf31a72f430b48b90`（旋向 oracle）
- `exp/seusus-ctf/281-suslua/runreal.lua` — 901 B，sha256 `24056d192546caaaff9be2ba9dccb43ecd31dc914c0a9a83129aedbee50ff6c8`（真字节码 harness）
- `exp/seusus-ctf/281-suslua/trace.lua` — 776 B，sha256 `5c34be2b1b21bbca08ca505403ea5c7bfbbe6f49ad842668ceb695ce7c3b36ab`（mix 调用 trace）
- `exp/seusus-ctf/281-suslua/repro.sh` — 1918 B，sha256 `5c5146ad0b0b8e8eca2d4e10f95e0b9e4ac363f5ecdd3a6300000536e92bb17f`（一键复现全链）
- `exp/seusus-ctf/281-suslua/accept.sh` — 338 B，sha256 `c0645b5ef8319c74b9356cb4e8511ca3524c43931b254dd27f83714dc0cccecb`
- `exp/seusus-ctf/281-suslua/verify_final.sh` — 789 B，sha256 `2288a6a26775315f5932c8dc27b9d23173f892e7bf7915618a620a2762c10784`
- `exp/seusus-ctf/281-suslua/lua-5.3.6.tar.gz` — 303770 B，sha256 `fc5fd69bb8736323f026672b1b7235da613d7177e72558893a0bdcd320466d60`

**反汇编与中间产物**

- `exp/seusus-ctf/281-suslua/disasm.txt` — 8224 B，sha256 `1f142678a14fe9045721d0d1d0850d461e83d53d64ffe678fb61d60477cf2e80`（`luac -l -l` 全量）
- `exp/seusus-ctf/281-suslua/maincode.txt` — 16196 B，sha256 `e593bd6287df47da201b90f58c6ec2aa4e34bf4502751db2380977d10f6393d5`（逐条反汇编 + `K[i]` 引用 + P 表）
- `exp/seusus-ctf/281-suslua/macho_dump.txt` — 23284 B，sha256 `1d655a457276c020fde3bd83fbe63b0e647d0bc251f6860128769c273376f4dc`
- `exp/seusus-ctf/281-suslua/strings_blackloader.txt` — 63952 B，sha256 `68bc621d08db153db67a6021a1f75195ca2031e8c14206f7ee892fd34a0b0090`
- `exp/seusus-ctf/281-suslua/flag.txt` — 40 B（38 B flag + CRLF），sha256 `193f704b606c21e68cb738898b2d043e39ffe7dc98e75505ff1d2141fc757e12`

**逐字回显（UTF-16LE，Windows 重定向产物）**

- `exp/seusus-ctf/281-suslua/REPRO_OUT.txt` — 2650 B，sha256 `7494fac9b3503ecafb5628a4254b3465c1963c08bfb1f3db511367876e56c584`（建 lua → 解码 → 反汇编 → 求解 → 真字节码 `CORRECT` 全链）
- `exp/seusus-ctf/281-suslua/FINAL_EVIDENCE.txt` — 1506 B，sha256 `a9513300fe808109f7d81b7416a453922da6ab661a9fadb17874b0618f642287`（接受 + 8 组负控）
- `exp/seusus-ctf/281-suslua/ACCEPT_FROM_FLAGTXT.txt` — 176 B，sha256 `aa19376ae08673daafd846c0c7478827a0e8140d723af75aa0ff09af11895444`
- `exp/seusus-ctf/281-suslua/final_check_out.txt` — 1036 B，sha256 `40b8c0e4f888106a436752176e3cc7c01dc6b6ba9f9d7dda763a9b9c0e1f134b`（三个候选对真字节码的裁决）
- `exp/seusus-ctf/281-suslua/probe_out.txt` — 1242 B，sha256 `c1f79ec4106592c5bdfce35f0bafdbd59a41b6c63ef4a03564b59ba9675343dd`（长度门：只有 len=38 得 `CORRECT`）
- `exp/seusus-ctf/281-suslua/SOLVED.md` — 7266 B，sha256 `d627c58070e1458019462bf68a9402dbc2cd916e41d78090c1129f34efc0d1fe`

**台账与平台记录**

- `flag-ledger.md` 第 16 行 — 13859 B，sha256 `56ccc40278fc6dceff00bacd1da4b91694724aee6adf438a00d594e61ba48b59`
- `exp/seusus-ctf/game9-challenges.json` — 7207 B，sha256 `8806303524e3b10af6b8c3b90fde31b05af0d3a72a555c84c7d56bece333ca75`（`tag = Reverse/Medium`、`initial = 600`、`score = 393`）
- `exp/mcp-browser/solve_raw.txt` — 3700 B，sha256 `769ea853ca5e9eceee1cb2899cec4708a981e0f6e102611959f25c571aa18a93`（281 `solved: true`）

## 有效路线

一句话：`Mach-O ARM64 Lua 5.3 加载器 → 逆 LPK 容器（拿头部 CRC32 当旋向 oracle）→ WSL 自建 Lua 5.3.6 反汇编字节码 → 按 LOADK 寄存器取 T/P 表 + 逆 lock.mix → 每步唯一字节反推 → 真字节码 harness 出 CORRECT`。

## 失败与调整

- 手写 Lua 5.3 parser 连续崩：`luadump.txt` 里 `LUAC_INT 1450706952`、`lua_Number 4`（字段全错位后 traceback）；`dis3.txt` 里 `AssertionError: code overflow at 0x6e n=100663296`；`consts_out.txt` 里 `Exception: type 5 at 0x1e0`
  ⇒ 调整：给 `lundump.c` 打 printf 打印**每个字段的文件偏移**（`LoadFunction @34 → after source @94 → LoadInt @105 = 89 → 常量区 @197, nk=68`），Python parser 按同样偏移对齐；用 `LUAC_INT == 0x5678`、`LUAC_NUM == 370.5` 当自检点；主路径改用自建 `luac -l -l`，手写 parser 只用来补 `K[i]` 与精确位域。
- 按 NEON 写法的直觉把字节旋当**左**旋 ⇒ 解出一堆垃圾字节（`rol crc=b0e3dc41`）
  ⇒ 调整：容器头偏移 12 的 u32 就是 body 的 CRC32，两种旋向各跑一遍比 CRC，`ror` 命中 `e20c2c2c` 一票定案（`try_rot.py`），不再靠肉眼读 NEON。
- `P` 表按 `luac -l -l` 的常量**列出顺序**抄 ⇒ 候选 `SUSCTF{dH3_uPtUmUK5rL340ml_pcc1_br_4N}` 被真字节码判 `WRONG`；完全不套 `permute` 的候选 `SUSCTF{3mupbU45_K_0m__1rLrtdlc34cHUPN}` 同样 `WRONG`（`final_check_out.txt`）；更糟的是 `sorted(P) == 1..30` 在错表上照样成立，语法自检完全抓不住
  ⇒ 调整：改按 **LOADK 的目标寄存器编号**取表（`P[A-6] = K[x]`，insn 50 那格是 `K[4]=30` 而非 `K[45]=11`），并用真字节码 `trace.lua` 交叉核对 `inner[P[i]] == req[i]` 要 30/30 全中。
- 「自己重写一遍算法就算验证」：`verify.lua` 的自写 gate 写成 `#s == INNER_LEN + 7`（= 37），把 38 B 的正确 flag 判成 `looks_like_flag = false`（`verify_out.txt`）；`solve_final.py` 的自洽 replay 断言**全过**却推出错 flag
  ⇒ 调整：只认真字节码回显 —— `runreal.lua` 用 `loadfile` 加载真实解出的 `flagcheck.luac`；自己的模型和抄错的表会一起错，self-replay 不能自证。
- Windows 上直接编 Lua 5.3.6（mingw）缺 `-lkernel32`/`-lmingw32` 链不上
  ⇒ 调整：全部走 WSL，`gcc -O1 -w -o /tmp/luabin lua.c $SRCS -lm -ldl`（3 条命令；源码 `lua-5.3.6.tar.gz` 随产物落盘，离线可重建）。
- `decode_lpak.py` 最早那版批注写的是 `rol`，而且断言失败也不退出（留给后人的陷阱）
  ⇒ 调整：批注改回 `ror8` 并加 `assert c == crc`，CRC 不匹就中断 —— 后续所有产物都建立在通过校验的字节上。

## 结果及验证方法

- **结果**：平台提交值 `susctf{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}`（二进制内部判定值为 `SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}`，同一个 inner，只差前缀大小写；已按题面用小写前缀提交）。
- **验证 ① 真实执行回显**：自建 Lua 5.3.6 `loadfile(真解码出的 flagcheck.luac)` + 忠实 `lock` stub（可调用表 + `__call`）→ `output of chunk  : CORRECT`（`ACCEPT_FROM_FLAGTXT.txt` / `REPRO_OUT.txt`）。
- **验证 ② 独立复算**：本次重写时把 `flagcheck.lpak`、`decode_lpak.py`、`solve4.py` 拷到临时目录重跑 —— `computed crc32 = e20c2c2c  expected e20c2c2c  match=True`，`FLAG  = SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK} (len 38)`、`replay permute+chain == T : True`；另 `python maincode.py` 的 stdout 与 `maincode.txt` 逐字节一致（sha256 均 `E593BD62…93D5`）。（本轮复跑在临时目录，日志未入库。）
- **验证 ③ 独立重建解释器 + 负控**：本次在 WSL 里重新 `tar xzf lua-5.3.6.tar.gz` + 两条 `gcc` 造了一份全新 `/tmp/rebuild281/luabin`，加载同一份真实字节码：正确值 `-> CORRECT`，6 组负控（单字节变异、小写前缀、少一字符、多一 `}`、全 `A`）全 `-> WRONG`；源侧更完整的 9 组负控见 `FINAL_EVIDENCE.txt`，长度门单独见 `probe_out.txt`（只有 len=38 得 `CORRECT`）。
- **验证 ④ 字节级核验**：`flagcheck.lpak` 2994 B == 16 B 头 + 2978 B body，头里 `length = 2978` 与解出体 `flagcheck.luac` 实测大小 2978 相等（sha256 `0DD5B1E2…4F59`）；解出体首 16 字节 hex `1b 4c 75 61 53 00 19 93 0d 0a 1a 0a 04 08 04 08`（`\x1bLua` + version 0x53 + format 0 + `LUAC_DATA`）；flag 长 38 = 7 + 30 + 1，inner 30 B hex `6c55345f754e64556d505f35747233346d5f6331704833725f624c30634b`，`flag.txt` 40 B = 38 B + CRLF。
- **验证 ⑤ 平台记录**：`exp/mcp-browser/solve_raw.txt` 中 `challenge_id = 281 … solved: true, score: 300`（team 239 Lucifer）。

## exp

前置步骤（取字节码，CRC32 不通过直接中断）：

```python
#!/usr/bin/env python3
"""281 suslua —— LPK 容器解码 + CRC32 自校验
保存路径: exp/seusus-ctf/281-suslua/decode_lpak.py
"""
import struct, sys, os, zlib

_HERE = os.path.dirname(os.path.abspath(__file__))
P = sys.argv[1] if len(sys.argv) > 1 else os.path.join(_HERE, 'flagcheck.lpak')
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(_HERE, 'flagcheck.luac')
d = open(P, 'rb').read()
assert d[:4] == b'LPK\x01', d[:4]
ver = struct.unpack_from('<H', d, 4)[0]
length = struct.unpack_from('<I', d, 8)[0]
crc = struct.unpack_from('<I', d, 12)[0]
body = bytearray(d[16:])
print('ver=%d length=%d crc=%08x bodylen=%d filelen=%d' % (ver, length, crc, len(body), len(d)))

K_MUL1 = 0x9e3779b9
K_CRC  = 0xedb88320
K_FNV0 = 0x5a17c0de
K_M2   = 0x85ebca6b
K_M3   = 0xc2b2ae35

def mix32(x):
    x &= 0xffffffff
    x ^= x >> 15
    x = (x * K_M2) & 0xffffffff
    x ^= x >> 13
    x = (x * K_M3) & 0xffffffff
    x ^= x >> 8   # wait: lsr w14,w13,#24 ; eor w13, w14, w13, lsr #8
    return x & 0xffffffff

def bytekey(pos):
    # w11 = pos * 0x9e3779b9  (32-bit)
    w11 = (pos * K_MUL1) & 0xffffffff
    # w13 = (w11 ^ 0x5a17c0de); w13 ^= w13>>15; w13*=0x85ebca6b; w13^=w13>>13; w13*=0xc2b2ae35; w13 = (w13>>24) ^ (w13>>8)
    w13 = (w11 ^ K_FNV0) & 0xffffffff
    w13 ^= w13 >> 15
    w13 = (w13 * K_M2) & 0xffffffff
    w13 ^= w13 >> 13
    w13 = (w13 * K_M3) & 0xffffffff
    w13 = ((w13 >> 24) ^ (w13 >> 8)) & 0xffffffff
    return w13 & 0xff

n = len(body)
for i in range(n):
    inp = body[i]
    k = bytekey(i)
    t = inp ^ k
    t &= 0xff
    s = (i + k) & 7
    # rotate RIGHT by s (8-bit).
    # NOTE: the NEON sequence at 0x100000c98..0x100000cd4 (neg / and #7 / ushl /
    # ushl / orr) *looks* like a left rotate but is a RIGHT rotate. Getting this
    # backwards yields garbage; the container's own CRC32 below is the oracle.
    t = ((t >> s) | (t << (8 - s))) & 0xff if s else t
    out = (t - (i & 0xff)) & 0xff
    out ^= k
    body[i] = out

# crc32 check -- this is the authoritative proof that the decode is byte-exact
c = zlib.crc32(bytes(body)) & 0xffffffff
print('computed crc32 = %08x  expected %08x  match=%s' % (c, crc, c == crc))
assert c == crc, 'LPK decode failed the container CRC32 check'
assert bytes(body[:4]) == b'\x1bLua', bytes(body[:4])
print('decoded head:', body[:64].hex())
print('decoded head repr:', repr(bytes(body[:64])))
open(os.path.join(_HERE, 'flagcheck.dec'), 'wb').write(bytes(body))
open(OUT, 'wb').write(bytes(body))
print('wrote %s' % OUT)
```

主解（反推 flag）：

```python
#!/usr/bin/env python3
"""281 suslua —— chain/permute 反推：每步唯一字节，`T`/`P` 取自真字节码
保存路径: exp/seusus-ctf/281-suslua/solve4.py
"""
M1, M2, MASK = 0xD6E8FEB9, 0x27D4EB2F, 0xFFFFFFFF
SEED = 3356137937
T = [1586983809, 710402573, 3668106811, 2096669474, 3689046068, 4057649458, 739640782,
     2044324166, 336952214, 242368830, 4008779689, 443474017, 188674157, 665944723,
     4186651841, 4243319636, 2924519069, 507294852, 2477786314, 233529173, 1950760610,
     1750421407, 1932093818, 1850504132, 3807922757, 3658641052, 3553416457, 1217912276,
     1301528496, 3553798702]

# P[i] for i=1..30, taken from the chunk's LOADK register assignments:
#   insn 41..70 : LOADK A=7..36, K[x]  =>  P[A-6] = K[x] - 35
#   (K[36]=15 is P[1]; K[4]=30 is used at A=16 i.e. P[10])
P = [15, 9, 5, 21, 26, 8, 16, 12, 25, 30, 11, 28, 17, 18, 4, 20, 24, 27, 14, 13,
     7, 1, 19, 23, 3, 29, 22, 2, 10, 6]
assert sorted(P) == list(range(1, 31))

def mix(x):
    w = x & MASK
    w ^= w >> 15
    w = (w * M1) & MASK
    w ^= w >> 13
    w = ((w >> 21) | (w << 11)) & MASK
    w = (w * M2) & MASK
    return (w ^ (w >> 16)) & MASK

inner = [None]*30
st = SEED
for i in range(30):
    sols = [c for c in range(256) if mix((st + c) & MASK) == T[i]]
    assert len(sols) == 1, (i, sols)
    p = P[i] - 1
    assert inner[p] is None, 'conflict at %d' % p
    inner[p] = sols[0]
    st = T[i]
assert all(v is not None for v in inner)
s = bytes(inner)
flag = b'SUSCTF{' + s + b'}'
print('inner =', s.decode())
print('FLAG  =', flag.decode(), '(len %d)' % len(flag))

vp = [inner[P[i]-1] for i in range(30)]
print('permute(inner) =', bytes(vp).decode())
st = SEED
for i in range(30):
    st = mix((st + vp[i]) & MASK)
    assert st == T[i], i
print('replay permute+chain == T : True')
import os, sys
_HERE = os.path.dirname(os.path.abspath(__file__))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(_HERE, 'flag.txt')
open(OUT, 'w').write(flag.decode() + '\n')
print('wrote %s' % OUT)
```

运行输出（`REPRO_OUT.txt` 原文；两条 `decoded head` 因控制台宽度在文件里就折了行）：

```text
== building Lua 5.3.6 ==
   -> /tmp/suslua281/luabin
== decoding flagcheck.lpak (must pass the container CRC32) ==
ver=1 length=2978 crc=e20c2c2c bodylen=2978 filelen=2994
computed crc32 = e20c2c2c  expected e20c2c2c  match=True
decoded head: 1b4c7561530019930d0a1a0a040804080878560000000000000000000000287740013c402f55736572732f626a3737372f6d742f7
375736374662f6c75612d62
decoded head repr: b'\x1bLuaS\x00\x19\x93\r\n\x1a\n\x04\x08\x04\x08\x08xV\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00(w
@\x01<@/Users/bj777/mt/susctf/lua-b'
wrote /mnt/d/AI/deepseek harness/dsh666/exp/seusus-ctf/281-suslua/flagcheck.luac
main </Users/bj777/mt/susctf/lua-blackloader/build/challenge.lua:0,0> (89 instructions at 0x5aee3e5e2d10)
0+ params, 37 slots, 1 upvalue, 12 locals, 68 constants, 4 functions
	1	[3]	GETTABUP 	0 0 -1	; _ENV "require"
	2	[3]	LOADK    	1 -2	; "lock"
	3	[3]	CALL     	0 2 2
== solving ==
inner = lU4_uNdUmP_5tr34m_c1pH3r_bL0cK
FLAG  = SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK} (len 38)
permute(inner) = 3mupbU45_K_0m__1rLrtdlc34cHUPN
replay permute+chain == T : True
wrote /mnt/d/AI/deepseek harness/dsh666/exp/seusus-ctf/281-suslua/flag.txt
== verifying against the real bytecode + faithful lock stub ==
flag.txt content : SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}
output of chunk  : CORRECT
```

（两段脚本本体逐字取自同名产物文件，仅按本模板要求补了顶部 shebang/保存路径注释。）

## 最终 Flag

```text
susctf{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}
```
