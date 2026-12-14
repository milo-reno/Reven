# SUSCTF@2026 正赛 281 «suslua»（Reverse/Medium 600）完整题解

**flag（平台提交用小写前缀）：`susctf{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}`**
二进制内部判定值为大写 `SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}`（见 §5 的坑 ⓪，题面强制小写前缀）。

- 题面：`./blackloader flagcheck.lpak <输入>`；提交请用小写前缀 `susctf{...}`（大小写敏感，只收小写；花括号内保持原样）
- 出题人：`bj777`
- 附件：`blackloader`(224776 B) + `flagcheck.lpak`(2994 B)
- 本地产物：`exp/seusus-ctf/281-suslua/`

## 0. 一句话定性

`blackloader` 是一个 **Mach-O 64-bit ARM64 macOS** 可执行文件（内嵌 Lua 5.3 核心 + 自研 `lock` C 模块）；
`flagcheck.lpak` 是**自研 `LPK\x01` 容器**（16 B 头 + u32 crc32 = `0xE20C2C2C`），
逐字节混淆解出后得到的是一段**货真价实的 Lua 5.3.6 预编译字节码**；
校验逻辑为 `chain(permute(inner))` —— 每步 `st = mix(st + v[P[i]])` 必须命中 30 个目标值 `T[i]`，
而 `mix` 是 32 位可逆纯函数，**每个字节唯一可解**，直接反推 30 个字节即得 flag。

## 1. 附件形态

| 文件 | 大小 | 实际是什么 |
|---|---|---|
| `blackloader` | 224776 | Mach-O 64-bit ARM64（`cffaedfe`，cputype `0x0100000C`），无外部依赖，仅链 `/usr/lib/libSystem.B.dylib`；内嵌 Lua 5.3.6 + `luaopen_lock` |
| `flagcheck.lpak` | 2994 | `LPK\x01` \| u16 version=1 \| u32 body_len=2978 \| u32 crc32=`0xE20C2C2C` \| 2978 B 混淆体 |

`blackloader` 主流程（`0x100000500`）：读 `argv[1]` 的 lpak → 校验 magic/version/length → **原地解混淆** →
`lua_open`+标准库+注册 `lock` → `luaL_loadbufferx(解码后缓冲)` → `pcall(chunk, 输入)`；
输入优先取 `argv[2]`，否则 `fgets` 从 stdin 读并去掉行尾 `\r\n`。

## 2. 完整链条（可照抄）

### ① 容器解码（blackloader `0x100000904`）

该函数同时做「解混淆」与「CRC32 自校验」，两者都还原后才对得上。

```
key(pos) = 设 w = (pos * 0x9E3779B9) & 2^32
           w ^= 0x5A17C0DE
           w ^= w >> 15
           w  = (w * 0x85EBCA6B) & 2^32      # murmur3 fmix32 常数
           w ^= w >> 13
           w  = (w * 0xC2B2AE35) & 2^32
           w  = (w >> 24) ^ (w >> 8)          # 高低位折叠
           return w & 0xFF

plain[i] = t5
   t1 = body[i] ^ key(i)
   t2 = ror8(t1, (i + key(i)) & 7)            # ★ 右旋 8 位（见 §5 坑 ①）
   t3 = (t2 - (i & 0xFF)) & 0xFF
   t5 = t3 ^ key(i)
```

**判据（免费的 oracle）**：`zlib.crc32(plain) == 0xE20C2C2C` ✅
（`0xEDB88320` 常数 + 8 次 `tst/csel` 循环 = 标准 CRC32；函数把 plain 又异或回原 buffer）。
通过后 `plain` 前 4 字节为 `1b 4c 75 61`（`\x1bLua`）。

对应脚本：`decode_lpak.py`（**已修正为 `ror8` 并内置 `assert crc == crc_from_header`**；
注意该文件最早那版批注写的是 `rol`、且不会断言失败就退出，是留给后人的陷阱，已修）。
一次看到两种旋向直接比对 CRC 即可定案（`ror` 命中 `0xE20C2C2C`、`rol` 得 `0xB0E3DC41`）。

### ② 解出的就是真 Lua 5.3.6 预编译块

```
1b 4c 75 61 | 53 00 | 19 93 0d 0a 1a 0a | 04 08 04 08 08 | 78 56 00 … | 00 00 00 00 00 28 77 40
LUA_SIG      5.3  fmt   LUAC_DATA          int/size_t/Instr/lua_Int/lua_Num sizes
LUAC_INT = 0x5678      LUAC_NUM = 370.5
```
内嵌源路径：`@/Users/bj777/mt/susctf/lua-blackloader/build/challenge.lua`（59 B，长度字节 0x3C 含结尾 `\0`）。
长度 2978 == 容器声明长度 ✅。
`luac -l -l` 可直接反汇编（本机 WSL 自建，见 §6）。

### ③ 校验逻辑（从字节码读出的源码等价形式）

```lua
local lock = require("lock")                                  -- blackloader 注入
local MAGIC_HEAD, MAGIC_TAIL, INNER_LEN = "SUSCTF{", "}", 30
local SEED = 3356137937
local T = {1586983809, 710402573, 3668106811, 2096669474, 3689046068, 4057649458,
           739640782, 2044324166, 336952214, 242368830, 4008779689, 443474017,
           188674157, 665944723, 4186651841, 4243319636, 2924519069, 507294852,
           2477786314, 233529173, 1950760610, 1750421407, 1932093818, 1850504132,
           3807922757, 3658641052, 3553416457, 1217912276, 1301528496, 3553798702}
local P = {15, 9, 5, 21, 26, 8, 16, 12, 25, 30, 11, 28, 17, 18, 4, 20,
           24, 27, 14, 13, 7, 1, 19, 23, 3, 29, 22, 2, 10, 6}

function permute(v) local w = {} for i = 1, 30 do w[i] = v[P[i]] end return w end

function chain(v)
  local st = SEED
  for i = 1, 30 do
    st = lock(st + v[i])                 -- 普通调用，不是 lock.mix(...)
    if st ~= T[i] then return false end
  end
  return true
end

function looks_like_flag(s)
  return type(s) == "string" and #s == 30 + 7
     and s:sub(1, 7) == "SUSCTF{" and s:sub(-1) == "}"
end

function verify(s)
  if not looks_like_flag(s) then return false end
  local v = {}
  for i = 1, 30 do v[i] = s:byte(7 + i) end   -- 取 inner 30 字节
  return chain(permute(v))
end
-- 通过打印 CORRECT，否则 WRONG
```

> 注意 `lock(st + v[i])` 是**把 lock 当函数调用**（`CALL` 的 C=2，只传一个参数），
> 所以 `lock` 是**可调用表**（挂 `__call`），不是 `lock.mix(...)`。

### ④ `lock.mix` 的 C 实现（Mach-O `0x100000ef4`，`luaopen_lock` 注册 `"mix"` 字段）

```
w = lua_tointeger(L, 1) & 0xFFFFFFFF     # 唯一整数参数
w ^= w >> 15
w  = (w * 0xD6E8FEB9) & 0xFFFFFFFF
w ^= w >> 13
w  = (w >> 21) | (w << 11)               # ARM: ror w8, #21  ==  左旋 11
w  = (w * 0x27D4EB2F) & 0xFFFFFFFF
w ^= w >> 16
return w                                  # 纯函数、无隐藏状态
```

确认手段（一次即证）：`mix(3356137937 + 51) == 1586983809 == T[1]` ✅

### ⑤ 反推 flag（每步唯一字节）

`mix` 在 32 位上可逆（右移异或可回代、乘奇常数可求逆、循环移位可逆），
所以对每个 `i`，使 `mix(st + c) == T[i]` 的字节 `c ∈ [0,255]` **唯一**：

```python
inner = [None]*30
st = SEED
for i in range(30):
    c = [x for x in range(256) if mix((st + x) & 0xFFFFFFFF) == T[i]][0]   # 唯一解
    inner[P[i]-1] = c                    # permute: w[i] = v[P[i]]
    st = T[i]
flag = b'SUSCTF{' + bytes(inner) + b'}'  # SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}
```

中间量：

```
permute(inner) = 3mupbU45_K_0m__1rLrtdlc34cHUPN
inner          = lU4_uNdUmP_5tr34m_c1pH3r_bL0cK          (30 B)
flag           = SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}  (38 B = 7 + 30 + 1)
```

脚本：`solve4.py`（自洽 + replay 校验）；`solve_final.py`（LPK 解码 → 反推 → replay 一条龙）。

## 3. 怎么获得「真解释器」来跑真字节码（本地验证的关键）

Windows 上跑不了 Mach-O ARM64，但**根本不需要跑 loader** —— 只需要三样东西，
全都可以在本地静态/半静态拿到：容器解码公式、被注入 C 函数的语义、真 Lua 解释器。

```bash
# WSL 里 3 条命令自建 Lua 5.3.6（mingw 直接编会因缺 -lkernel32/-lmingw32 失败，别在 Windows 硬编）
curl -sLO https://www.lua.org/ftp/lua-5.3.6.tar.gz && tar xzf lua-5.3.6.tar.gz && cd lua-5.3.6/src
SRCS=$(ls *.c | grep -v '^luac\.c$' | grep -v '^lua\.c$')
gcc -O1 -w -o /tmp/luabin   lua.c  $SRCS -lm -ldl
gcc -O1 -w -o /tmp/luacbin  luac.c $SRCS -lm -ldl
```

harness `runreal.lua`：用自己的 `lock` 顶掉真模块，再 `loadfile` 加载**真实解出的 `.luac`**：

```lua
package.preload['lock'] = function() return lock end      -- lock 是 __call 可调用表
assert(loadfile(arg[2]))(arg[1])                          -- 输入即 argv[2]
```

`trace.lua` 是同一 harness 加「打印每次 mix 入参/返回值」——**这是本题破局的关键工具**（见 §5 坑 ②）。

## 4. 证据链（逐字回显）

**一键复现（推荐，冷环境可用）**：
```bash
wsl -e bash /mnt/d/.../281-suslua/repro.sh     # 建 Lua 5.3.6 -> 解容器(断言CRC32) -> luac -l -l
                                               # -> solve4.py -> 喂真字节码 -> CORRECT
```
实测输出（`REPRO_OUT.txt`）：`computed crc32 = e20c2c2c ... match=True` /
`main </Users/bj777/... challenge.lua:0,0> (89 instructions ... 4 functions)` /
`FLAG = SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}` / `output of chunk : CORRECT`。

`accept.sh`：读求解器自己写出的 `flag.txt`，直接喂给真字节码。

```
$ wsl -e bash /mnt/d/.../281-suslua/accept.sh
flag.txt content : SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}
output of chunk  : CORRECT
```
（落盘 `ACCEPT_FROM_FLAGTXT.txt`）

`verify_final.sh`：接受 + 8 组负控（单字节变异 / 少一字符 / 多一字符 / 多一 `}` / 大小写前缀 / 全 `A` / 空 / 空串）：

```
=== real decoded chunk, accept test ===
SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}         -> CORRECT
=== reject tests ===
SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cH}         -> WRONG      (单字节变异)
SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cJ}         -> WRONG      (单字节变异)
SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK          -> WRONG      (少一字符)
SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}x        -> WRONG      (多一字符)
SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}}        -> WRONG      (多一 })
susctf{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}         -> WRONG      (小写前缀被二进制拒)
SUSCTF{AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA}         -> WRONG
SUSCTF{}                                       -> WRONG
(空串)                                          -> WRONG
```
（落盘 `FINAL_EVIDENCE.txt`）

其它落盘：`flagcheck.luac`（解出的 2978 B 真字节码）、`disasm.txt`（`luac -l -l` 全量反汇编）、
`maincode.py`（逐条 `K[i]` 引用）、`solve_final.py`、`recover_perm.py`、`ptrue.py`、`trace.lua`、`SOLVED.md`。

## 5. 踩坑（重点，4 个都真踩过）

**⓪ 大小写前缀：二进制判大写，平台收小写。**
字节码里 `MAGIC_HEAD = "SUSCTF{"`（大写），本地把 `susctf{...}` 喂进真字节码是 **WRONG**；
但题面明确「提交 flag 请用小写前缀 `susctf{...}`（大小写敏感，只收小写）」。
**两件事要分开**：二进制内部判定值 = `SUSCTF{...}`，平台提交值 = `susctf{...}`（同一 inner，只改前缀大小写）。
本机负控里那条 `susctf{...} -> WRONG` 是**二进制行为**，不代表平台拒收——别被它误导成「prefix 抄错了」。

**① 字节旋向：NEON 写法看着像左旋，实际是右旋。**
`0x100000cf4` 附近那段是把「字节循环右移 `n` 位」用 `neg / and #7 / ushl / ushl / orr` 拼出来的
（`ushl` 左移 + 「补低位」两半拼），肉眼看像左旋；**照左旋写会得到一堆垃圾字节**。
定案办法：容器头里那 4 字节 CRC32 是**免费的 oracle** —— 两种旋向各跑一遍，
`ror8` 命中 `0xE20C2C2C`、`rol8` 差得远，一票定死。（`try_rot.py`）

**② `P` 表必须按 `LOADK A=<寄存器>` 取，不能按列出顺序 —— 这是本题最大的坑。**
`P` 由 30 条 `LOADK` 填进寄存器 `r7..r36`：`P[A-6] = K[x]`。而
`luac -l -l` 的**列出顺序**（以及 `K[36..65]` 的顺序）与**寄存器顺序**在本 chunk 里**不等价**：

- `P[6] / P[7]` 互换、`P[9] / P[15]` 互换；
- **`P[10]` 那一格编译器复用了 `K[4]`（值 30），而不是 `K[45]`（值 11）**。

后果极其隐蔽：抄错后 `sorted(P) == [1..30]` **依然成立**（错位后还是个排列），
语法自检完全抓不住；更糟的是「自己写 replay」也会一起错（模型和表基于同一个错误假设），
于是解出的 flag 自洽、replay 也过，但喂给真字节码就是 `WRONG`。

**正确姿势（两条都要做）**：
1. **按位域解码取 P**，别抄 listing：
   `P-table block` = 第 2 个 `NEWTABLE` 之后到第 2 个 `SETLIST` 之前（本题 = insn 41..70），
   `for insn in block: if op==LOADK and 7<=A<=36: P[A-6] = K[Bx]`（`A=(ins>>6)&0xff`, `Bx=(ins>>14)&0x3ffff`）。
   得到 `P = [15,9,5,21,26,8,16,12,25,30,11,28,17,18,4,20,24,27,14,13,7,1,19,23,3,29,22,2,10,6]`。
2. **用真字节码 + mix trace 交叉验证**（`trace.lua`）：
   `req[i] = 使 mix(st+c)==T[i] 的唯一 c`，逐位核对 `inner[P[i]] == req[i]`，要 **30/30** 全中。

（`ptrue.py` 给 P_true、`recover_perm.py` 给 trace 反推结果，两者一致后才敢下结论。）

**③ 手写 Lua 5.3 parser 的三个致命偏移坑。**
用 `luac -l -l` 省事，但要逐条看 `K[i]`（listing 只给 `-1` 这种负索引）就得自己解：
- 常量类型字节：**`3 == LUA_TNUMFLT`（8 B double）、`19 == LUA_TNUMINT`（8 B 整数）**，别写反；
- 字符串：`size = LoadByte(); if(size==0xFF) LoadVar(size); --size; LoadVector(size)`
  → 长度字节里的 `n` **含结尾 `\0`**，只能前进 **`n-1`** 字节。差 1 字节整棵 proto 直接崩
  （现象：`ncode=100663296`、`str` 长度离谱）；
- 外层 `sizeupvalues` 是 **`LoadByte`（1 字节）**，不是 `LoadInt`。

最省事的定位手段（强推）：**给 `lundump.c` 打 printf 打印每个字段的文件偏移**
（`g_off - S->Z->n`，`g_off` = 文件总长），再让 Python parser 对齐同样的偏移：

```
LoadFunction @34 ─ LoadString @34 (首字节 0x3c) ─ after source @94 ─ LoadInt @94/@98
LoadByte @102/@103/@104 ─ LoadInt @105 = 89 ─ … ─ 常量区 @197, nk=68
```
拿到这张表后 parser 5 分钟就对齐了（本机就是靠它从「怎么都差 1 字节」一步跳到「consumed 0xba2 / 0xba2 exact=True」）。
自检点也用现成的：`LUAC_INT == 0x5678`、`LUAC_NUM == 370.5`，读出来不对就是偏移错了。

## 6. 可复用手法（Lua 5.3 字节码题定式）

1. **先摸 loader 的 magic**：`cffaedfe` = Mach-O ARM64 macOS → 本机跑不了，但**别急着装 qiling/模拟整个平台**。
2. **先逆容器解码函数**（题面必须能通过它 ⇒ 一定可逆，且往往自带校验）：
   认常数就够了 —— `0xEDB88320` = CRC32（**常被用来自校验，是免费 oracle**）、
   `0x85EBCA6B/0xC2B2AE35` = murmur3 fmix32、`0x9E3779B9` = 黄金比乘子；
   **旋向必须实测**（NEON 那套 neg/and/ushl 拼字节旋的写法极具欺骗性）。
3. **解出 `\x1bLuaS` 就是 Lua 5.3 预编译块** → **WSL 自建真解释器**（3 条命令，见 §3），
   `luac -l -l` 一步拿全量反汇编，比手写 parser 快一个数量级；手写 parser 只用来补 `K[i]` 与精确位域。
4. **loader 注入的自定义 C 函数单独逆**：搜 `luaopen_%s` 格式串 → 往前找 `adrp/add` 拿 `luaL_Reg` 表 →
   表项 `{name_ptr, func_ptr}` → 反汇编该函数；用**「单字节试解 + 与目标值 T[0] 逐字节比对」**确认整数语义
   （一次匹配即证明纯函数语义正确，无需执行整个二进制）。
5. **遇到「每步唯一解」的链式校验，直接反推**，不要暴力搜索整串（`mix` 可逆 ⇒ 30 个字节各自独立可解）。
6. **验证必须跑真实产物**：`loadfile(真解出的 .luac)` + stub，配 8 组以上负控（单字节/长度/大小写/前后缀）。
   **自己写的 replay 不算验证** —— 自己的模型和抄错的表会一起错（本轮就是被这一点坑了整整一轮）。

## 7. 结论

`blackloader` 的自研容器混淆只用了「位置相关的 hash 密钥 + 右旋 + 减下标」这一层，
真正的题眼在 **Lua 5.3 字节码的 `permute`/`chain` 结构** 与 **`lock.mix` 这个 32 位可逆混合函数**：
两者一配合，30 个字节各自唯一可解，反推即出 flag。

**flag（平台提交，小写前缀）：`susctf{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}`**
（二进制内部判定值：`SUSCTF{lU4_uNdUmP_5tr34m_c1pH3r_bL0cK}`；题面明确要求提交时前缀一律小写。）
