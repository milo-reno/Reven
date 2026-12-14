<!-- 来源：https://goodlunatic.github.io/posts/d0736a7/ ｜ 抓取：2026-10-13 17:45 ｜ 发布：2026-05-20 -->
# CTF-Misc "雅"题共赏

> 赛事：2026 Misc雅题共赏 ｜ 方向：misc ｜ 原文：https://goodlunatic.github.io/posts/d0736a7/
> 发布日期：2026-05-20 ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# CTF-Misc "雅"题共赏

用这篇博客来记录一下本人在比赛中遇到的一些疑难题（本人尚未解出的题）

如果师傅们有进一步的想法或者做出来了，可以联系我一起交流一下解题思路

这篇博客可以算是本人的求助贴，因此本文中的大部分内容并不适合刚接触Misc方向的新同学

尝试本文中提到的相关题目可能会耗费大量时间，请各位读者量力而行【慎行】

## 八神系列（Misc进阶必刷题）

### [SOLVED] 题目名称 Chaos and Torus

题目附件： https://pan.baidu.com/s/11NwSPtcUEqk81m1-45Mr3g?pwd=2ihu 提取码: 2ihu

题目附件： https://pan.baidu.com/s/11NwSPtcUEqk81m1-45Mr3g?pwd=2ihu 提取码: 2ihu

附件给了一个 cat.gif，gif 的内容表达的是 Aronld 变换，尝试分帧，发现一共有 70 帧

然后尝试提取了一下每帧的帧间隔和偏移量，但是没有发现什么有用的信息

后来在 @八神 师傅的帮助下，知道了这道题考察的是 Arnold’s cat map

具体原理参考：https://en.wikipedia.org/wiki/Arnold%27s_cat_map

这一混沌映射有多种可能的算法，但由于题目已经给出整个变换序列

因此我们可以只对前两帧的图像进行分析，从而列方程求解出变换的参数

举个例子，假如第一帧中有两个像素，（1, 1）和（1, 2） 经过一次变换后，在第二帧中的位置变成了（3, 2）和（4, 3） 根据变换的原理，我们可以列如下方程 X n + 1 = a ∗ X n + b ∗ Y n X_{n+1} = a*X_n + b*Y_n X n + 1 = a ∗ X n + b ∗ Y n 和 Y n + 1 = c ∗ X n + d ∗ Y n Y_{n+1} = c*X_n + d*Y_n Y n + 1 = c ∗ X n + d ∗ Y n 代入具体坐标后，就可以求解得到 a, b, c, d 的具体值

举个例子，假如第一帧中有两个像素，（1, 1）和（1, 2）

经过一次变换后，在第二帧中的位置变成了（3, 2）和（4, 3）

根据变换的原理，我们可以列如下方程

X n + 1 = a ∗ X n + b ∗ Y n X_{n+1} = a*X_n + b*Y_n X n + 1 = a ∗ X n + b ∗ Y n 和 Y n + 1 = c ∗ X n + d ∗ Y n Y_{n+1} = c*X_n + d*Y_n Y n + 1 = c ∗ X n + d ∗ Y n

代入具体坐标后，就可以求解得到 a, b, c, d 的具体值

但是这题采用的实际上就是wikipedia页面中的范例Python代码所使用的参数

Arnold’s cat map 的特征之一是经过多次线性变换后，变换结果会回归初始图像

我们可以用PS打开看一下每一帧的图像，发现每帧其实只有中间那个 71x71 的正方形区域在变换

因此我们可以写个简单的脚本，来测试一下这个图像变换的循环节是多少

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 |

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
```

| from PIL import Image from numpy import array , meshgrid # 获取第一帧图像中的猫脸部分 img = Image . open ( 'cat.gif' ) . convert ( 'RGB' ) . crop (( 40 , 33 , 111 , 104 )) # 将PIL图像转换为numpy数组 img = array ( img ) N = img . shape [ 0 ] # 创建坐标网格，返回两个从0到N-1的数组 x , y = meshgrid ( range ( N ), range ( N )) # 定义坐标映射规则 xmap = ( 2 * x + y ) % N ymap = ( x + y ) % N for i in range ( N + 1 ): Image . fromarray ( img ) . save ( f './test_ { i } .png' ) # 根据映射规则重新排列图像像素 img = img [ xmap , ymap ] |

```
from
 
PIL
 
import
 
Image

from
 
numpy
 
import
 
array
,
 
meshgrid

# 获取第一帧图像中的猫脸部分

img
 
=
 
Image
.
open
(
'cat.gif'
)
.
convert
(
'RGB'
)
.
crop
((
40
,
 
33
,
 
111
,
 
104
))

# 将PIL图像转换为numpy数组

img
 
=
 
array
(
img
)
 

N
 
=
 
img
.
shape
[
0
]

# 创建坐标网格，返回两个从0到N-1的数组

x
,
 
y
 
=
 
meshgrid
(
range
(
N
),
 
range
(
N
))

# 定义坐标映射规则

xmap
 
=
 
(
2
 
*
 
x
 
+
 
y
)
 
%
 
N

ymap
 
=
 
(
x
 
+
 
y
)
 
%
 
N

for
 
i
 
in
 
range
(
N
 
+
 
1
):

 
Image
.
fromarray
(
img
)
.
save
(
f
'./test_
{
i
}
.png'
)

 
# 根据映射规则重新排列图像像素

 
img
 
=
 
img
[
xmap
,
 
ymap
]
```

发现第70次线性变换时变回了原始图像

然后题目这里其实给出了整个变换序列，并把整个序列的图像合成到了一张GIF里

但是有些图像可能并非原始图像经变换得到的，所以这里就要求选手去复原每一帧的原始图像

我们可以基于上述脚本，写个脚本把所有动画帧中的混沌映射图像都变换回原始图像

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

| from PIL import Image , ImageSequence from numpy import array , meshgrid def cat ( input_img , times ): img = array ( input_img ) N = img . shape [ 0 ] x , y = meshgrid ( range ( N ), range ( N )) xmap = ( 2 * x + y ) % N ymap = ( x + y ) % N for i in range ( times ): img = img [ xmap , ymap ] result = Image . fromarray ( img ) return result img = Image . open ( 'cat.gif' ) for i in range ( 70 ): # ImageSequence.Iterator(img): 将GIF图像转换为可迭代的图像序列 tmp = ImageSequence . Iterator ( img )[ i ] . convert ( 'RGB' ) . crop (( 40 , 33 , 111 , 104 )) tmp = cat ( tmp , 70 - i ) # 第i帧图像，恢复需要变换 70-i 次 tmp . save ( f './out_ { i } .png' ) |

```
from
 
PIL
 
import
 
Image
,
 
ImageSequence

from
 
numpy
 
import
 
array
,
 
meshgrid

def
 
cat
(
input_img
,
 
times
):

 
img
 
=
 
array
(
input_img
)

 
N
 
=
 
img
.
shape
[
0
]

 
x
,
 
y
 
=
 
meshgrid
(
range
(
N
),
 
range
(
N
))

 
xmap
 
=
 
(
2
 
*
 
x
 
+
 
y
)
 
%
 
N

 
ymap
 
=
 
(
x
 
+
 
y
)
 
%
 
N

 
for
 
i
 
in
 
range
(
times
):

 
img
 
=
 
img
[
xmap
,
 
ymap
]

 
result
 
=
 
Image
.
fromarray
(
img
)

 
return
 
result

img
 
=
 
Image
.
open
(
'cat.gif'
)

for
 
i
 
in
 
range
(
70
):

 
# ImageSequence.Iterator(img): 将GIF图像转换为可迭代的图像序列

 
tmp
 
=
 
ImageSequence
.
Iterator
(
img
)[
i
]
.
convert
(
'RGB'
)
.
crop
((
40
,
 
33
,
 
111
,
 
104
))

 
tmp
 
=
 
cat
(
tmp
,
 
70
-
i
)
 
# 第i帧图像，恢复需要变换 70-i 次

 
tmp
.
save
(
f
'./out_
{
i
}
.png'
)
```

然后去看恢复出来的图像，可以发现部分图像的左下角有字符

| |

| |

| |

依次把所有字符连起来即可得到flag: DASCTF{Vladimir_Arnold_has_a_little_cat}

### [SOLVED] 题目名称 the year we were 16（2025黑龙江省赛）

题目附件：https://pan.baidu.com/s/1S-dm0upCi3cHwLEp0f-FPQ?pwd=i8hw 提取码: i8hw

题目附件：https://pan.baidu.com/s/1S-dm0upCi3cHwLEp0f-FPQ?pwd=i8hw 提取码: i8hw

#### 常规解

题目附件给了一张文本头部数据被篡改后的 BMP 图片，010 打开提示报错

当我们把模板中的这两个参数修正后，虽然 010 还提示报错，但是BMP 图片已经能正常显示了

然后我们拿 stegsolve 打开，一个 Plane 一个 Plane 地查看，发现以下几个平面存在隐写的信息

| |

| |

| |

因此我们把这几个平面上对应的信息提取出来，即可得到最后的 flag： DASCTF{RGB_five_six_five_takes_you_back_to_old_live}

#### 原理详解(感谢八神)

010打开发现文件头中的biBitCount和biCompression均为0，这很明显不正常，因此需要修复文件头。

biBitCount是Bitmap位图每个像素所占的位数，有1、4、8、16、24、32等

biCompression指定位图是否压缩，包括BI_RGB BI_RLE8 BI_RLE4 BI_BITFIELDS等情况。

接下来给出两种方式判断缺失的位图属性。

方法一：

由于图像的宽高没有被更改，可以从010里读取出宽为256，高为192

那么全图像素数量为256x192=49152，而除去文件头后整个文件大小为 98370-54=98316 字节

两者之商约为2，说明每像素对应2字节16位，因此该图为16位的位图文件，biBitCount为16，然后遍历尝试biCompression即可

方法二

该方法需要对Bitmap位图有所了解，注意到文件头后的12个字节是 00 F8 00 00 E0 07 00 00 1F 00 00 00

这是16-bit rgb565 little-endian 格式位图的特征掩码

事实上，若将其每四个字节按小端序转为二进制数

将分别得到 1111100000000000 、 0000011111100000、 0000000000011111`

这正是 rgb565 le 格式中三个颜色分量对应的掩码，因此可以判断biBitCount为16，biCompression为rgb565对应的3

然后我们从图片中的文字： Little-endian SIxteen-bits BMP 把大写字母连起来可以得到提示： LSB

当然按照上面的方法用 stegsolve 打开也能看出LSB隐写的痕迹

接下来处理16位rgb565le格式的LSB隐写，对于此类格式，每个像素的RGB分量合计占据16个bit(2字节)

按照R5G6B5的顺序排列后再以小端序存储，即 GGGBBBBB RRRRRGGG 的形式

容易看出，RGB三个分量的取值范围分别是0-0x1F、0-0x3F、0-0x1F

在渲染时，会将其放大到 0-0xFF，例如对R分量，有 R = R * 0xFF / 0x1F

因此，实际渲染结果的颜色值最末位是计算得到的，无法携带隐藏信息

实际有意义的“末位”应为每个颜色分量存储值的末位，即GG G BBBB B RRRR R GGG

实际上，也就是换算后的 RRRR R RRR GGGGG G GG BBBB B BBB 加粗的这三位

知道了原理后，我们写个脚本提取LSB隐写的数据即可，这里要注意的一点就是BMP文件是倒着存储像素数据的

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

| import libnum def extract_lsb ( byte_data ): bin_data = bin ( int . from_bytes ( byte_data , 'big' ))[ 2 :] . zfill ( 16 ) lsb_bit = bin_data [ 12 ] + bin_data [ 2 ] + bin_data [ 7 ] return lsb_bit with open ( '16.bmp' , 'rb' ) as f : data = f . read ()[ - 512 :] # 读取BMP第一行的像素数据 lsb_data = '' flag = '' for i in range ( 0 , 512 , 2 ): lsb_data += extract_lsb ( data [ i : i + 2 ]) print ( libnum . b2s ( lsb_data )) # b'DASCTF{RGB_five_six_five_takes_you_back_to_old_live}' |

```
import
 
libnum

def
 
extract_lsb
(
byte_data
):

 
bin_data
 
=
 
bin
(
int
.
from_bytes
(
byte_data
,
 
'big'
))[
2
:]
.
zfill
(
16
)

 
lsb_bit
 
=
 
bin_data
[
12
]
 
+
 
bin_data
[
2
]
 
+
 
bin_data
[
7
]

 
return
 
lsb_bit

with
 
open
(
'16.bmp'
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
()[
-
512
:]
 
# 读取BMP第一行的像素数据

lsb_data
 
=
 
''

flag
 
=
 
''

for
 
i
 
in
 
range
(
0
,
512
,
2
):

 
lsb_data
 
+=
 
extract_lsb
(
data
[
i
:
 
i
+
2
])

print
(
libnum
.
b2s
(
lsb_data
))

# b'DASCTF{RGB_five_six_five_takes_you_back_to_old_live}'
```

根据上面的分析，也可以用 stegsolve 工具直接从渲染后的图像中得到隐写信息(也就解释了常规解中为啥要选那几个平面)

### [SOLVED] 题目名称 Really Good Binaural Audio（2025 浙江省赛决赛）

这道题在 @八神 师傅的帮助下成功解出，在这里感谢一下 @八神

这道题在 @八神 师傅的帮助下成功解出，在这里感谢一下 @八神

题目附件： https://pan.baidu.com/s/1GEwoipItgy4NDaadnA2Wkw?pwd=nvm3 提取码: nvm3

题面信息： Tell me when you sight the sound.

题面信息：

Tell me when you sight the sound.

附件给了一个 flag.wav 的音频文件，我们用 Audacity 打开，在频谱图中可以看到表示题目名称的字符串

我们可以先写个脚本来查看一下这个音频的基本信息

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

| import wave def get_info (): with wave . open ( "flag.wav" , 'rb' ) as wf : n_channels = wf . getnchannels () samplewidth_bytes = wf . getsampwidth () bits_per_sample = samplewidth_bytes * 8 framerate = wf . getframerate () n_frames = wf . getnframes () duration = n_frames / framerate print ( f "通道数: { n_channels } " ) print ( f "每个采样的字节数: { samplewidth_bytes } " ) print ( f "每个采样的位数: { bits_per_sample } " ) print ( f "采样率: { framerate } " ) print ( f "总帧数: { n_frames } " ) print ( f "时长(秒): { duration } " ) # 通道数: 2 # 每个采样的字节数: 2 # 每个采样的位数: 16 # 采样率: 22050 # 总帧数: 3884905 # 时长(秒): 176.18616780045352 |

```
import
 
wave

def
 
get_info
():

 
with
 
wave
.
open
(
"flag.wav"
,
'rb'
)
 
as
 
wf
:

 
n_channels
 
=
 
wf
.
getnchannels
()

 
samplewidth_bytes
 
=
 
wf
.
getsampwidth
()

 
bits_per_sample
 
=
 
samplewidth_bytes
 
*
 
8

 
framerate
 
=
 
wf
.
getframerate
()

 
n_frames
 
=
 
wf
.
getnframes
()

 
duration
 
=
 
n_frames
 
/
 
framerate

 
print
(
f
"通道数: 
{
n_channels
}
"
)

 
print
(
f
"每个采样的字节数: 
{
samplewidth_bytes
}
"
)

 
print
(
f
"每个采样的位数: 
{
bits_per_sample
}
"
)

 
print
(
f
"采样率: 
{
framerate
}
"
)

 
print
(
f
"总帧数: 
{
n_frames
}
"
)

 
print
(
f
"时长(秒): 
{
duration
}
"
)

 
# 通道数: 2

 
# 每个采样的字节数: 2

 
# 每个采样的位数: 16

 
# 采样率: 22050

 
# 总帧数: 3884905

 
# 时长(秒): 176.18616780045352
```

发现是双声道，采样的精度是 16bit，因此每个采样点双声道就包含 32bit 的数据

总的采样点数为3884905，分解一下可以得到 3884905 = 5 x 761 x 1021

把题目名中每个单词的首字母连起来可以得到 RGBA 这个提示，猜测是要我们把这些数据转为 RGBA 像素

并且频谱图中也提示了我们：左声道是 RG，右声道则是 BA

因为是 RGBA 图像，并且我们之前分析得到每个采样点双声道包含 32bit 的数据

因此猜测 RGBA 每个通道就都是 8bit 的数据，但是图像的宽高是什么呢？

我们可以写个脚本来查看一下具体的数据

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

| from scipy.io import wavfile def func1 (): sample_rate , data = wavfile . read ( "flag.wav" ) for idx ,[ left_val , right_val ] in enumerate ( data [: 100 ]): if idx % 5 == 0 : print ( f " { '=' * 50 } " ) r , g = ( left_val >> 8 ) & 0xFF , left_val & 0xFF b , a = ( right_val >> 8 ) & 0xFF , right_val & 0xFF left_val , right_val = int ( left_val ), int ( right_val ) r , g , b , a = int ( r ), int ( g ), int ( b ), int ( a ) print ( f " { left_val , right_val } -> { ( r , g , b , a ) } " ) |

```
from
 
scipy.io
 
import
 
wavfile

def
 
func1
():

 
sample_rate
,
 
data
 
=
 
wavfile
.
read
(
"flag.wav"
)

 
for
 
idx
,[
left_val
,
right_val
]
 
in
 
enumerate
(
data
[:
100
]):

 
if
 
idx
 
%
 
5
 
==
 
0
:

 
print
(
f
"
{
'='
*
50
}
"
)

 
r
,
 
g
 
=
 
(
left_val
 
>>
 
8
)
 
&
 
0xFF
,
 
left_val
 
&
 
0xFF

 
b
,
 
a
 
=
 
(
right_val
 
>>
 
8
)
 
&
 
0xFF
,
 
right_val
 
&
 
0xFF

 
left_val
,
 
right_val
 
=
 
int
(
left_val
),
 
int
(
right_val
)

 
r
,
 
g
,
 
b
,
 
a
 
=
 
int
(
r
),
 
int
(
g
),
 
int
(
b
),
 
int
(
a
)

 
print
(
f
"
{
left_val
,
right_val
}
 -> 
{
(
r
,
g
,
b
,
a
)
}
"
)
```

仔细观察我们就会发现，这个像素点的分布大致是以5个像素点的数据为一组的

因此我们从之前的总采样点数：3884905 = 5 x 761 x 1021，就可以判断图像宽高就是 1021 x 761 或者 761 x 1021

我们写个脚本提取一下数据，然后转为RGBA像素点

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 |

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
```

| from PIL import Image from scipy.io import wavfile def solve (): sample_rate , data = wavfile . read ( "flag.wav" ) img = Image . new ( 'RGBA' , ( 1021 , 761 )) for y in range ( 761 ): for x in range ( 1021 ): i = ( x + y * 1021 ) * 5 # 5个采样点一组 left_val = data [ i ][ 0 ] # 左声道的数据 right_val = data [ i ][ 1 ] # 右声道的数据 r , g = ( left_val >> 8 ) & 0xFF , left_val & 0xFF # 高 8 位 -> R，低 8 位 -> G b , a = ( right_val >> 8 ) & 0xFF , right_val & 0xFF # 高 8 位 -> B，低 8 位 -> A r , g , b , a = int ( r ), int ( g ), int ( b ), int ( a ) # np.int16 转为 int 类型 img . putpixel (( x , y ), ( r , g , b , a )) img . show () img . save ( 'flag.png' ) |

```
from
 
PIL
 
import
 
Image

from
 
scipy.io
 
import
 
wavfile

def
 
solve
():

 
sample_rate
,
 
data
 
=
 
wavfile
.
read
(
"flag.wav"
)

 
img
 
=
 
Image
.
new
(
'RGBA'
,
 
(
1021
,
 
761
))

 
for
 
y
 
in
 
range
(
761
):

 
for
 
x
 
in
 
range
(
1021
):

 
i
 
=
 
(
x
 
+
 
y
 
*
 
1021
)
 
*
 
5
 
# 5个采样点一组

 
left_val
 
=
 
data
[
i
][
0
]
 
# 左声道的数据

 
right_val
 
=
 
data
[
i
][
1
]
 
# 右声道的数据

 
r
,
 
g
 
=
 
(
left_val
 
>>
 
8
)
 
&
 
0xFF
,
 
left_val
 
&
 
0xFF
 
# 高 8 位 -> R，低 8 位 -> G

 
b
,
 
a
 
=
 
(
right_val
 
>>
 
8
)
 
&
 
0xFF
,
 
right_val
 
&
 
0xFF
 
# 高 8 位 -> B，低 8 位 -> A

 
r
,
 
g
,
 
b
,
 
a
 
=
 
int
(
r
),
 
int
(
g
),
 
int
(
b
),
 
int
(
a
)
 
# np.int16 转为 int 类型

 
img
.
putpixel
((
x
,
 
y
),
 
(
r
,
 
g
,
 
b
,
 
a
))

 
img
.
show
()

 
img
.
save
(
'flag.png'
)
```

运行以上脚本后即可得到下图，flag 可能有点模糊，不过硬看也能看出来

如果想要更清晰的 flag，可以到 stegsolve 中调整一下

DASCTF{A_1s_for_Audio_1n_RGBA}

当然，这里如果没注意到像素分布是 5 个一组，这题也是可以做的，就是出来的图像可能会有点变形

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

| from PIL import Image from scipy.io import wavfile def solve (): sample_rate , data = wavfile . read ( "flag.wav" ) img = Image . new ( 'RGBA' , ( 5105 , 761 )) for y in range ( 761 ): for x in range ( 5105 ): i = x + y * 5105 left_val = data [ i ][ 0 ] # 左声道的数据 right_val = data [ i ][ 1 ] # 右声道的数据 r , g = ( left_val >> 8 ) & 0xFF , left_val & 0xFF # 高 8 位 -> R，低 8 位 -> G b , a = ( right_val >> 8 ) & 0xFF , right_val & 0xFF # 高 8 位 -> B，低 8 位 -> A r , g , b , a = int ( r ), int ( g ), int ( b ), int ( a ) # np.int16 转为 int 类型 img . putpixel (( x , y ), ( r , g , b , a )) img . show () img . save ( 'flag.png' ) |

```
from
 
PIL
 
import
 
Image

from
 
scipy.io
 
import
 
wavfile

def
 
solve
():

 
sample_rate
,
 
data
 
=
 
wavfile
.
read
(
"flag.wav"
)

 
img
 
=
 
Image
.
new
(
'RGBA'
,
 
(
5105
,
 
761
))

 
for
 
y
 
in
 
range
(
761
):

 
for
 
x
 
in
 
range
(
5105
):

 
i
 
=
 
x
 
+
 
y
 
*
 
5105

 
left_val
 
=
 
data
[
i
][
0
]
 
# 左声道的数据

 
right_val
 
=
 
data
[
i
][
1
]
 
# 右声道的数据

 
r
,
 
g
 
=
 
(
left_val
 
>>
 
8
)
 
&
 
0xFF
,
 
left_val
 
&
 
0xFF
 
# 高 8 位 -> R，低 8 位 -> G

 
b
,
 
a
 
=
 
(
right_val
 
>>
 
8
)
 
&
 
0xFF
,
 
right_val
 
&
 
0xFF
 
# 高 8 位 -> B，低 8 位 -> A

 
r
,
 
g
,
 
b
,
 
a
 
=
 
int
(
r
),
 
int
(
g
),
 
int
(
b
),
 
int
(
a
)
 
# np.int16 转为 int 类型

 
img
.
putpixel
((
x
,
 
y
),
 
(
r
,
 
g
,
 
b
,
 
a
))

 
img
.
show
()

 
img
.
save
(
'flag.png'
)
```

附：完整解题脚本

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 |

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
```

| from PIL import Image from scipy.io import wavfile def func1 (): sample_rate , data = wavfile . read ( "flag.wav" ) for idx ,[ l , r ] in enumerate ( data [: 100 ]): if idx % 5 == 0 : print ( f " { '=' * 50 } " ) r , g = ( l >> 8 ) & 0xFF , l & 0xFF b , a = ( r >> 8 ) & 0xFF , r & 0xFF l , r = int ( l ), int ( r ) r , g , b , a = int ( r ), int ( g ), int ( b ), int ( a ) print ( f " { l , r } -> { ( r , g , b , a ) } " ) def solve (): sample_rate , data = wavfile . read ( "flag.wav" ) img = Image . new ( 'RGBA' , ( 1021 , 761 )) for y in range ( 761 ): for x in range ( 1021 ): i = ( x + y * 1021 ) * 5 # 5个采样点一组 left_val = data [ i ][ 0 ] # 左声道的数据 right_val = data [ i ][ 1 ] # 右声道的数据 r , g = ( left_val >> 8 ) & 0xFF , left_val & 0xFF # 高 8 位 -> R，低 8 位 -> G b , a = ( right_val >> 8 ) & 0xFF , right_val & 0xFF # 高 8 位 -> B，低 8 位 -> A r , g , b , a = int ( r ), int ( g ), int ( b ), int ( a ) # np.int16 转为 int 类型 img . putpixel (( x , y ), ( r , g , b , a )) img . show () img . save ( 'flag.png' ) if __name__ == '__main__' : func1 () solve () |

```
from
 
PIL
 
import
 
Image

from
 
scipy.io
 
import
 
wavfile

def
 
func1
():

 
sample_rate
,
 
data
 
=
 
wavfile
.
read
(
"flag.wav"
)

 
for
 
idx
,[
l
,
r
]
 
in
 
enumerate
(
data
[:
100
]):

 
if
 
idx
 
%
 
5
 
==
 
0
:

 
print
(
f
"
{
'='
*
50
}
"
)

 
r
,
 
g
 
=
 
(
l
 
>>
 
8
)
 
&
 
0xFF
,
 
l
 
&
 
0xFF

 
b
,
 
a
 
=
 
(
r
 
>>
 
8
)
 
&
 
0xFF
,
 
r
 
&
 
0xFF

 
l
,
 
r
 
=
 
int
(
l
),
 
int
(
r
)

 
r
,
 
g
,
 
b
,
 
a
 
=
 
int
(
r
),
 
int
(
g
),
 
int
(
b
),
 
int
(
a
)

 
print
(
f
"
{
l
,
r
}
 -> 
{
(
r
,
g
,
b
,
a
)
}
"
)

def
 
solve
():

 
sample_rate
,
 
data
 
=
 
wavfile
.
read
(
"flag.wav"
)

 
img
 
=
 
Image
.
new
(
'RGBA'
,
 
(
1021
,
 
761
))

 
for
 
y
 
in
 
range
(
761
):

 
for
 
x
 
in
 
range
(
1021
):

 
i
 
=
 
(
x
 
+
 
y
 
*
 
1021
)
 
*
 
5
 
# 5个采样点一组

 
left_val
 
=
 
data
[
i
][
0
]
 
# 左声道的数据

 
right_val
 
=
 
data
[
i
][
1
]
 
# 右声道的数据

 
r
,
 
g
 
=
 
(
left_val
 
>>
 
8
)
 
&
 
0xFF
,
 
left_val
 
&
 
0xFF
 
# 高 8 位 -> R，低 8 位 -> G

 
b
,
 
a
 
=
 
(
right_val
 
>>
 
8
)
 
&
 
0xFF
,
 
right_val
 
&
 
0xFF
 
# 高 8 位 -> B，低 8 位 -> A

 
r
,
 
g
,
 
b
,
 
a
 
=
 
int
(
r
),
 
int
(
g
),
 
int
(
b
),
 
int
(
a
)
 
# np.int16 转为 int 类型

 
img
.
putpixel
((
x
,
 
y
),
 
(
r
,
 
g
,
 
b
,
 
a
))

 
img
.
show
()

 
img
.
save
(
'flag.png'
)

if
 
__name__
 
==
 
'__main__'
:

 
func1
()

 
solve
()
```

然后除了以上预期的解法以外， @脉冲星 师傅还有一种非预期的解法

首先就是提取音频的数据，然后把双声道的低8位数据转为字节连起来并导出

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

| from scipy.io import wavfile def solve (): sample_rate , data = wavfile . read ( "flag.wav" ) data1 = [] data2 = [] res = [] for item in data : data1 . append ( int ( item [ 0 ] & 0xFF )) data2 . append ( int ( item [ 1 ] & 0xFF )) res . extend ( data1 ) res . extend ( data2 ) print ( res [: 100 ]) with open ( 'out.data' , 'wb' ) as f : f . write ( bytes ( res )) if __name__ == "__main__" : solve () |

```
from
 
scipy.io
 
import
 
wavfile

def
 
solve
():

 
sample_rate
,
 
data
 
=
 
wavfile
.
read
(
"flag.wav"
)

 
data1
 
=
 
[]

 
data2
 
=
 
[]

 
res
 
=
 
[]

 

 
for
 
item
 
in
 
data
:

 
data1
.
append
(
int
(
item
[
0
]
 
&
 
0xFF
))

 
data2
.
append
(
int
(
item
[
1
]
 
&
 
0xFF
))

 
res
.
extend
(
data1
)

 
res
.
extend
(
data2
)

 
print
(
res
[:
100
])

 
with
 
open
(
'out.data'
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
bytes
(
res
))

if
 
__name__
 
==
 
"__main__"
:

 
solve
()
```

然后把导出的.data文件拉入GIMP调整位移和宽高，这样也能得到图片和其中的flag，而且这样做甚至比预期解看的更清晰

### [SOLVED] 题目名称 Just Not Good

题目附件： https://pan.baidu.com/s/12j_kEm7Vw0PETvJ8GSiC8g?pwd=u7q6 提取码: u7q6

题目附件： https://pan.baidu.com/s/12j_kEm7Vw0PETvJ8GSiC8g?pwd=u7q6 提取码: u7q6

#### 常规解

解压附件压缩包可以得到一个 file ，但是打开发现有PNG的文件头，但改后缀为 .png 后图片无法正常显示

在010中打开图片，发现PNG头还在，但是尾部已经损坏了，并且发现里面由一大串 02 1A 00 00

因此猜测是异或了 02 1A 00 00 ，因此我们用CyberChef异或一下

异或完后下载到本地，再用010打开，PNG头坏了也没事

尝试foremost一下，发现可以得到下图

其实我们在010中爆搜也能找到JPG的头，因此也可以手动提取

得到上述图片后，用010改一下图片的高度，可以得到部分 flag：

ASCTF{fab6ce57e3131f1635b0

c953debe67ac165f}

我这里是随便把图片的高度调了一个比较大的值发现就可以看到下面的字符

但是其实我们也可以根据crc32爆破得到图像正确的高度：1023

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

| def burp_heighe ( data ): for i in range ( 0xFFFF ): # >i 大端序有符号帧数 # print(struct.pack('>i', i)) stream = data [ 12 : 20 ] + struct . pack ( '>i' , i ) + data [ 24 : 32 ] crc32_value = binascii . crc32 ( stream ) . to_bytes ( 4 , 'big' ) # print(crc32_value) # print(data[32:36]) if crc32_value == data [ 32 : 36 ]: print ( f "[+] CRC32爆破成功, 图像高度为: { i } ( { struct . pack ( '>i' , i ) . hex () } )" ) break # [+] CRC32爆破成功, 图像高度为: 1023 (000003ff) |

```
def
 
burp_heighe
(
data
):

 
for
 
i
 
in
 
range
(
0xFFFF
):

 
# >i 大端序有符号帧数

 
# print(struct.pack('>i', i))

 
stream
 
=
 
data
[
12
:
20
]
 
+
 
struct
.
pack
(
'>i'
,
 
i
)
 
+
 
data
[
24
:
32
]

 
crc32_value
 
=
 
binascii
.
crc32
(
stream
)
.
to_bytes
(
4
,
 
'big'
)

 
# print(crc32_value)

 
# print(data[32:36])

 
if
 
crc32_value
 
==
 
data
[
32
:
36
]:

 
print
(
f
"[+] CRC32爆破成功, 图像高度为: 
{
i
}
 (
{
struct
.
pack
(
'>i'
,
 
i
)
.
hex
()
}
)"
)

 
break

 
# [+] CRC32爆破成功, 图像高度为: 1023 (000003ff)
```

还剩下几个字符不知道，尝试回去看剩下的数据，发现剩下的数据里有PNG的IDAT数据

通过解析JNG的参数，我们可以知道这个PNG的参数： 宽高与JPG一致、色深为1、色彩类型是灰度 （具体分析在下面原理详解里）

因此我们可以手动把IDAT的数据先提取出来，这里提取的时候要注意两个点

第一个就是JDAT前面的四字节是数据长度，需要删除

第二个就是JPG数据的后面四字节是crc校验，也需要删除

然后构造PNG头以及IHDR chunk，修个crc即可恢复出IDAT chunk中的内容，如下所示

修复完成后即可得到下面的这张PNG

把两张图片合起来看，删去黑色框框遮掉的内容即可得到最后的flag： DASCTF{fab6c57e311163b0c93dee6ac65e8ce3}

#### 原理详解(感谢八神)

前面异或的步骤是一样的，我们重点看异或后的数据

文件头为 \8BJNG ，第一个chunk为JHDR，后续可以看到bKGD、sRGB、IDAT、JDAT和IEND等chunk，说明这很可能是一个基于PNG结构的扩展格式。

实际上可以查到，这是MNG图像格式规范的子集， JNG (JPEG Network Graphics)格式 。

由于MNG和JNG格式均未得到推广，很少有图像查看器和编辑器支持该格式 如Xnview等软件支持查看JNG格式，但直接打开并不能得到有效信息 Google和百度前两页能够搜索到的在线转换工具或ImageMagick也无法完整转换该图像 此外，JDAT chunk实际上包含了一个完整的JPG格式图像数据。

由于MNG和JNG格式均未得到推广，很少有图像查看器和编辑器支持该格式

如Xnview等软件支持查看JNG格式，但直接打开并不能得到有效信息

Google和百度前两页能够搜索到的在线转换工具或ImageMagick也无法完整转换该图像

此外，JDAT chunk实际上包含了一个完整的JPG格式图像数据。

为了还原图像内容，首先参照上面的JNG格式规范对JHDR chunk进行分析：

00 00 00 10 长度位 4A 48 44 52 标志位 00 00 03 F9 宽度 00 00 03 00 高度 0E 色彩类型，14对应Color-alpha，即带Alpha通道的彩色 08 采样深度，8对应8-bit 08 00 压缩方法和交错方法，与上一行一样都是JPG数据部分的参数 01 Alpha透明通道的采样深度，1对应1-bit 00 表示Alpha透明通道数据为PNG的IDAT格式 00 00 Alpha透明通道的扫描线和交错方法，基本上只能是0，不重要 37 07 D9 95 CRC校验位

00 00 00 10 长度位

4A 48 44 52 标志位

00 00 03 F9 宽度

00 00 03 00 高度

0E 色彩类型，14对应Color-alpha，即带Alpha通道的彩色

08 采样深度，8对应8-bit

08 00 压缩方法和交错方法，与上一行一样都是JPG数据部分的参数

01 Alpha透明通道的采样深度，1对应1-bit

00 表示Alpha透明通道数据为PNG的IDAT格式

00 00 Alpha透明通道的扫描线和交错方法，基本上只能是0，不重要

37 07 D9 95 CRC校验位

综合上述分析，这是一个带透明通道的彩色JNG图像，其彩色部分储存在JDAT chunk中的JPEG格式图像数据里

透明通道数据储存在IDAT chunk中的PNG格式数据块里，分别还原两个部分即可得到完整图像信息（JNG是同时有JDAT和IDAT的）

第一部分图像的提取，可以参考上面的常规解，用foremost或者010手动提取都可以

就是这里要注意，图像的高度被篡改了(可以用TweakPNG工具检测)，包含两个地方（JHDR chunk 和 JPG图像的 SOFx chunk）

因此我们可以写个脚本爆破得到图像高度，不考虑图像的宽度是因为提取出来的JPG是可以正常显示的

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

| def burp_heighe ( data ): for i in range ( 0xFFFF ): # >i 大端序有符号帧数 # print(struct.pack('>i', i)) stream = data [ 12 : 20 ] + struct . pack ( '>i' , i ) + data [ 24 : 32 ] crc32_value = binascii . crc32 ( stream ) . to_bytes ( 4 , 'big' ) # print(crc32_value) # print(data[32:36]) if crc32_value == data [ 32 : 36 ]: print ( f "[+] CRC32爆破成功, 图像高度为: { i } ( { struct . pack ( '>i' , i ) . hex () } )" ) break # [+] CRC32爆破成功, 图像高度为: 1023 (000003ff) def fix_height ( data ): # JHDR chunk data = data . replace ( b ' \x00\x00\x03\xF9\x00\x00\x03\x00 ' , b ' \x00\x00\x03\xF9\x00\x00\x03\xFF ' ) # SOFx chunk data = data . replace ( b ' \x03\x00\x03\xF9 ' , b ' \x03\xFF\x03\xF9 ' ) with open ( 'fixed.jng' , 'wb' ) as f : f . write ( data ) print ( f "[+] 图像高度修复完成, 保存至 fixed.jng" ) def extract_jpg ( jng_file ): with open ( jng_file , 'rb' ) as f : data = f . read () jpg_data = data . split ( b ' \x4A\x44\x41\x54 ' )[ 1 ] . split ( b ' \x00\x00\x00\x00\x49\x45\xAE\x42 ' )[ 0 ] with open ( 'extracted.jpg' , 'wb' ) as f : f . write ( jpg_data ) print ( f "[+] JPG图像提取完成, 保存至 extracted.jpg" ) |

```
def
 
burp_heighe
(
data
):

 
for
 
i
 
in
 
range
(
0xFFFF
):

 
# >i 大端序有符号帧数

 
# print(struct.pack('>i', i))

 
stream
 
=
 
data
[
12
:
20
]
 
+
 
struct
.
pack
(
'>i'
,
 
i
)
 
+
 
data
[
24
:
32
]

 
crc32_value
 
=
 
binascii
.
crc32
(
stream
)
.
to_bytes
(
4
,
 
'big'
)

 
# print(crc32_value)

 
# print(data[32:36])

 
if
 
crc32_value
 
==
 
data
[
32
:
36
]:

 
print
(
f
"[+] CRC32爆破成功, 图像高度为: 
{
i
}
 (
{
struct
.
pack
(
'>i'
,
 
i
)
.
hex
()
}
)"
)

 
break

 
# [+] CRC32爆破成功, 图像高度为: 1023 (000003ff)

def
 
fix_height
(
data
):

 
# JHDR chunk

 
data
 
=
 
data
.
replace
(
b
'
\x00\x00\x03\xF9\x00\x00\x03\x00
'
,
 
b
'
\x00\x00\x03\xF9\x00\x00\x03\xFF
'
)

 
# SOFx chunk

 
data
 
=
 
data
.
replace
(
b
'
\x03\x00\x03\xF9
'
,
 
b
'
\x03\xFF\x03\xF9
'
)

 
with
 
open
(
'fixed.jng'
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
data
)

 
print
(
f
"[+] 图像高度修复完成, 保存至 fixed.jng"
)

def
 
extract_jpg
(
jng_file
):

 
with
 
open
(
jng_file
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

 
jpg_data
 
=
 
data
.
split
(
b
'
\x4A\x44\x41\x54
'
)[
1
]
.
split
(
b
'
\x00\x00\x00\x00\x49\x45\xAE\x42
'
)[
0
]

 
with
 
open
(
'extracted.jpg'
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
jpg_data
)

 
print
(
f
"[+] JPG图像提取完成, 保存至 extracted.jpg"
)
```

接下来要处理Alpha透明通道，根据之前的分析，已知透明通道数据以PNG的IDAT chunk模式存储，且位深度为1，宽高与JNG图像的宽高一致

因此这里至少有两种方法可以得到透明通道信息：

第一种是根据已知宽高、色深（1）、色彩类型（灰度）构造PNG文件头和IHDR chunk，将其转为灰度图像处理（详见上面的常规解）

第二种是直接读取IDAT块的数据并重构扫描线，以下详细说一下这第二种方法

根据PNG格式规范，IDAT块中包含的是zlib压缩数据，图像信息以扫描线形式构成，图像每行对应一条扫描线

每条扫描线的数据开头8位(1字节)是过滤函数信息，接下来按从左到右的顺序记录每个像素信息，最后补齐为8的倍数

那么对于本题，色深为1，图像宽度为1017，则每行扫描线占据数据长度： 8 + 1 * 1017 + 7(Padding) = 1032 bit = 129 byte

所以IDAT chunk中的zlib压缩数据解压后长度应为：129 * 1023 byte

这是可以验证的，因此其实我们也可以由解压后数据长度反推出透明通道内容

对于1 bit深度的透明通道，1对应完全透明（即8 bit色深下A通道的255），0对应完全不透明（即8 bit色深下A通道的0）

把透明通道内容和之前得到的图像内容合成在一起即可得到完整图像

并且我们还注意到JNG图像里的bKGD chunk，内容为：00 FF 00 FF 00 FF

根据规范，bKGD chunk储存背景色，每16 bit(2字节)对应一个颜色通道，色深较小的情况下高位用0补齐

因此这里的背景色实际上是#FFFFFF，RGB的表示为(255, 255, 255)，也就是纯白色背景

合成透明通道时可以把完全透明的部分置为白色，也可以添加透明通道并保存为PNG等支持透明通道的格式，这里采取后一种做法

最后的解题脚本如下：

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 |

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
```

| import zlib import struct import binascii from PIL import Image def xor_decode (): with open ( 'file' , 'rb' ) as f : data = f . read () newdata = b '' key = b ' \x02\x1a\x00\x00 ' for i in range ( len ( data )): newdata += bytes ([ data [ i ] ^ key [ i % len ( key )]]) return newdata def burp_heighe ( data ): for i in range ( 0xFFFF ): # >i 大端序有符号帧数 # print(struct.pack('>i', i)) stream = data [ 12 : 20 ] + struct . pack ( '>i' , i ) + data [ 24 : 32 ] crc32_value = binascii . crc32 ( stream ) . to_bytes ( 4 , 'big' ) # print(crc32_value) # print(data[32:36]) if crc32_value == data [ 32 : 36 ]: print ( f "[+] CRC32爆破成功, 图像高度为: { i } ( { struct . pack ( '>i' , i ) . hex () } )" ) break # [+] CRC32爆破成功, 图像高度为: 1023 (000003ff) def fix_height ( data ): # JHDR chunk data = data . replace ( b ' \x00\x00\x03\xF9\x00\x00\x03\x00 ' , b ' \x00\x00\x03\xF9\x00\x00\x03\xFF ' ) # SOFx chunk data = data . replace ( b ' \x03\x00\x03\xF9 ' , b ' \x03\xFF\x03\xF9 ' ) with open ( 'fixed.jng' , 'wb' ) as f : f . write ( data ) print ( f "[+] 图像高度修复完成, 保存至 fixed.jng" ) def extract_jpg ( jng_file ): with open ( jng_file , 'rb' ) as f : data = f . read () jpg_data = data . split ( b ' \x4A\x44\x41\x54 ' )[ 1 ] . split ( b ' \x00\x00\x00\x00\x49\x45\xAE\x42 ' )[ 0 ] with open ( 'extracted.jpg' , 'wb' ) as f : f . write ( jpg_data ) print ( f "[+] JPG图像提取完成, 保存至 extracted.jpg" ) def jng2png ( data ): zlibdata = data . split ( b 'IDAT' )[ 1 ] . split ( b ' \x4A\x44\x41\x54 ' )[ 0 ] zlibdata = zlibdata [: - 8 ] # 去掉IDAT chunk的CRC32 alphadata = zlib . decompress ( zlibdata ) jpg = Image . open ( 'extracted.jpg' ) img1 = Image . new ( 'RGBA' , jpg . size ) img2 = Image . new ( 'L' , jpg . size ) for y in range ( jpg . size [ 1 ]): for x in range ( jpg . size [ 0 ]): # 提取透明度 # 每行扫描线占据数据长度为 129 字节 (1 字节滤波器 + 128 字节 alpha 数据) # x // 8 计算当前像素在第几个字节中, 因为是1位/像素，8个像素 = 1个字节 # x % 8 计算像素在字节中的位位置（0-7） alpha = ( alphadata [ y * 129 + x // 8 + 1 ] >> ( 7 - x % 8 ) & 1 ) * 255 img1 . putpixel (( x , y ), tuple ( list ( jpg . getpixel (( x , y ))) + [ alpha ])) img2 . putpixel (( x , y ), 255 ) if alpha == 255 else img2 . putpixel (( x , y ), 0 ) img1 . save ( 'combine.png' ) img2 . save ( 'alpha_mask.png' ) if __name__ == '__main__' : new_data = xor_decode () # burp_heighe(new_data) # 1023 (000003ff) # fix_height(new_data) # extract_jpg('fixed.jng') jng2png ( new_data ) |

```
import
 
zlib

import
 
struct

import
 
binascii

from
 
PIL
 
import
 
Image

def
 
xor_decode
():

 
with
 
open
(
'file'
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

 
newdata
 
=
 
b
''

 
key
 
=
 
b
'
\x02\x1a\x00\x00
'

 
for
 
i
 
in
 
range
(
len
(
data
)):

 
newdata
 
+=
 
bytes
([
data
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
)]])

 
return
 
newdata

def
 
burp_heighe
(
data
):

 
for
 
i
 
in
 
range
(
0xFFFF
):

 
# >i 大端序有符号帧数

 
# print(struct.pack('>i', i))

 
stream
 
=
 
data
[
12
:
20
]
 
+
 
struct
.
pack
(
'>i'
,
 
i
)
 
+
 
data
[
24
:
32
]

 
crc32_value
 
=
 
binascii
.
crc32
(
stream
)
.
to_bytes
(
4
,
 
'big'
)

 
# print(crc32_value)

 
# print(data[32:36])

 
if
 
crc32_value
 
==
 
data
[
32
:
36
]:

 
print
(
f
"[+] CRC32爆破成功, 图像高度为: 
{
i
}
 (
{
struct
.
pack
(
'>i'
,
 
i
)
.
hex
()
}
)"
)

 
break

 
# [+] CRC32爆破成功, 图像高度为: 1023 (000003ff)

def
 
fix_height
(
data
):

 
# JHDR chunk

 
data
 
=
 
data
.
replace
(
b
'
\x00\x00\x03\xF9\x00\x00\x03\x00
'
,
 
b
'
\x00\x00\x03\xF9\x00\x00\x03\xFF
'
)

 
# SOFx chunk

 
data
 
=
 
data
.
replace
(
b
'
\x03\x00\x03\xF9
'
,
 
b
'
\x03\xFF\x03\xF9
'
)

 
with
 
open
(
'fixed.jng'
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
data
)

 
print
(
f
"[+] 图像高度修复完成, 保存至 fixed.jng"
)

def
 
extract_jpg
(
jng_file
):

 
with
 
open
(
jng_file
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

 
jpg_data
 
=
 
data
.
split
(
b
'
\x4A\x44\x41\x54
'
)[
1
]
.
split
(
b
'
\x00\x00\x00\x00\x49\x45\xAE\x42
'
)[
0
]

 
with
 
open
(
'extracted.jpg'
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
jpg_data
)

 
print
(
f
"[+] JPG图像提取完成, 保存至 extracted.jpg"
)

def
 
jng2png
(
data
):

 
zlibdata
 
=
 
data
.
split
(
b
'IDAT'
)[
1
]
.
split
(
b
'
\x4A\x44\x41\x54
'
)[
0
]

 
zlibdata
 
=
 
zlibdata
[:
-
8
]
 
# 去掉IDAT chunk的CRC32

 
alphadata
 
=
 
zlib
.
decompress
(
zlibdata
)

 
jpg
 
=
 
Image
.
open
(
'extracted.jpg'
)

 
img1
 
=
 
Image
.
new
(
'RGBA'
,
 
jpg
.
size
)

 
img2
 
=
 
Image
.
new
(
'L'
,
 
jpg
.
size
)

 
for
 
y
 
in
 
range
(
jpg
.
size
[
1
]):

 
for
 
x
 
in
 
range
(
jpg
.
size
[
0
]):

 
# 提取透明度

 
# 每行扫描线占据数据长度为 129 字节 (1 字节滤波器 + 128 字节 alpha 数据)

 
# x // 8 计算当前像素在第几个字节中, 因为是1位/像素，8个像素 = 1个字节

 
# x % 8 计算像素在字节中的位位置（0-7）

 
alpha
 
=
 
(
alphadata
[
y
 
*
 
129
 
+
 
x
 
//
 
8
 
+
 
1
]
 
>>
 
(
7
 
-
 
x
 
%
 
8
)
 
&
 
1
)
 
*
 
255

 
img1
.
putpixel
((
x
,
 
y
),
 
tuple
(
list
(
jpg
.
getpixel
((
x
,
 
y
)))
 
+
 
[
alpha
]))

 
img2
.
putpixel
((
x
,
 
y
),
 
255
)
 
if
 
alpha
 
==
 
255
 
else
 
img2
.
putpixel
((
x
,
 
y
),
 
0
)

 
img1
.
save
(
'combine.png'
)

 
img2
.
save
(
'alpha_mask.png'
)

if
 
__name__
 
==
 
'__main__'
:

 
new_data
 
=
 
xor_decode
()

 
# burp_heighe(new_data) # 1023 (000003ff)

 
# fix_height(new_data)

 
# extract_jpg('fixed.jng')

 
jng2png
(
new_data
)
```

运行以上脚本后即可恢复出完整图像，为了方便识别我也导出了一个灰度图

因为是黑色背景+透明文字，所以我们最好在浅色背景的看图软件中打开，或者直接PS打开也行

综上，最后的flag为： DASCTF{fab6c57e311163b0c93dee6ac65e8ce3}

出题人还是太坏了，原图还用透明的框框给你遮掉几个之前JPG中的字符

出题人还是太坏了，原图还用透明的框框给你遮掉几个之前JPG中的字符

### [SOLVED] 题目名称 Boxing Boxer

题目附件： https://pan.baidu.com/s/195It-h7CBEXJ53-cV9MkoA?pwd=dahr 提取码: dahr 这道题的成功解决要感谢 @烛影摇红 师傅提供的解题思路

题目附件： https://pan.baidu.com/s/195It-h7CBEXJ53-cV9MkoA?pwd=dahr 提取码: dahr

这道题的成功解决要感谢 @烛影摇红 师傅提供的解题思路

题面信息如下：

A boxing boxer unbox a box in which another box boxes little boxes and boxes and boxes and so on. 翻译：一位拳击手打开一个箱子，里面装着另一个装满小箱子的箱子，而这些小箱子里面又装着更多的小箱子，如此这般，层层叠叠。

A boxing boxer unbox a box in which another box boxes little boxes and boxes and boxes and so on.

翻译：一位拳击手打开一个箱子，里面装着另一个装满小箱子的箱子，而这些小箱子里面又装着更多的小箱子，如此这般，层层叠叠。

解压附件压缩包，可以得到一个 flag.gif

尝试分帧提取，可以得到504张图片

尝试用 stegsolve 查看每张图片的LSB信息，并没有发现什么特殊的信息

然后尝试提取出GIF每一帧的间隔，可以得到如下内容，发现开头和结尾都是70，一共 32+31=63 个

| 1 |

```
1
```

| ['70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '50', '60', '50', '50', '50', '50', '50', '50', '60', '50', '60', '50', '60', '50', '60', '60', '50', '60', '60', '60', '50', '50', '50', '60', '50', '50', '50', '50', '60', '50', '50', '50', '60', '60', '60', '50', '50', '60', '50', '60', '60', '50', '60', '50', '60', '60', '50', '50', '60', '60', '60', '50', '60', '50', '50', '60', '60', '60', '50', '60', '50', '50', '60', '50', '60', '50', '60', '60', '60', '50', '60', '60', '60', '60', '60', '60', '50', '60', '60', '60', '60', '60', '60', '60', '60', '60', '50', '60', '60', '50', '60', '50', '50', '60', '50', '50', '50', '60', '60', '50', '50', '60', '50', '50', '60', '60', '50', '50', '50', '60', '60', '50', '50', '60', '50', '50', '50', '50', '50', '60', '50', '60', '50', '60', '60', '60', '60', '50', '50', '50', '50', '60', '60', '50', '60', '50', '50', '50', '50', '50', '60', '50', '60', '50', '50', '50', '60', '50', '60', '60', '60', '50', '60', '60', '60', '60', '50', '50', '50', '60', '50', '50', '50', '50', '60', '50', '60', '50', '60', '60', '50', '60', '60', '50', '60', '50', '60', '60', '50', '60', '60', '50', '50', '60', '60', '60', '50', '60', '50', '50', '50', '50', '50', '60', '50', '50', '50', '50', '60', '60', '50', '60', '50', '60', '60', '50', '50', '50', '50', '60', '60', '50', '50', '60', '60', '50', '50', '60', '50', '60', '50', '50', '50', '60', '50', '50', '60', '60', '60', '50', '50', '50', '60', '60', '60', '50', '50', '50', '60', '60', '50', '60', '50', '60', '50', '50', '60', '50', '50', '50', '50', '50', '60', '60', '60', '60', '50', '60', '60', '60', '60', '60', '60', '60', '50', '60', '50', '50', '60', '50', '60', '60', '60', '60', '50', '60', '60', '50', '50', '50', '60', '50', '50', '50', '60', '60', '50', '50', '60', '50', '50', '50', '60', '50', '60', '60', '60', '60', '60', '60', '60', '60', '60', '50', '50', '60', '50', '60', '60', '60', '50', '60', '50', '60', '60', '60', '50', '60', '50', '50', '50', '50', '50', '50', '60', '60', '50', '60', '60', '60', '50', '60', '60', '50', '50', '50', '50', '50', '60', '50', '50', '60', '50', '60', '50', '50', '60', '60', '50', '50', '60', '50', '50', '60', '60', '60', '50', '60', '50', '60', '60', '60', '60', '60', '60', '60', '50', '60', '50', '60', '60', '50', '50', '60', '60', '50', '60', '60', '50', '50', '60', '50', '50', '50', '60', '50', '60', '50', '60', '50', '50', '60', '50', '60', '60', '50', '60', '50', '60', '50', '60', '60', '50', '60', '60', '60', '60', '60', '50', '50', '60', '50', '60', '50', '60', '50', '50', '50', '60', '60', '60', '50', '50', '50', '50', '60', '60', '50', '50', '50', '50', '60', '50', '60', '60', '50', '60', '50', '50', '60', '60', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70'] |

```
['70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '50', '60', '50', '50', '50', '50', '50', '50', '60', '50', '60', '50', '60', '50', '60', '60', '50', '60', '60', '60', '50', '50', '50', '60', '50', '50', '50', '50', '60', '50', '50', '50', '60', '60', '60', '50', '50', '60', '50', '60', '60', '50', '60', '50', '60', '60', '50', '50', '60', '60', '60', '50', '60', '50', '50', '60', '60', '60', '50', '60', '50', '50', '60', '50', '60', '50', '60', '60', '60', '50', '60', '60', '60', '60', '60', '60', '50', '60', '60', '60', '60', '60', '60', '60', '60', '60', '50', '60', '60', '50', '60', '50', '50', '60', '50', '50', '50', '60', '60', '50', '50', '60', '50', '50', '60', '60', '50', '50', '50', '60', '60', '50', '50', '60', '50', '50', '50', '50', '50', '60', '50', '60', '50', '60', '60', '60', '60', '50', '50', '50', '50', '60', '60', '50', '60', '50', '50', '50', '50', '50', '60', '50', '60', '50', '50', '50', '60', '50', '60', '60', '60', '50', '60', '60', '60', '60', '50', '50', '50', '60', '50', '50', '50', '50', '60', '50', '60', '50', '60', '60', '50', '60', '60', '50', '60', '50', '60', '60', '50', '60', '60', '50', '50', '60', '60', '60', '50', '60', '50', '50', '50', '50', '50', '60', '50', '50', '50', '50', '60', '60', '50', '60', '50', '60', '60', '50', '50', '50', '50', '60', '60', '50', '50', '60', '60', '50', '50', '60', '50', '60', '50', '50', '50', '60', '50', '50', '60', '60', '60', '50', '50', '50', '60', '60', '60', '50', '50', '50', '60', '60', '50', '60', '50', '60', '50', '50', '60', '50', '50', '50', '50', '50', '60', '60', '60', '60', '50', '60', '60', '60', '60', '60', '60', '60', '50', '60', '50', '50', '60', '50', '60', '60', '60', '60', '50', '60', '60', '50', '50', '50', '60', '50', '50', '50', '60', '60', '50', '50', '60', '50', '50', '50', '60', '50', '60', '60', '60', '60', '60', '60', '60', '60', '60', '50', '50', '60', '50', '60', '60', '60', '50', '60', '50', '60', '60', '60', '50', '60', '50', '50', '50', '50', '50', '50', '60', '60', '50', '60', '60', '60', '50', '60', '60', '50', '50', '50', '50', '50', '60', '50', '50', '60', '50', '60', '50', '50', '60', '60', '50', '50', '60', '50', '50', '60', '60', '60', '50', '60', '50', '60', '60', '60', '60', '60', '60', '60', '50', '60', '50', '60', '60', '50', '50', '60', '60', '50', '60', '60', '50', '50', '60', '50', '50', '50', '60', '50', '60', '50', '60', '50', '50', '60', '50', '60', '60', '50', '60', '50', '60', '50', '60', '60', '50', '60', '60', '60', '60', '60', '50', '50', '60', '50', '60', '50', '60', '50', '50', '50', '60', '60', '60', '50', '50', '50', '50', '60', '60', '50', '50', '50', '50', '60', '50', '60', '60', '50', '60', '50', '50', '60', '60', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70', '70']
```

除去开头和结尾的70，发现中间的部分只有50和60，然后统计了一下一共441个，因为 441=21x21

所以我们猜测可能隐写了一张二维码，我们尝试把50和60转为0和1，然后尝试绘制二维码，可以得到下面这些图片

转换出来后发现并不是二维码，并且尝试直接二进制转字符串也得不到什么有效的信息

| 1 2 3 4 5 6 |

```
1

2

3

4

5

6
```

| import libnum bin_data = "010000001010101101110001000010001110010110101100111010011101001010111011111101111111110110100100011001001100011001000001010111100001101000001010001011101111000100001010110110101101100111010000010000110101100001100110010100010011100011100011010100100000111101111111010010111101100010001100100010111111111001011101011101000000110111011000001001010011001001110101111111010110011011001000101010010110101011011111001010100011100001100001011010011" print ( libnum . b2s ( bin_data )) # b'\x81V\xe2\x11\xcbY\xd3\xa5w\xef\xfbH\xc9\x8c\x82\xbc4\x14]\xe2\x15\xb5\xb3\xa0\x86\xb0\xcc\xa2q\xc6\xa4\x1e\xfe\x97\xb1\x19\x17\xfc\xba\xe8\x1b\xb0Jd\xeb\xfa\xcd\x91R\xd5\xbeTp\xc2\xd3' |

```
import
 
libnum

bin_data
 
=
 
"010000001010101101110001000010001110010110101100111010011101001010111011111101111111110110100100011001001100011001000001010111100001101000001010001011101111000100001010110110101101100111010000010000110101100001100110010100010011100011100011010100100000111101111111010010111101100010001100100010111111111001011101011101000000110111011000001001010011001001110101111111010110011011001000101010010110101011011111001010100011100001100001011010011"

print
(
libnum
.
b2s
(
bin_data
))

# b'\x81V\xe2\x11\xcbY\xd3\xa5w\xef\xfbH\xc9\x8c\x82\xbc4\x14]\xe2\x15\xb5\xb3\xa0\x86\xb0\xcc\xa2q\xc6\xa4\x1e\xfe\x97\xb1\x19\x17\xfc\xba\xe8\x1b\xb0Jd\xeb\xfa\xcd\x91R\xd5\xbeTp\xc2\xd3'
```

后来在 @烛影摇红 师傅的帮助下，知道了这题GIF隐写的关键

这里出题人是把二维码像素的坐标隐写到了GIF 每一帧的偏移量 以及GIF 每一帧图像的实际尺寸中了

因此，我们可以接着我们上面的分析，因为除去开头和结尾的70，中间的50和60一共有441个，又因为 441=21x21

所以很明显暗示了我们是一个 21x21 的二维码，因此我们可以编写以下脚本提取出隐写的坐标并绘制二维码

Tips：以下脚本需要在Linux中运行

Tips：以下脚本需要在Linux中运行

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 |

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
```

| import subprocess from PIL import Image from datetime import datetime time_space = [ '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '50' , '60' , '50' , '50' , '50' , '50' , '50' , '50' , '60' , '50' , '60' , '50' , '60' , '50' , '60' , '60' , '50' , '60' , '60' , '60' , '50' , '50' , '50' , '60' , '50' , '50' , '50' , '50' , '60' , '50' , '50' , '50' , '60' , '60' , '60' , '50' , '50' , '60' , '50' , '60' , '60' , '50' , '60' , '50' , '60' , '60' , '50' , '50' , '60' , '60' , '60' , '50' , '60' , '50' , '50' , '60' , '60' , '60' , '50' , '60' , '50' , '50' , '60' , '50' , '60' , '50' , '60' , '60' , '60' , '50' , '60' , '60' , '60' , '60' , '60' , '60' , '50' , '60' , '60' , '60' , '60' , '60' , '60' , '60' , '60' , '60' , '50' , '60' , '60' , '50' , '60' , '50' , '50' , '60' , '50' , '50' , '50' , '60' , '60' , '50' , '50' , '60' , '50' , '50' , '60' , '60' , '50' , '50' , '50' , '60' , '60' , '50' , '50' , '60' , '50' , '50' , '50' , '50' , '50' , '60' , '50' , '60' , '50' , '60' , '60' , '60' , '60' , '50' , '50' , '50' , '50' , '60' , '60' , '50' , '60' , '50' , '50' , '50' , '50' , '50' , '60' , '50' , '60' , '50' , '50' , '50' , '60' , '50' , '60' , '60' , '60' , '50' , '60' , '60' , '60' , '60' , '50' , '50' , '50' , '60' , '50' , '50' , '50' , '50' , '60' , '50' , '60' , '50' , '60' , '60' , '50' , '60' , '60' , '50' , '60' , '50' , '60' , '60' , '50' , '60' , '60' , '50' , '50' , '60' , '60' , '60' , '50' , '60' , '50' , '50' , '50' , '50' , '50' , '60' , '50' , '50' , '50' , '50' , '60' , '60' , '50' , '60' , '50' , '60' , '60' , '50' , '50' , '50' , '50' , '60' , '60' , '50' , '50' , '60' , '60' , '50' , '50' , '60' , '50' , '60' , '50' , '50' , '50' , '60' , '50' , '50' , '60' , '60' , '60' , '50' , '50' , '50' , '60' , '60' , '60' , '50' , '50' , '50' , '60' , '60' , '50' , '60' , '50' , '60' , '50' , '50' , '60' , '50' , '50' , '50' , '50' , '50' , '60' , '60' , '60' , '60' , '50' , '60' , '60' , '60' , '60' , '60' , '60' , '60' , '50' , '60' , '50' , '50' , '60' , '50' , '60' , '60' , '60' , '60' , '50' , '60' , '60' , '50' , '50' , '50' , '60' , '50' , '50' , '50' , '60' , '60' , '50' , '50' , '60' , '50' , '50' , '50' , '60' , '50' , '60' , '60' , '60' , '60' , '60' , '60' , '60' , '60' , '60' , '50' , '50' , '60' , '50' , '60' , '60' , '60' , '50' , '60' , '50' , '60' , '60' , '60' , '50' , '60' , '50' , '50' , '50' , '50' , '50' , '50' , '60' , '60' , '50' , '60' , '60' , '60' , '50' , '60' , '60' , '50' , '50' , '50' , '50' , '50' , '60' , '50' , '50' , '60' , '50' , '60' , '50' , '50' , '60' , '60' , '50' , '50' , '60' , '50' , '50' , '60' , '60' , '60' , '50' , '60' , '50' , '60' , '60' , '60' , '60' , '60' , '60' , '60' , '50' , '60' , '50' , '60' , '60' , '50' , '50' , '60' , '60' , '50' , '60' , '60' , '50' , '50' , '60' , '50' , '50' , '50' , '60' , '50' , '60' , '50' , '60' , '50' , '50' , '60' , '50' , '60' , '60' , '50' , '60' , '50' , '60' , '50' , '60' , '60' , '50' , '60' , '60' , '60' , '60' , '60' , '50' , '50' , '60' , '50' , '60' , '50' , '60' , '50' , '50' , '50' , '60' , '60' , '60' , '50' , '50' , '50' , '50' , '60' , '60' , '50' , '50' , '50' , '50' , '60' , '50' , '60' , '60' , '50' , '60' , '50' , '50' , '60' , '60' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' , '70' ] def get_pos ( gif_file ): offset_x = [] offset_y = [] pic_width = [] pic_height = [] cmd = f 'identify { gif_file } ' res = subprocess . run ( cmd , shell = True , stdout = subprocess . PIPE , stderr = subprocess . PIPE , text = True ) output = res . stdout lines = output . strip () . split ( ' \n ' ) for line in lines : tmp_lst = line . split ( ' ' ) frame_size , tmp_x , tmp_y = tmp_lst [ 3 ] . split ( '+' ) offset_x . append ( int ( tmp_x )) offset_y . append ( int ( tmp_y )) tmp_x , tmp_y = tmp_lst [ 2 ] . split ( 'x' ) pic_width . append ( int ( tmp_x )) pic_height . append ( int ( tmp_y )) return offset_x , offset_y , pic_width , pic_height def draw2pic ( offset_x , offset_y , pic_width , pic_height ): img = Image . new ( "RGB" ,( 500 , 500 ),( 255 , 255 , 255 )) # 新建一张尺寸为500x500的RGB图像 for idx , item in enumerate ( time_space ): if item == '70' : continue elif item == '50' : img . putpixel (( offset_x [ idx ], offset_y [ idx ]),( 255 , 255 , 255 )) img . putpixel (( offset_x [ idx ] + pic_width [ idx ], offset_y [ idx ] + pic_height [ idx ]),( 255 , 255 , 255 )) elif item == '60' : img . putpixel (( offset_x [ idx ], offset_y [ idx ]),( 0 , 0 , 0 )) img . putpixel (( offset_x [ idx ] + pic_width [ idx ], offset_y [ idx ] + pic_height [ idx ]),( 0 , 0 , 0 )) timestamp = datetime . now () . strftime ( "%Y%m %d %H%M%S" ) print ( timestamp ) img . save ( f " { timestamp } .png" ) if __name__ == "__main__" : gif_file = "flag.gif" offset_x , offset_y , pic_width , pic_height = get_pos ( gif_file ) draw2pic ( offset_x , offset_y , pic_width , pic_height ) |

```
import
 
subprocess

from
 
PIL
 
import
 
Image

from
 
datetime
 
import
 
datetime

time_space
 
=
 
[
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'50'
,
 
'60'
,
 
'50'
,
 
'50'
,
 
'60'
,
 
'60'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
,
 
'70'
]

def
 
get_pos
(
gif_file
):

 
offset_x
 
=
 
[]

 
offset_y
 
=
 
[]

 
pic_width
 
=
 
[]

 
pic_height
 
=
 
[]

 
cmd
 
=
 
f
'identify 
{
gif_file
}
'

 
res
 
=
 
subprocess
.
run
(
cmd
,
shell
=
True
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
,
text
=
True
)

 
output
 
=
 
res
.
stdout

 
lines
 
=
 
output
.
strip
()
.
split
(
'
\n
'
)

 

 
for
 
line
 
in
 
lines
:

 
tmp_lst
 
=
 
line
.
split
(
' '
)

 
frame_size
,
tmp_x
,
tmp_y
 
=
 
tmp_lst
[
3
]
.
split
(
'+'
)

 
offset_x
.
append
(
int
(
tmp_x
))

 
offset_y
.
append
(
int
(
tmp_y
))

 
tmp_x
,
tmp_y
 
=
 
tmp_lst
[
2
]
.
split
(
'x'
)

 
pic_width
.
append
(
int
(
tmp_x
))

 
pic_height
.
append
(
int
(
tmp_y
))

 

 
return
 
offset_x
,
offset_y
,
pic_width
,
pic_height

def
 
draw2pic
(
offset_x
,
offset_y
,
pic_width
,
pic_height
):

 
img
 
=
 
Image
.
new
(
"RGB"
,(
500
,
500
),(
255
,
255
,
255
))
 
# 新建一张尺寸为500x500的RGB图像

 
for
 
idx
,
item
 
in
 
enumerate
(
time_space
):

 
if
 
item
 
==
 
'70'
:

 
continue

 
elif
 
item
 
==
 
'50'
:

 
img
.
putpixel
((
offset_x
[
idx
],
offset_y
[
idx
]),(
255
,
255
,
255
))

 
img
.
putpixel
((
offset_x
[
idx
]
+
pic_width
[
idx
],
offset_y
[
idx
]
+
pic_height
[
idx
]),(
255
,
255
,
255
))

 
elif
 
item
 
==
 
'60'
:

 
img
.
putpixel
((
offset_x
[
idx
],
offset_y
[
idx
]),(
0
,
0
,
0
))

 
img
.
putpixel
((
offset_x
[
idx
]
+
pic_width
[
idx
],
offset_y
[
idx
]
+
pic_height
[
idx
]),(
0
,
0
,
0
))

 

 
timestamp
 
=
 
datetime
.
now
()
.
strftime
(
"%Y%m
%d
%H%M%S"
)

 
print
(
timestamp
)

 
img
.
save
(
f
"
{
timestamp
}
.png"
)

if
 
__name__
 
==
 
"__main__"
:

 
gif_file
 
=
 
"flag.gif"

 
offset_x
,
offset_y
,
pic_width
,
pic_height
 
=
 
get_pos
(
gif_file
)

 
draw2pic
(
offset_x
,
offset_y
,
pic_width
,
pic_height
)
```

运行以上脚本后，即可得到左上和右下两个二维码，分别对应一半的flag

最后把两段flag组合即可得到最后的flag： DASCTF{Unb0x_a_Fil3_t0_Get_a_Fl4g}

然后至于为啥右下角的二维码像素的坐标等于 帧图像的实际尺寸+偏移量 ，一开始我也没想明白

一开始我也是直接用帧图像的实际尺寸绘图发现出不来

我这里为读者提供了两种理解方法：

第一种理解方法就是，出题人出题的时候，肯定是预先已经确定了两个二维码的位置

第一个二维码没问题，直接用偏移量隐写就行，但是第二个二维码要怎么隐写呢？

还是可以用偏移量，但是由于第一个二维码已经确定了偏移量具体的值，所以这里，只能配合偏移量改变帧图像的实际尺寸

当然这里直接通过帧图像的实际尺寸来隐写也是可以的，直接让帧图像的实际尺寸等于二维码像素的坐标就行

第二种理解方法就是，我们仔细去查看那个 identify 的输出结果

可以发现从第32个帧(下图中的下标是从0开始，所以下图中31代表第32帧)开始它的帧实际尺寸还是没变的

但是我们之前统计过，时间间隔为 70 的帧只存在于 前32帧 ，因此这里也可以看出不是直接根据帧的实际尺寸隐写的

这时候可能就会联想到需要结合偏移量生成新的坐标

第三种的理解思路来源于 @八神 ：把每一帧gif的实际位置的左上角和右下角像素当成两个画笔

441帧之后画出来的图形就是这两个QR码（本题思路类似于ctfshow-misc入门题-aka赛博扶乩）

### [SOLVED] 题目名称 Cyclone Joker

题目附件： https://pan.baidu.com/s/11DkgyTOBwumhHzIh5TKfNA?pwd=c2rb 提取码: c2rb 本题的成功解出离不开 @Aura @zysgmzb @八神 这几位师傅的帮助，师傅们都太强了！【膜拜】

题目附件： https://pan.baidu.com/s/11DkgyTOBwumhHzIh5TKfNA?pwd=c2rb 提取码: c2rb

本题的成功解出离不开 @Aura @zysgmzb @八神 这几位师傅的帮助，师傅们都太强了！【膜拜】

题面信息如下：

W is for double.

W is for double.

解压附件压缩包，可以得到下面这张 flag.jpg 的图片

用010打开图片，发现末尾藏了个rar，手动给它提取出来，发现rar是加密的，并且里面有个 flag.bmp

猜测需要我们去那张 flag.jpg 中寻找压缩包的解压密码

尝试用PS打开图片，仔细观察可以发现最后两列的像素明显与之前的像素不同，因此猜测有内容隐写在了这里

但是尝试了多种方法提取像素里的信息，都没有发现明显的压缩包密码

不知道这里提取像素中的信息是否需要用到题面中的 W is for double ，具体又该如何使用呢？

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

| from PIL import Image import libnum img = Image . open ( "flag.jpg" ) pixel_list = [] res = "" width , height = img . size # 378 222 for y in range ( height ): for x in range ( 376 , 378 ): r , g , b = img . getpixel (( x , y )) res += str ( b & 1 ) # res += str(r&1) + str(g&1) + str(b&1) print ( len ( res )) print ( res ) print ( libnum . b2s ( res )) |

```
from
 
PIL
 
import
 
Image

import
 
libnum

img
 
=
 
Image
.
open
(
"flag.jpg"
)

pixel_list
 
=
 
[]

res
 
=
 
""

width
,
 
height
 
=
 
img
.
size
 
# 378 222

for
 
y
 
in
 
range
(
height
):

 
for
 
x
 
in
 
range
(
376
,
378
):

 
r
,
g
,
b
 
=
 
img
.
getpixel
((
x
,
y
))

 
res
 
+=
 
str
(
b
&
1
)

 
# res += str(r&1) + str(g&1) + str(b&1)

 

print
(
len
(
res
))

print
(
res
)

print
(
libnum
.
b2s
(
res
))
```

后来在 @八神 的指点下，知道了 JPG 图片还存在宽度(width)隐写

JPEG（jpg）图像的最小编码单元（MCU，Minimum Coded Unit）是 8×8 像素的块。换句话说，JPEG 压缩过程中会把图像划分为 8×8 的小方块进行处理。但如果宽度 不是 8 的倍数 ，JPEG 编码时通常会在 右边补足 至最近的 8 的倍数，以符合 8×8 MCU 处理的要求。

JPEG（jpg）图像的最小编码单元（MCU，Minimum Coded Unit）是 8×8 像素的块。换句话说，JPEG 压缩过程中会把图像划分为 8×8 的小方块进行处理。但如果宽度 不是 8 的倍数 ，JPEG 编码时通常会在 右边补足 至最近的 8 的倍数，以符合 8×8 MCU 处理的要求。

因此，我们尝试把上面那张JPG的宽度加到8的整数倍，即384

然后打开就能很清晰的看见后面隐藏的内容

发现主要是黑白像素块，因此我们写个脚本去提取里面的数据，并尝试转二进制为字符串

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 |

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
```

| from PIL import Image import libnum img = Image . open ( "flag.jpg" ) pixel_list = [] res = "" width , height = img . size # 378 222 # print(width,height) for y in range ( height ): for x in range ( 380 , 384 ): # 因为最后4列像素才有黑色块，并且4是8的二分之一 r , g , b = img . getpixel (( x , y )) # print(r,g,b) if b > 200 : res += "0" else : res += "1" print ( res ) pwd = libnum . b2s ( res ) print ( pwd ) print ( pwd . decode ()) # password:ysiUDvXg(20~lPZi#2\*&)<,nb7m)x;ZBeZo+k*=t7npWGQ[w&s;#&yThd+PHnmAOd7bf3~~?)#0bg29+|F;E/u>Evv0oML:R$07 |

```
from
 
PIL
 
import
 
Image

import
 
libnum

img
 
=
 
Image
.
open
(
"flag.jpg"
)

pixel_list
 
=
 
[]

res
 
=
 
""

width
,
 
height
 
=
 
img
.
size
 
# 378 222

# print(width,height)

for
 
y
 
in
 
range
(
height
):

 
for
 
x
 
in
 
range
(
380
,
384
):
 
# 因为最后4列像素才有黑色块，并且4是8的二分之一

 
r
,
g
,
b
 
=
 
img
.
getpixel
((
x
,
y
))

 
# print(r,g,b)

 
if
 
b
 
>
 
200
:

 
res
 
+=
 
"0"

 
else
:

 
res
 
+=
 
"1"

 

print
(
res
)

pwd
 
=
 
libnum
.
b2s
(
res
)

print
(
pwd
)

print
(
pwd
.
decode
())

# password:ysiUDvXg(20~lPZi#2\*&)<,nb7m)x;ZBeZo+k*=t7npWGQ[w&s;#&yThd+PHnmAOd7bf3~~?)#0bg29+|F;E/u>Evv0oML:R$07
```

运行以上脚本即可得到rar的解压密码： ysiUDvXg(20~lPZi#2\*&)<,nb7m)x;ZBeZo+k*=t7npWGQ[w&s;#&yThd+PHnmAOd7bf3~~?)#0bg29+|F;E/u>Evv0oML:R$07

解压后可以得到下面这张bmp图片

尝试了常见的BMP的隐写后发现无果，然后发现BMP图片的宽度也不是8的整数倍

因此猜测可能和上面一样，存在宽度隐写

所以我们把BMP的图片也增加到8的整数倍，即在010中把宽度改为184

改完后就能清晰的看到隐写的像素

然后尝试用stegsolve去看看有没有LSB隐写的时候，发现了PNG文件的特征，只不过数据是逆置的

发现其实这里就是直接把PNG的十六进制数据转为bytes类型分三段隐写到RGB像素里了

因此我们写个脚本把数据提取出来就行，但是这里要注意每段数据前后有多余的 \x00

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

| from PIL import Image img = Image . open ( "flag.bmp" ) r_lst = [] g_lst = [] b_lst = [] width , height = img . size # 184 107 # print(width,height) for y in range ( height ): for x in range ( 183 , 184 ): r , g , b = img . getpixel (( x , y )) r_lst . append ( r ) g_lst . append ( g ) b_lst . append ( b ) print ( bytes ( r_lst )) print ( bytes ( g_lst )) print ( bytes ( b_lst )) part1 = bytes ( r_lst )[:: - 1 ][ 7 : - 7 ] part2 = bytes ( g_lst )[:: - 1 ][ 7 : - 7 ] part3 = bytes ( b_lst )[:: - 1 ][ 7 : - 7 ] res = part3 + part2 + part1 print ( res ) with open ( "flag.png" , "wb" ) as f : f . write ( res ) |

```
from
 
PIL
 
import
 
Image

img
 
=
 
Image
.
open
(
"flag.bmp"
)

r_lst
 
=
 
[]

g_lst
 
=
 
[]

b_lst
 
=
 
[]

width
,
 
height
 
=
 
img
.
size
 
# 184 107

# print(width,height)

for
 
y
 
in
 
range
(
height
):

 
for
 
x
 
in
 
range
(
183
,
184
):

 
r
,
g
,
b
 
=
 
img
.
getpixel
((
x
,
y
))

 
r_lst
.
append
(
r
)

 
g_lst
.
append
(
g
)

 
b_lst
.
append
(
b
)

print
(
bytes
(
r_lst
))

print
(
bytes
(
g_lst
))

print
(
bytes
(
b_lst
))

part1
 
=
 
bytes
(
r_lst
)[::
-
1
][
7
:
-
7
]

part2
 
=
 
bytes
(
g_lst
)[::
-
1
][
7
:
-
7
]

part3
 
=
 
bytes
(
b_lst
)[::
-
1
][
7
:
-
7
]

res
 
=
 
part3
 
+
 
part2
 
+
 
part1

print
(
res
)

with
 
open
(
"flag.png"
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
res
)
```

运行以上脚本后即可得到下图

经过尝试发现这张图片其实也和上面一样，用 width 隐写了内容（其实也可以说题面 W (width) is double 提示了这个）

因此我们还是一样，把这张PNG图片的宽度加到8的倍数。即把宽度修改为 64

然后就可以看到如下隐写的内容

因此我们写个脚本去提取里面的数据，但是在提取的过程中发现因为宽度被修改了，CRC校验会报错

从而导致PIL和CV都无法识别这张图片，所以我们可以用PS重新导出一下这张PNG

重新导出后的图片就能被PIL正常识别了，然后我们看这道题的出题模板

很容易就能看出是安恒的题，因此猜测flag的前缀是 DASCTF{

因此我们转二进制，然后和图片对应起来看，很容易找到对应的规律： 黑色-0 白色-1

但是由于后面只有7列，因此我们需要在每一行的二进制数据前补0

最后写个脚本提取数据即可

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 |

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
```

| from PIL import Image , ImageFile import libnum img = Image . open ( "1.png" ) width , height = img . size # 184 107 # print(width,height) res = "" for y in range ( height ): res += '0' for x in range ( width - 7 , width ): r , g , b , a = img . getpixel (( x , y )) if r > 200 : res += "1" else : res += "0" print ( res ) print ( libnum . b2s ( res )) # 000000000100010001000001010100110100001101010100010001100111101101001110011011110111011100101100010111110110001101101111011101010110111001110100010111110111010101110000010111110111100101101111011101010111001001011111011100110110100101101110011100110010000101111101 # b'DASCTF{Now,_count_up_your_sins!}' |

```
from
 
PIL
 
import
 
Image
,
 
ImageFile

import
 
libnum

img
 
=
 
Image
.
open
(
"1.png"
)

width
,
 
height
 
=
 
img
.
size
 
# 184 107

# print(width,height)

res
 
=
 
""

for
 
y
 
in
 
range
(
height
):

 
res
 
+=
 
'0'

 
for
 
x
 
in
 
range
(
width
-
7
,
width
):

 
r
,
g
,
b
,
a
 
=
 
img
.
getpixel
((
x
,
y
))

 
if
 
r
 
>
 
200
:

 
res
 
+=
 
"1"

 
else
:

 
res
 
+=
 
"0"

print
(
res
)

print
(
libnum
.
b2s
(
res
))

# 000000000100010001000001010100110100001101010100010001100111101101001110011011110111011100101100010111110110001101101111011101010110111001110100010111110111010101110000010111110111100101101111011101010111001001011111011100110110100101101110011100110010000101111101

# b'DASCTF{Now,_count_up_your_sins!}'
```

运行以上脚本即可得到最后的flag： DASCTF{Now,_count_up_your_sins!}

这个flag翻译成中文就是： 现在，数一数你的罪过。 也许出题人也知道自己干了坏事，对那场比赛的选手心存愧疚吧 至此，这道题也是圆满结束了，最后还是再次感谢 @Aura @zysgmzb @八神 这几位师傅的帮助

这个flag翻译成中文就是： 现在，数一数你的罪过。

也许出题人也知道自己干了坏事，对那场比赛的选手心存愧疚吧

至此，这道题也是圆满结束了，最后还是再次感谢 @Aura @zysgmzb @八神 这几位师傅的帮助

### [SOLVED] 题目名称 CBCisMagic

题目附件：https://pan.baidu.com/s/1GLDprv5gEW6xGaTer4Sf2Q?pwd=k3f6 提取码: k3f6

题目附件：https://pan.baidu.com/s/1GLDprv5gEW6xGaTer4Sf2Q?pwd=k3f6 提取码: k3f6

附件给了一个rar压缩包，解压后可以得到7张PNG，分别是res0-res6

然后图片中的内容也是 AES_CBC.key:WelcomeToDASCTF0 这种字符串

密钥最后一位也是0-6，对应图片的名称，并且长度刚刚好是16字节，猜测肯定是AES-CBC的密钥了

因为附件给的是rar，我们尝试拿010打开发现有NTFS的内容

直接用7z打开，可以得到一个 res0.png:iv0.txt ，内容如下：

88ee19fcec5d39221a788f898fa906ad

88ee19fcec5d39221a788f898fa906ad

也可以用 NtfsStreamsEditor2 提取

然后010打开png，发现末尾有多余数据

| |

| |

| |

| |

| |

| |

仔细观察可以发现，末尾多余数据的开头中，还有可疑的十六进制值

并且这个十六进制值出现的次数刚刚好就是这个值，这个是AES加密中的 PKCS#7 Padding规则

后来在 @八神 师傅的帮助下，知道了本题这里应该如何处理，如下图所示

我们把 res0.png 作为明文放到cyberchef中进行AES-CBC 加密( 这里要注意是加密! )

密钥是 WelcomeToDASCTF0 ，偏移量IV是之前得到的 88ee19fcec5d39221a788f898fa906ad

加密后我们可以得到另一张PNG图片，但是在cyberchef中是没法直接渲染出来的

其实我们仔细看上图中加密得到的结果，可以发现PNG的第一个chunk不是 IHDR 而是 yusa ，猜测是出题人精心构造的

因此我们把加密得到的结果保存到本地，拿010打开查看

发现其实就是多了这个名为 yusa 的 chunk，我们直接删除即可让这张PNG图片正常显示

很明显，我们得到了flag开头的第一部分，但是当我们尝试用同个IV去加密剩下的图片的时候

发现加密出来的结果是有问题的，无法和这张图片一样得到flag，我们回头去看NTFS流提取出来的 res0.png_iv0.txt

iv0 提示了我们这个IV只适用于res0这张PNG，剩下几张图片的IV需要我们通过别的方法去获取，但是加密的方法是一样的

我们可以捋一下当前手头有的数据： 明文图片 + AES-CBC加密的密钥 + 密文图片的前16字节中的12字节(yusa块的长度目前未知)

从AES-CBC加密算法的原理上我们知道，IV直接影响的是密文的第一个块(16字节)，后续块会随着第一个块的变动而改变

C1 = E(P1 ⊕ IV) C2 = E(P2 ⊕ C1) C3 = E(P3 ⊕ C2) … ⊕符号表示异或

C1 = E(P1 ⊕ IV)

C2 = E(P2 ⊕ C1)

C3 = E(P3 ⊕ C2)

…

⊕符号表示异或

并且偏移量IV、明文P1、密文C1三者存在如下关系：

C1 = E(P1 ⊕ IV) D(C1) = P1 ⊕ IV E表示加密，D表示解密

C1 = E(P1 ⊕ IV)

D(C1) = P1 ⊕ IV

E表示加密，D表示解密

因此我们可以推出 IV = D(C1) ⊕ P1 ，具体的计算脚本如下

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

| from Crypto.Cipher import AES from pwn import * def recover_iv ( key : bytes , p1 : bytes , c1 : bytes ) -> bytes : # IV = D(C1) ⊕ P1 aes = AES . new ( key , AES . MODE_ECB ) dk_c1 = aes . decrypt ( c1 ) iv = xor ( dk_c1 , p1 ) return iv |

```
from
 
Crypto.Cipher
 
import
 
AES

from
 
pwn
 
import
 
*

def
 
recover_iv
(
key
:
 
bytes
,
 
p1
:
 
bytes
,
 
c1
:
 
bytes
)
 
->
 
bytes
:

 
# IV = D(C1) ⊕ P1

 
aes
 
=
 
AES
.
new
(
key
,
 
AES
.
MODE_ECB
)

 
dk_c1
 
=
 
aes
.
decrypt
(
c1
)

 
iv
 
=
 
xor
(
dk_c1
,
 
p1
)

 
return
 
iv
```

也就是说我们只要知道明文和密文的前16字节以及密钥，就能够反向计算出偏移量IV

到这里，我们也就基本理解了本题考察的核心内容，就是要我们去计算这个IV

而我们现在遇到的唯一问题就是yusa块的长度还是未知的，所以我们就需要去分析这个yusa块是如何构造的

我们从题目给选手的第一张图片 res0.png 入手，发现PNG数据加上后面PKCS#7填充数据的长度为10672

因为是Padding过的，所以这个长度肯定是16的倍数

然后我们再去对应到加密后的密文 enc0.png

我们可以发现 PNG文件头的8字节(89504E470D0A1A0A) + yusa块的减去crc的4字节后 的长度刚刚好等于10672

同时，我们也可以尝试把这部分内容直接拿去AES-CBC解密一下

发现解密出来的内容刚刚好就是PNG的数据（CyberChef这里自动去除了Padding的数据）

因此我们可以退出yusa块的长度为 PNG数据长度 + Padding数据的长度 - 16

这里的16代表 PNG文件头 + 表示yusa块长度的4字节 + 表示块类型的四字节

然后我们看第一张图片加密后的密文，发现yusa块的长度刚刚好就是10656 = 10672 - 16

至此我们就知道了如何计算yusa块的长度，从而可以根据密钥、第一块明文P1、第一块密文C1去计算得到偏移量IV

得到偏移量IV后，我们AES-CBC加密原图并去除yusa块后即可得到包含flag的PNG图片

最终的解题脚本如下：

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 |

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
```

| import struct from pwn import * from Crypto.Cipher import AES PNG_SIG = b " \x89 PNG \r\n\x1a\n " PNG_TAIL = bytes . fromhex ( "49454E44AE426082" ) # IEND(4) + CRC(4) def cal_iv ( key , p1 , c1 ): # IV = D(C1) ⊕ P1 aes = AES . new ( key , AES . MODE_ECB ) dk_c1 = aes . decrypt ( c1 ) iv = xor ( dk_c1 , p1 ) return iv def cal_yusa_len ( png_file ): with open ( png_file , "rb" ) as f : data = f . read () png_data = data . split ( PNG_TAIL )[ 0 ] + PNG_TAIL png_padding_len = len ( png_data ) + ( 16 - ( len ( png_data ) % 16 )) yusa_len = png_padding_len - 16 return yusa_len def solve (): for i in range ( 7 ): key = f "WelcomeToDASCTF { i } " . encode () png_file = f "res { i } .png" # 计算yusa_len yusa_len = cal_yusa_len ( png_file ) c1 = PNG_SIG + struct . pack ( ">I" , yusa_len ) + b "yusa" with open ( png_file , "rb" ) as f : filedata = f . read () p1 = filedata [: 16 ] # 计算IV iv = cal_iv ( key , p1 , c1 ) print ( f "[+] { png_file } : yusa_len = { yusa_len } \033 [32mIV: { iv . hex () } \033 [0m" ) # 加密PNG aes_cbc = AES . new ( key , AES . MODE_CBC , iv ) enc_data = aes_cbc . encrypt ( filedata ) enc_file = f "enc_ { i } .png" with open ( enc_file , "wb" ) as f : f . write ( enc_data ) print ( f "[+] Encrypted { png_file } to { enc_file } " ) # 去除yusa块恢复PNG skip_len = 12 + yusa_len flag_data = PNG_SIG + enc_data [ 8 + skip_len :] with open ( f "flag_ { i } .png" , "wb" ) as f : f . write ( flag_data ) print ( f "[+] Extracted flag_ { i } .png from { enc_file } " ) if __name__ == "__main__" : solve () # [+] res0.png: yusa_len = 10656 IV: 88ee19fcec5d39221a788f898fa906ad # [+] Encrypted res0.png to enc_0.png # [+] Extracted flag_0.png from enc_0.png # [+] res1.png: yusa_len = 10320 IV: 6989624c5ae715dc9e688d7fac4fc990 # [+] Encrypted res1.png to enc_1.png # [+] Extracted flag_1.png from enc_1.png # [+] res2.png: yusa_len = 10576 IV: 19f62d04643e69c4e0b3c83e6a2fea17 # [+] Encrypted res2.png to enc_2.png # [+] Extracted flag_2.png from enc_2.png # [+] res3.png: yusa_len = 10608 IV: 6a88ad2a5b0f18313151418ad261efb2 # [+] Encrypted res3.png to enc_3.png # [+] Extracted flag_3.png from enc_3.png # [+] res4.png: yusa_len = 10528 IV: 9c9b85d779cc8b6b7fd68ec07282f754 # [+] Encrypted res4.png to enc_4.png # [+] Extracted flag_4.png from enc_4.png # [+] res5.png: yusa_len = 10528 IV: d7deae8840e395be2f702a8a5029abfd # [+] Encrypted res5.png to enc_5.png # [+] Extracted flag_5.png from enc_5.png # [+] res6.png: yusa_len = 10688 IV: 1cfc357e8327ac07aa81e0432e6e9914 # [+] Encrypted res6.png to enc_6.png # [+] Extracted flag_6.png from enc_6.png |

```
import
 
struct

from
 
pwn
 
import
 
*

from
 
Crypto.Cipher
 
import
 
AES

PNG_SIG
 
=
 
b
"
\x89
PNG
\r\n\x1a\n
"

PNG_TAIL
 
=
 
bytes
.
fromhex
(
"49454E44AE426082"
)
 
# IEND(4) + CRC(4)

def
 
cal_iv
(
key
,
 
p1
,
 
c1
):

 
# IV = D(C1) ⊕ P1

 
aes
 
=
 
AES
.
new
(
key
,
 
AES
.
MODE_ECB
)

 
dk_c1
 
=
 
aes
.
decrypt
(
c1
)

 
iv
 
=
 
xor
(
dk_c1
,
 
p1
)

 
return
 
iv

def
 
cal_yusa_len
(
png_file
):

 
with
 
open
(
png_file
,
 
"rb"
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

 
png_data
 
=
 
data
.
split
(
PNG_TAIL
)[
0
]
 
+
 
PNG_TAIL

 
png_padding_len
 
=
 
len
(
png_data
)
 
+
 
(
16
 
-
 
(
len
(
png_data
)
 
%
 
16
))

 
yusa_len
 
=
 
png_padding_len
 
-
 
16

 
return
 
yusa_len

def
 
solve
():

 
for
 
i
 
in
 
range
(
7
):

 
key
 
=
 
f
"WelcomeToDASCTF
{
i
}
"
.
encode
()

 
png_file
 
=
 
f
"res
{
i
}
.png"

 
# 计算yusa_len

 
yusa_len
 
=
 
cal_yusa_len
(
png_file
)

 
c1
 
=
 
PNG_SIG
 
+
 
struct
.
pack
(
">I"
,
 
yusa_len
)
 
+
 
b
"yusa"

 
with
 
open
(
png_file
,
 
"rb"
)
 
as
 
f
:

 
filedata
 
=
 
f
.
read
()

 
p1
 
=
 
filedata
[:
16
]

 
# 计算IV

 
iv
 
=
 
cal_iv
(
key
,
 
p1
,
 
c1
)

 
print
(
f
"[+] 
{
png_file
}
: yusa_len = 
{
yusa_len
}
 
\033
[32mIV: 
{
iv
.
hex
()
}
\033
[0m"
)

 
# 加密PNG

 
aes_cbc
 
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

 
enc_data
 
=
 
aes_cbc
.
encrypt
(
filedata
)

 
enc_file
 
=
 
f
"enc_
{
i
}
.png"

 
with
 
open
(
enc_file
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
enc_data
)

 
print
(
f
"[+] Encrypted 
{
png_file
}
 to 
{
enc_file
}
"
)

 
# 去除yusa块恢复PNG

 
skip_len
 
=
 
12
 
+
 
yusa_len

 
flag_data
 
=
 
PNG_SIG
 
+
 
enc_data
[
8
 
+
 
skip_len
:]

 
with
 
open
(
f
"flag_
{
i
}
.png"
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
flag_data
)

 
print
(
f
"[+] Extracted flag_
{
i
}
.png from 
{
enc_file
}
"
)

if
 
__name__
 
==
 
"__main__"
:

 
solve
()

# [+] res0.png: yusa_len = 10656 IV: 88ee19fcec5d39221a788f898fa906ad

# [+] Encrypted res0.png to enc_0.png

# [+] Extracted flag_0.png from enc_0.png

# [+] res1.png: yusa_len = 10320 IV: 6989624c5ae715dc9e688d7fac4fc990

# [+] Encrypted res1.png to enc_1.png

# [+] Extracted flag_1.png from enc_1.png

# [+] res2.png: yusa_len = 10576 IV: 19f62d04643e69c4e0b3c83e6a2fea17

# [+] Encrypted res2.png to enc_2.png

# [+] Extracted flag_2.png from enc_2.png

# [+] res3.png: yusa_len = 10608 IV: 6a88ad2a5b0f18313151418ad261efb2

# [+] Encrypted res3.png to enc_3.png

# [+] Extracted flag_3.png from enc_3.png

# [+] res4.png: yusa_len = 10528 IV: 9c9b85d779cc8b6b7fd68ec07282f754

# [+] Encrypted res4.png to enc_4.png

# [+] Extracted flag_4.png from enc_4.png

# [+] res5.png: yusa_len = 10528 IV: d7deae8840e395be2f702a8a5029abfd

# [+] Encrypted res5.png to enc_5.png

# [+] Extracted flag_5.png from enc_5.png

# [+] res6.png: yusa_len = 10688 IV: 1cfc357e8327ac07aa81e0432e6e9914

# [+] Encrypted res6.png to enc_6.png

# [+] Extracted flag_6.png from enc_6.png
```

运行以上脚本后即可得到最后的flag： DASCTF{Omae_wa_dareda_Ore_no_naka_no_ore}

### [SOLVED] 题目名称 itch years

题目附件：https://pan.baidu.com/s/1PuNoMv0weLYr22pvqvT2KQ?pwd=5n6a 提取码: 5n6a

题目附件：https://pan.baidu.com/s/1PuNoMv0weLYr22pvqvT2KQ?pwd=5n6a 提取码: 5n6a

题目附件给了一个 7z 压缩包，手动解压几个发现是 7z套娃，并且发现里面的文件名都是 6 位大小写字母

于是写了个脚本解套，发现 txt 中的内容一共有以下七种情况

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 |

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
```

| import py7zr import os import shutil def decompress_7z ( archive_file ): global res # 声明使用全局变量 global name_res # 确保tmp目录存在且为空 if os . path . exists ( "tmp" ): shutil . rmtree ( "tmp" ) os . makedirs ( "tmp" , exist_ok = True ) new_archive_file = None txt_filename = None try : with py7zr . SevenZipFile ( archive_file , 'r' ) as archive : file_list = archive . list () for file in file_list : if file . filename . endswith ( '.7z' ): name_res . append ( file . filename . split ( '.' )[ 0 ]) new_archive_file = file . filename elif file . filename . endswith ( '.txt' ): txt_filename = file . filename name_res . append ( file . filename . split ( '.' )[ 0 ]) # 解压文件 with py7zr . SevenZipFile ( archive_file , mode = 'r' ) as archive : archive . extractall ( "tmp/" ) print ( f "[+] { archive_file } 解压成功" ) # 读取txt文件内容 if txt_filename and os . path . exists ( f "./tmp/ { txt_filename } " ): with open ( f "./tmp/ { txt_filename } " , 'r' ) as f : data = f . read () . strip () if data == 'Come on!' : res += "a" elif data == 'Go ahead!' : res += "b" elif data == 'Go for it.' : res += "c" elif data == 'Keep it up.' : res += "d" elif data == 'You can do it.' : res += "e" elif data == 'Cheer up!' : res += "f" elif data == 'Hang in there!' : res += "g" else : print ( f "未知的内容: { data } " ) # 移动文件到当前目录 for filename in os . listdir ( "tmp" ): src = os . path . join ( "tmp" , filename ) dst = os . path . join ( "." , filename ) if os . path . exists ( dst ): os . remove ( dst ) shutil . move ( src , dst ) # 清理 shutil . rmtree ( "tmp" ) os . remove ( archive_file ) return new_archive_file except Exception as e : print ( f "解压 { archive_file } 时出错: { e } " ) # 清理临时文件 if os . path . exists ( "tmp" ): shutil . rmtree ( "tmp" ) return None if __name__ == "__main__" : res = "" # 初始化全局变量 name_res = [] archive_file = "flag.7z" while True : if archive_file and archive_file . endswith ( '.7z' ) and os . path . exists ( archive_file ): archive_file = decompress_7z ( archive_file ) if archive_file is None : break else : break print ( res ) print ( name_res ) |

```
import
 
py7zr

import
 
os

import
 
shutil

def
 
decompress_7z
(
archive_file
):

 
global
 
res
 
# 声明使用全局变量

 
global
 
name_res

 
# 确保tmp目录存在且为空

 
if
 
os
.
path
.
exists
(
"tmp"
):

 
shutil
.
rmtree
(
"tmp"
)

 
os
.
makedirs
(
"tmp"
,
 
exist_ok
=
True
)

 

 
new_archive_file
 
=
 
None

 
txt_filename
 
=
 
None

 

 
try
:

 
with
 
py7zr
.
SevenZipFile
(
archive_file
,
 
'r'
)
 
as
 
archive
:

 
file_list
 
=
 
archive
.
list
()

 
for
 
file
 
in
 
file_list
:

 
if
 
file
.
filename
.
endswith
(
'.7z'
):

 
name_res
.
append
(
file
.
filename
.
split
(
'.'
)[
0
])

 
new_archive_file
 
=
 
file
.
filename

 
elif
 
file
.
filename
.
endswith
(
'.txt'
):

 
txt_filename
 
=
 
file
.
filename

 
name_res
.
append
(
file
.
filename
.
split
(
'.'
)[
0
])

 
# 解压文件

 
with
 
py7zr
.
SevenZipFile
(
archive_file
,
 
mode
=
'r'
)
 
as
 
archive
:

 
archive
.
extractall
(
"tmp/"
)

 

 
print
(
f
"[+] 
{
archive_file
}
 解压成功"
)

 

 
# 读取txt文件内容

 
if
 
txt_filename
 
and
 
os
.
path
.
exists
(
f
"./tmp/
{
txt_filename
}
"
):

 
with
 
open
(
f
"./tmp/
{
txt_filename
}
"
,
 
'r'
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
.
strip
()

 
if
 
data
 
==
 
'Come on!'
:

 
res
 
+=
 
"a"

 
elif
 
data
 
==
 
'Go ahead!'
:

 
res
 
+=
 
"b"

 
elif
 
data
 
==
 
'Go for it.'
:

 
res
 
+=
 
"c"

 
elif
 
data
 
==
 
'Keep it up.'
:

 
res
 
+=
 
"d"

 
elif
 
data
 
==
 
'You can do it.'
:

 
res
 
+=
 
"e"

 
elif
 
data
 
==
 
'Cheer up!'
:

 
res
 
+=
 
"f"

 
elif
 
data
 
==
 
'Hang in there!'
:

 
res
 
+=
 
"g"

 
else
:

 
print
(
f
"未知的内容: 
{
data
}
"
)

 

 
# 移动文件到当前目录

 
for
 
filename
 
in
 
os
.
listdir
(
"tmp"
):

 
src
 
=
 
os
.
path
.
join
(
"tmp"
,
 
filename
)

 
dst
 
=
 
os
.
path
.
join
(
"."
,
 
filename
)

 
if
 
os
.
path
.
exists
(
dst
):

 
os
.
remove
(
dst
)

 
shutil
.
move
(
src
,
 
dst
)

 

 
# 清理

 
shutil
.
rmtree
(
"tmp"
)

 
os
.
remove
(
archive_file
)

 

 
return
 
new_archive_file

 

 
except
 
Exception
 
as
 
e
:

 
print
(
f
"解压 
{
archive_file
}
 时出错: 
{
e
}
"
)

 
# 清理临时文件

 
if
 
os
.
path
.
exists
(
"tmp"
):

 
shutil
.
rmtree
(
"tmp"
)

 
return
 
None

if
 
__name__
 
==
 
"__main__"
:

 
res
 
=
 
""
 
# 初始化全局变量

 
name_res
 
=
 
[]

 
archive_file
 
=
 
"flag.7z"

 

 
while
 
True
:

 
if
 
archive_file
 
and
 
archive_file
.
endswith
(
'.7z'
)
 
and
 
os
.
path
.
exists
(
archive_file
):

 
archive_file
 
=
 
decompress_7z
(
archive_file
)

 
if
 
archive_file
 
is
 
None
:

 
break

 
else
:

 
break

 

 
print
(
res
)

 
print
(
name_res
)
```

结合题目名的意思七年之痒，猜测最后的 flag 肯定和数字七有关了，尝试了转七进制但是依旧无果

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

| from itertools import permutations from Crypto.Util.number import long_to_bytes def func_decode ( raw , character_base ): raw_long = 0 for c in raw : for i in range ( len ( character_base )): if c == character_base [ i ]: raw_long = raw_long * 7 + i break # 找到匹配后跳出内层循环 else : continue # print(f"Raw long: {raw_long}") return long_to_bytes ( raw_long ) def func_burp ( raw ): character_base = [ 'a' , 'b' , 'c' , 'd' , 'e' , 'f' , 'g' ] for perm in permutations ( character_base ): # print(f"Testing permutation: {perm}") try : result = func_decode ( raw , perm ) result_str = result if b 'flag' in result_str or b 'CTF' in result_str : print ( f "Decoded result: { result_str } " ) except Exception as e : print ( f "Error with permutation { perm } : { e } " ) if __name__ == "__main__" : raw = "bcffaccccgdbcgeeecbbgafeebdbaededbebbdagdedfbbgbaedaagbggffeggcgccbefedbgfbggdbccgecadcaaeecbbaabe" func_burp ( raw ) |

```
from
 
itertools
 
import
 
permutations

from
 
Crypto.Util.number
 
import
 
long_to_bytes

def
 
func_decode
(
raw
,
 
character_base
):

 
raw_long
 
=
 
0

 
for
 
c
 
in
 
raw
:

 
for
 
i
 
in
 
range
(
len
(
character_base
)):

 
if
 
c
 
==
 
character_base
[
i
]:

 
raw_long
 
=
 
raw_long
 
*
 
7
 
+
 
i

 
break
 
# 找到匹配后跳出内层循环

 
else
:

 
continue

 
# print(f"Raw long: {raw_long}")

 
return
 
long_to_bytes
(
raw_long
)

def
 
func_burp
(
raw
):

 
character_base
 
=
 
[
'a'
,
 
'b'
,
 
'c'
,
 
'd'
,
 
'e'
,
 
'f'
,
 
'g'
]

 

 
for
 
perm
 
in
 
permutations
(
character_base
):

 
# print(f"Testing permutation: {perm}")

 
try
:

 
result
 
=
 
func_decode
(
raw
,
 
perm
)

 
result_str
 
=
 
result

 
if
 
b
'flag'
 
in
 
result_str
 
or
 
b
'CTF'
 
in
 
result_str
:

 
print
(
f
"Decoded result: 
{
result_str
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
f
"Error with permutation 
{
perm
}
: 
{
e
}
"
)

if
 
__name__
 
==
 
"__main__"
:

 
raw
 
=
 
"bcffaccccgdbcgeeecbbgafeebdbaededbebbdagdedfbbgbaedaagbggffeggcgccbefedbgfbggdbccgecadcaaeecbbaabe"

 
func_burp
(
raw
)
```

后来在 @默 师傅的帮助下，发现部分7z压缩包在尾文件头之前插入了部分数据，并且结合文件头猜测可能是切片后的webp图像数据。

但是要提取出完整的 webp 数据，需要分析出每段数据具体的分布规律

后来在 @八神 师傅的帮助下，知道了这里要去具体分析7z压缩包的文件格式

在网上可以找到下面这三篇参考文章

https://www.cnblogs.com/shuidao/p/3293583.html

https://blog.neilpang.com/7z%E6%96%87%E4%BB%B6%E6%A0%BC%E5%BC%8F%E5%8F%8A%E5%85%B6%E6%BA%90%E7%A0%81%E7%9A%84%E5%88%86%E6%9E%90%E5%9B%9B/

https://blog.neilpang.com/7z%E6%96%87%E4%BB%B6%E6%A0%BC%E5%BC%8F%E5%8F%8A%E5%85%B6%E6%BA%90%E7%A0%81%E7%9A%84%E5%88%86%E6%9E%90%E4%BA%94/

以及官方的参考文档：

https://raw.githubusercontent.com/ip7z/7zip/main/DOC/7zFormat.txt

https://d.7-zip.org/recover.html

首先我们要关注的就是7z压缩包的整体结构，参考第一篇文章

我们可以知道，7z的文件结构基本上分为三部分：前文件头(SignatureHeader)、压缩数据、尾文件头

其中 前文件头(SignatureHeader) 是32字节定长的，具体包含的信息如下：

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

| // sigHead BYTE kSignature [ 6 ] = { '7' , 'z' , 0xBC , 0xAF , 0x27 , 0x1C }; // 6字节的固定头 ArchiveVersion // 2字节的版本号，如果是0和2，就表示版本是0.2 { BYTE Major ; // 主版本号 BYTE Minor ; // 次版本号 }; // StartHeader StartHeader { REAL_UINT64 NextHeaderOffset ; // 尾文件头与前文件头的距离, 这个距离不算前面这32个字节头 REAL_UINT64 NextHeaderSize ; // 尾文件头的大小 UINT32 NextHeaderCRC ; } |

```
// sigHead

BYTE
 
kSignature
[
6
]
 
=
 
{
'7'
,
 
'z'
,
 
0xBC
,
 
0xAF
,
 
0x27
,
 
0x1C
};
 
// 6字节的固定头

ArchiveVersion
 
// 2字节的版本号，如果是0和2，就表示版本是0.2

{

 
BYTE
 
Major
;
 
// 主版本号

 
BYTE
 
Minor
;
 
// 次版本号

};

// StartHeader

StartHeader

{

 
REAL_UINT64
 
NextHeaderOffset
;
 
// 尾文件头与前文件头的距离, 这个距离不算前面这32个字节头

 
REAL_UINT64
 
NextHeaderSize
;
 
// 尾文件头的大小

 
UINT32
 
NextHeaderCRC
;

}
```

发现前文件头记录的信息并不是很全，因此我们继续看尾文件头

参考第二篇文章，我们知道待压缩的所有文件压缩后会生成n个packedStream，然后按顺序存储在7z的文件主体中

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

| NumFolders ; Folders [ NumFolders ] { NumCoders ; CodersInfo [ NumCoders ] { ID ; NumInStreams ; // 表示这个coder所接受的输入流的个数, 一般是1个 NumOutStreams ; // 表示这个coder的输出流个数, 一般是1个. PropertiesSize ; // 一个int值, 表示后面Properties的字节长度 Properties [ PropertiesSize ]; // 字节数组, 表示这个coder的一些设置信息 } NumBindPairs ; // 表示bindpair的个数，bindpair表示输入流和输出流的绑定关系 BindPairsInfo [ NumBindPairs ] // bindpair的数组, 记录每一个bindpair { InIndex ; // 输入index OutIndex ; // 绑定对应的输出index } PackedIndices ; // 这表示这个folder最终输出的packstream在所有packstream中的序号 } UnPackSize [ Folders ][ Folders . NumOutstreams ]; // 这是一个二维数组, 记录每个Folder对应的输出流的个数 CRCs [ NumFolders ]; // 这是一个记录CRC的数组, 7z目前没有使用这一个字段. |

```
NumFolders
;

Folders
[
NumFolders
]

{

 
NumCoders
;

 
CodersInfo
[
NumCoders
]

 
{

 
ID
;

 
NumInStreams
;
 
// 表示这个coder所接受的输入流的个数, 一般是1个

 
NumOutStreams
;
 
// 表示这个coder的输出流个数, 一般是1个.

 
PropertiesSize
;
 
// 一个int值, 表示后面Properties的字节长度

 
Properties
[
PropertiesSize
];
 
// 字节数组, 表示这个coder的一些设置信息

 
}

 
NumBindPairs
;
 
// 表示bindpair的个数，bindpair表示输入流和输出流的绑定关系

 
BindPairsInfo
[
NumBindPairs
]
 
// bindpair的数组, 记录每一个bindpair

 
{

 
InIndex
;
 
// 输入index

 
OutIndex
;
 
// 绑定对应的输出index

 
}

 
PackedIndices
;
 
// 这表示这个folder最终输出的packstream在所有packstream中的序号

}

UnPackSize
[
Folders
][
Folders
.
NumOutstreams
];
 
// 这是一个二维数组, 记录每个Folder对应的输出流的个数

CRCs
[
NumFolders
];
 
// 这是一个记录CRC的数组, 7z目前没有使用这一个字段.
```

但是这一步，我们其实不用考虑 表示压缩后数据大小的字节 在文件中的具体位置

我们可以直接用 py7zr 这个模块来对7z进行解析，从而得到7z中每个条目压缩后的大小

| 1 2 3 4 5 |

```
1

2

3

4

5
```

| with py7zr . SevenZipFile ( archive_path , "r" ) as archive : for file_info in archive . list (): # compressed是每个条目的压缩后大小 if file_info . compressed : compressed_sum += file_info . compressed |

```
with
 
py7zr
.
SevenZipFile
(
archive_path
,
 
"r"
)
 
as
 
archive
:

 
for
 
file_info
 
in
 
archive
.
list
():

 
# compressed是每个条目的压缩后大小

 
if
 
file_info
.
compressed
:

 
compressed_sum
 
+=
 
file_info
.
compressed
```

然后我们从上面的第三篇参考文章中可以知道，7z的尾文件头有两种存储方式：

第一种是把尾文件头的内容直接写在后面， 不做任何处理

第一种是把尾文件头的内容直接写在后面， 不做任何处理

第二种就是把原始的尾文件头信息用lzma算法再压缩一次

第二种就是把原始的尾文件头信息用lzma算法再压缩一次

因此我们要针对第二种存储方式，把尾文件头中压缩数据的大小也计算出来

再加上之前各个条目压缩后的大小，就是所有正常压缩数据的大小

这部分具体的内容详见上面那两个官方的文档

其实我们也可以借助010的模板功能，方便地看到具体的字段名及对应的数值

比如下图中的 packsizes = 116 就是我们要获取的，尾文件头中压缩数据的大小

正常数据区末尾到尾文件头的头信息之间的数据，就是我们需要提取的冗余数据

其实只要知道了这道题的考点后，也可以直接让AI一把梭了

AI提供的脚本如下：

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 |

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
```

| import shutil import struct import subprocess from pathlib import Path BASE = Path ( __file__ ) . resolve () . parent ARCHIVE = BASE / "flag.7z" WORK = BASE / "_solve_work" OUT_WEBP = BASE / "recovered.webp" def run ( cmd , cwd = None ): return subprocess . check_output ( cmd , cwd = cwd , text = True , errors = "ignore" ) def read_uint64_7z ( buf , i ): first = buf [ i ] i += 1 mask = 0x80 value = 0 for n in range ( 8 ): if first & mask == 0 : value |= ( first & ( mask - 1 )) << ( 8 * n ) return value , i value |= buf [ i ] << ( 8 * n ) i += 1 mask >>= 1 return value , i def packed_sum_by_7z ( path ): out = run ([ "7z" , "l" , "-slt" , str ( path )]) s = 0 for line in out . splitlines (): if line . startswith ( "Packed Size = " ): v = line . split ( "=" , 1 )[ 1 ] . strip () if v . isdigit (): s += int ( v ) return s def extra_chunk ( path ): b = path . read_bytes () off = struct . unpack ( "<Q" , b [ 12 : 20 ])[ 0 ] nsz = struct . unpack ( "<Q" , b [ 20 : 28 ])[ 0 ] nh = b [ 32 + off : 32 + off + nsz ] if nh and nh [ 0 ] == 0x17 : i = 1 if nh [ i ] != 0x06 : return b "" i += 1 pack_pos , i = read_uint64_7z ( nh , i ) num_streams , i = read_uint64_7z ( nh , i ) if nh [ i ] != 0x09 : return b "" i += 1 packed_header_size = 0 for _ in range ( num_streams ): x , i = read_uint64_7z ( nh , i ) packed_header_size += x data_end = 32 + pack_pos + packed_header_size start = data_end end = 32 + off else : packed_sum = packed_sum_by_7z ( path ) start = 32 + packed_sum end = 32 + off if end > start : return b [ start : end ] return b "" def extract_nested_chain (): if WORK . exists (): shutil . rmtree ( WORK ) WORK . mkdir ( parents = True , exist_ok = True ) files = [ ARCHIVE ] cur = ARCHIVE level = 0 while True : out_dir = WORK / f "lvl_ { level } " out_dir . mkdir ( parents = True , exist_ok = True ) subprocess . check_call ( [ "7z" , "x" , "-y" , str ( cur ), f "-o { out_dir } " ], stdout = subprocess . DEVNULL , stderr = subprocess . DEVNULL , ) next_7z = sorted ( out_dir . glob ( "*.7z" )) if not next_7z : break cur = next_7z [ 0 ] files . append ( cur ) level += 1 return files def main (): if not ARCHIVE . exists (): raise SystemExit ( f "Missing: { ARCHIVE } " ) chain = extract_nested_chain () chunks = [] for f in chain : c = extra_chunk ( f ) if c : chunks . append ( c ) data = b "" . join ( chunks [:: - 1 ]) OUT_WEBP . write_bytes ( data ) print ( f "[+] levels: { len ( chain ) - 1 } " ) print ( f "[+] chunks: { len ( chunks ) } " ) print ( f "[+] wrote: { OUT_WEBP } " ) if __name__ == "__main__" : main () |

```
import
 
shutil

import
 
struct

import
 
subprocess

from
 
pathlib
 
import
 
Path

BASE
 
=
 
Path
(
__file__
)
.
resolve
()
.
parent

ARCHIVE
 
=
 
BASE
 
/
 
"flag.7z"

WORK
 
=
 
BASE
 
/
 
"_solve_work"

OUT_WEBP
 
=
 
BASE
 
/
 
"recovered.webp"

def
 
run
(
cmd
,
 
cwd
=
None
):

 
return
 
subprocess
.
check_output
(
cmd
,
 
cwd
=
cwd
,
 
text
=
True
,
 
errors
=
"ignore"
)

def
 
read_uint64_7z
(
buf
,
 
i
):

 
first
 
=
 
buf
[
i
]

 
i
 
+=
 
1

 
mask
 
=
 
0x80

 
value
 
=
 
0

 
for
 
n
 
in
 
range
(
8
):

 
if
 
first
 
&
 
mask
 
==
 
0
:

 
value
 
|=
 
(
first
 
&
 
(
mask
 
-
 
1
))
 
<<
 
(
8
 
*
 
n
)

 
return
 
value
,
 
i

 
value
 
|=
 
buf
[
i
]
 
<<
 
(
8
 
*
 
n
)

 
i
 
+=
 
1

 
mask
 
>>=
 
1

 
return
 
value
,
 
i

def
 
packed_sum_by_7z
(
path
):

 
out
 
=
 
run
([
"7z"
,
 
"l"
,
 
"-slt"
,
 
str
(
path
)])

 
s
 
=
 
0

 
for
 
line
 
in
 
out
.
splitlines
():

 
if
 
line
.
startswith
(
"Packed Size = "
):

 
v
 
=
 
line
.
split
(
"="
,
 
1
)[
1
]
.
strip
()

 
if
 
v
.
isdigit
():

 
s
 
+=
 
int
(
v
)

 
return
 
s

def
 
extra_chunk
(
path
):

 
b
 
=
 
path
.
read_bytes
()

 
off
 
=
 
struct
.
unpack
(
"<Q"
,
 
b
[
12
:
20
])[
0
]

 
nsz
 
=
 
struct
.
unpack
(
"<Q"
,
 
b
[
20
:
28
])[
0
]

 
nh
 
=
 
b
[
32
 
+
 
off
 
:
 
32
 
+
 
off
 
+
 
nsz
]

 
if
 
nh
 
and
 
nh
[
0
]
 
==
 
0x17
:

 
i
 
=
 
1

 
if
 
nh
[
i
]
 
!=
 
0x06
:

 
return
 
b
""

 
i
 
+=
 
1

 
pack_pos
,
 
i
 
=
 
read_uint64_7z
(
nh
,
 
i
)

 
num_streams
,
 
i
 
=
 
read_uint64_7z
(
nh
,
 
i
)

 
if
 
nh
[
i
]
 
!=
 
0x09
:

 
return
 
b
""

 
i
 
+=
 
1

 
packed_header_size
 
=
 
0

 
for
 
_
 
in
 
range
(
num_streams
):

 
x
,
 
i
 
=
 
read_uint64_7z
(
nh
,
 
i
)

 
packed_header_size
 
+=
 
x

 
data_end
 
=
 
32
 
+
 
pack_pos
 
+
 
packed_header_size

 
start
 
=
 
data_end

 
end
 
=
 
32
 
+
 
off

 
else
:

 
packed_sum
 
=
 
packed_sum_by_7z
(
path
)

 
start
 
=
 
32
 
+
 
packed_sum

 
end
 
=
 
32
 
+
 
off

 
if
 
end
 
>
 
start
:

 
return
 
b
[
start
:
end
]

 
return
 
b
""

def
 
extract_nested_chain
():

 
if
 
WORK
.
exists
():

 
shutil
.
rmtree
(
WORK
)

 
WORK
.
mkdir
(
parents
=
True
,
 
exist_ok
=
True
)

 
files
 
=
 
[
ARCHIVE
]

 
cur
 
=
 
ARCHIVE

 
level
 
=
 
0

 
while
 
True
:

 
out_dir
 
=
 
WORK
 
/
 
f
"lvl_
{
level
}
"

 
out_dir
.
mkdir
(
parents
=
True
,
 
exist_ok
=
True
)

 
subprocess
.
check_call
(

 
[
"7z"
,
 
"x"
,
 
"-y"
,
 
str
(
cur
),
 
f
"-o
{
out_dir
}
"
],

 
stdout
=
subprocess
.
DEVNULL
,

 
stderr
=
subprocess
.
DEVNULL
,

 
)

 
next_7z
 
=
 
sorted
(
out_dir
.
glob
(
"*.7z"
))

 
if
 
not
 
next_7z
:

 
break

 
cur
 
=
 
next_7z
[
0
]

 
files
.
append
(
cur
)

 
level
 
+=
 
1

 
return
 
files

def
 
main
():

 
if
 
not
 
ARCHIVE
.
exists
():

 
raise
 
SystemExit
(
f
"Missing: 
{
ARCHIVE
}
"
)

 
chain
 
=
 
extract_nested_chain
()

 
chunks
 
=
 
[]

 
for
 
f
 
in
 
chain
:

 
c
 
=
 
extra_chunk
(
f
)

 
if
 
c
:

 
chunks
.
append
(
c
)

 
data
 
=
 
b
""
.
join
(
chunks
[::
-
1
])

 
OUT_WEBP
.
write_bytes
(
data
)

 
print
(
f
"[+] levels: 
{
len
(
chain
)
-
1
}
"
)

 
print
(
f
"[+] chunks: 
{
len
(
chunks
)
}
"
)

 
print
(
f
"[+] wrote: 
{
OUT_WEBP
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
```

运行以上脚本即可提取得到最后的flag：

DASCTF{7-Zip_1s_a_fil3_archiver_wi7h_a_High_Compressi0n_Rati0}

### [SOLVED] 题目名称 All your base

题目附件：https://pan.baidu.com/s/1kVo08oloct25dR_ZUFfNfw?pwd=hj37 提取码: hj37

题目附件：https://pan.baidu.com/s/1kVo08oloct25dR_ZUFfNfw?pwd=hj37 提取码: hj37

附件给了0-9共10张PNG

exiftool看一下图片的信息，发现其实是APNG格式的图片

后来 @八神 师傅提示了 进制转换 这个考点，尝试直接把附件丢给 GPT-5.3-Codex

没想到花了二十几分钟就直接梭了，并且解题思路十分清晰，AI写的解题脚本如下：

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 |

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
```

| from pathlib import Path from PIL import Image def read_plte ( path : Path ): data = path . read_bytes () off = 8 # skip PNG signature while off < len ( data ): length = int . from_bytes ( data [ off : off + 4 ], "big" ) ctype = data [ off + 4 : off + 8 ] chunk = data [ off + 8 : off + 8 + length ] if ctype == b "PLTE" : return [ tuple ( chunk [ i : i + 3 ]) for i in range ( 0 , len ( chunk ), 3 )] off += 12 + length raise ValueError ( f "No PLTE found in { path } " ) def decode_one_apng ( png_path : Path ) -> bytes : palette = read_plte ( png_path ) color_to_index = { rgb : i for i , rgb in enumerate ( palette )} base = len ( palette ) im = Image . open ( png_path ) digits = [] for i in range ( im . n_frames ): im . seek ( i ) rgb = im . getpixel (( 0 , 0 )) # every frame is a solid color digits . append ( color_to_index [ rgb ]) # digits are big-endian base-N n = 0 for d in digits : n = n * base + d if n == 0 : return b " \x00 " return n . to_bytes (( n . bit_length () + 7 ) // 8 , "big" ) def main (): out = bytearray () for d in range ( 10 ): png = Path ( f " { d } .png" ) if not png . exists (): raise FileNotFoundError ( f "Missing { png } " ) chunk = decode_one_apng ( png ) out . extend ( chunk ) print ( f "[+] { png } : { len ( chunk ) } bytes" ) out_path = Path ( "decoded.rar" ) out_path . write_bytes ( bytes ( out )) print ( f "[+] wrote { out_path } ( { len ( out ) } bytes)" ) if __name__ == "__main__" : main () |

```
from
 
pathlib
 
import
 
Path

from
 
PIL
 
import
 
Image

def
 
read_plte
(
path
:
 
Path
):

 
data
 
=
 
path
.
read_bytes
()

 
off
 
=
 
8
 
# skip PNG signature

 
while
 
off
 
<
 
len
(
data
):

 
length
 
=
 
int
.
from_bytes
(
data
[
off
 
:
 
off
 
+
 
4
],
 
"big"
)

 
ctype
 
=
 
data
[
off
 
+
 
4
 
:
 
off
 
+
 
8
]

 
chunk
 
=
 
data
[
off
 
+
 
8
 
:
 
off
 
+
 
8
 
+
 
length
]

 
if
 
ctype
 
==
 
b
"PLTE"
:

 
return
 
[
tuple
(
chunk
[
i
 
:
 
i
 
+
 
3
])
 
for
 
i
 
in
 
range
(
0
,
 
len
(
chunk
),
 
3
)]

 
off
 
+=
 
12
 
+
 
length

 
raise
 
ValueError
(
f
"No PLTE found in 
{
path
}
"
)

def
 
decode_one_apng
(
png_path
:
 
Path
)
 
->
 
bytes
:

 
palette
 
=
 
read_plte
(
png_path
)

 
color_to_index
 
=
 
{
rgb
:
 
i
 
for
 
i
,
 
rgb
 
in
 
enumerate
(
palette
)}

 
base
 
=
 
len
(
palette
)

 
im
 
=
 
Image
.
open
(
png_path
)

 
digits
 
=
 
[]

 
for
 
i
 
in
 
range
(
im
.
n_frames
):

 
im
.
seek
(
i
)

 
rgb
 
=
 
im
.
getpixel
((
0
,
 
0
))
 
# every frame is a solid color

 
digits
.
append
(
color_to_index
[
rgb
])

 
# digits are big-endian base-N

 
n
 
=
 
0

 
for
 
d
 
in
 
digits
:

 
n
 
=
 
n
 
*
 
base
 
+
 
d

 
if
 
n
 
==
 
0
:

 
return
 
b
"
\x00
"

 
return
 
n
.
to_bytes
((
n
.
bit_length
()
 
+
 
7
)
 
//
 
8
,
 
"big"
)

def
 
main
():

 
out
 
=
 
bytearray
()

 
for
 
d
 
in
 
range
(
10
):

 
png
 
=
 
Path
(
f
"
{
d
}
.png"
)

 
if
 
not
 
png
.
exists
():

 
raise
 
FileNotFoundError
(
f
"Missing 
{
png
}
"
)

 
chunk
 
=
 
decode_one_apng
(
png
)

 
out
.
extend
(
chunk
)

 
print
(
f
"[+] 
{
png
}
: 
{
len
(
chunk
)
}
 bytes"
)

 
out_path
 
=
 
Path
(
"decoded.rar"
)

 
out_path
.
write_bytes
(
bytes
(
out
))

 
print
(
f
"[+] wrote 
{
out_path
}
 (
{
len
(
out
)
}
 bytes)"
)

if
 
__name__
 
==
 
"__main__"
:

 
main
()
```

运行以上脚本可以得到一个rar，解压后可以得到一张JPG，010打开拉到末尾即可得到最后的flag

DASCTF{All_y0ur_b4se_arrrre_belong_2_US}

### 题目名称 Solomon

题目附件：https://pan.baidu.com/s/1cvJKDeLigAD3ibpkC5FlAQ?pwd=2jhg 提取码: 2jhg

题目附件：https://pan.baidu.com/s/1cvJKDeLigAD3ibpkC5FlAQ?pwd=2jhg 提取码: 2jhg

附件给了一张 file.png ，如下所示：

白色框框画出了 Solomon 的字样，然后剩下的格子里有 1-10 的数字，不知道是啥意思

StegSolve 打开查看，发现绿色通道 Plane0 存在LSB隐写的痕迹

仔细观察像素的分布可以发现是按列来进行LSB隐写的

用StegSolve提取隐写的数据，可以得到一个zip压缩包的数据

仔细观察发现有类似 Content_Type.xml 和 workbook.xml 的字符串

因此猜测这个zip应该是个xlsx文件，但是提取出来后发现这个文件是损坏的

拿AI跑了一下，AI说可能和 Reed–Solomon error correction 有关

拿AI跑了一下，AI说可能和 Reed–Solomon error correction 有关

## [SOLVED] 题目名称 nothing (2024 蓝桥杯全国总决赛)

题目附件： https://pan.baidu.com/s/1eGIfajRXx3uqjlk54CaZ1g?pwd=ax6g 提取码: ax6g

题目附件： https://pan.baidu.com/s/1eGIfajRXx3uqjlk54CaZ1g?pwd=ax6g 提取码: ax6g

下载附件，得到一个 noting.zip ，打开发现是DOCX的结构

因此改后缀为.docx并打开，发现有一张白色的图片，还有一段白色的文字：什么都没有

可以把DOCX作为ZIP解压，然后直接从 noting\word\media 路径中把这张白色图片 image1.png 提取出来

图片的大小是34x34，我们把图片分通道提取出来，猜测存在LSB隐写

仔细观察各通道的数据，发现RGBA的0通道中都隐写了信息

RGBA里面都有LSB的数据，按道理来说一共就4x3x2x1=24种排列组合，爆破一下组合的顺序应该就能得到flag

但是我尝试后并没有发现flag，下面放的是我尝试的提取LSB数据的脚本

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

| from PIL import Image import libnum import itertools img = Image . open ( "image1.png" ) width , height = img . size # print(width,height) 34 34 r = [] g = [] b = [] a = [] for y in range ( height ): for x in range ( width ): pixel = img . getpixel (( x , y )) r . append ( pixel [ 0 ] & 1 ) g . append ( pixel [ 1 ] & 1 ) b . append ( pixel [ 2 ] & 1 ) a . append ( pixel [ 3 ] & 1 ) channels = [ 'r' , 'g' , 'b' , 'a' ] color_arrays = { 'r' : r , 'g' : g , 'b' : b , 'a' : a } permutations = itertools . permutations ( channels ) for perm in permutations : res = "" for i in range ( len ( r )): for channel in perm : res += str ( color_arrays [ channel ][ i ]) print ( f "[+] { ' ' . join ( perm ) } " ) print ( libnum . b2s ( res )) print () |

```
from
 
PIL
 
import
 
Image

import
 
libnum

import
 
itertools

img
 
=
 
Image
.
open
(
"image1.png"
)

width
,
height
 
=
 
img
.
size

# print(width,height) 34 34 

r
 
=
 
[]

g
 
=
 
[]

b
 
=
 
[]

a
 
=
 
[]

for
 
y
 
in
 
range
(
height
):

 
for
 
x
 
in
 
range
(
width
):

 
pixel
 
=
 
img
.
getpixel
((
x
,
y
))

 
r
.
append
(
pixel
[
0
]
&
1
)

 
g
.
append
(
pixel
[
1
]
&
1
)

 
b
.
append
(
pixel
[
2
]
&
1
)

 
a
.
append
(
pixel
[
3
]
&
1
)

channels
 
=
 
[
'r'
,
 
'g'
,
 
'b'
,
 
'a'
]

color_arrays
 
=
 
{
'r'
:
 
r
,
 
'g'
:
 
g
,
 
'b'
:
 
b
,
 
'a'
:
 
a
}

permutations
 
=
 
itertools
.
permutations
(
channels
)

for
 
perm
 
in
 
permutations
:

 
res
 
=
 
""

 
for
 
i
 
in
 
range
(
len
(
r
)):

 
for
 
channel
 
in
 
perm
:

 
res
 
+=
 
str
(
color_arrays
[
channel
][
i
])

 
print
(
f
"[+] 
{
' '
.
join
(
perm
)
}
"
)

 
print
(
libnum
.
b2s
(
res
))

 
print
()
```

后来在 @byxs20 师傅的帮助下，获得了新的解题思路，其实这张图片种一共就一下五种像素点

| 1 2 3 4 5 |

```
1

2

3

4

5
```

| (255, 255, 255, 255) (255, 255, 255, 254) (255, 255, 254, 255) (255, 254, 255, 255) (254, 255, 255, 255) |

```
(255, 255, 255, 255)

(255, 255, 255, 254)

(255, 255, 254, 255)

(255, 254, 255, 255)

(254, 255, 255, 255)
```

其中 (255, 255, 255, 255) 像素是没有隐写数据的，然后另外几个像素分别按照254的位置用四进制隐写了数据

这里为啥能想到 (255, 255, 255, 255) 像素是没有隐写数据的呢？ 因为如果师傅们尝试把不同像素的坐标打出来，可以发现这个像素是主要集中在前两列和第三列的前16个像素的 因此比较有经验的Misc师傅就会感觉到，大段连在一起的相同像素是不存在隐写数据的，因此需要把这个像素剔除 并且这里这样的排列方式，也提示了我们后续步骤中提取像素点需要按列提取

这里为啥能想到 (255, 255, 255, 255) 像素是没有隐写数据的呢？

因为如果师傅们尝试把不同像素的坐标打出来，可以发现这个像素是主要集中在前两列和第三列的前16个像素的

因此比较有经验的Misc师傅就会感觉到，大段连在一起的相同像素是不存在隐写数据的，因此需要把这个像素剔除

并且这里这样的排列方式，也提示了我们后续步骤中提取像素点需要按列提取

具体的对照表如下：

| 1 2 3 4 5 6 |

```
1

2

3

4

5

6
```

| table = { ( 255 , 255 , 255 , 254 ): 0 , ( 255 , 255 , 254 , 255 ): 1 , ( 255 , 254 , 255 , 255 ): 2 , ( 254 , 255 , 255 , 255 ): 3 } |

```
table
 
=
 
{

 
(
255
,
 
255
,
 
255
,
 
254
):
0
,

 
(
255
,
 
255
,
 
254
,
 
255
):
1
,

 
(
255
,
 
254
,
 
255
,
 
255
):
2
,

 
(
254
,
 
255
,
 
255
,
 
255
):
3

 
}
```

然后具体隐写的原理就是每轮的值x4，再加上当前的四进制值，最后可以得到一个长整型，具体解密代码如下：

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 |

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
```

| def extract_data_from_img ( img_name ): img = Image . open ( img_name ) width , height = img . size # 四进制的表 table = { ( 255 , 255 , 255 , 254 ): 0 , ( 255 , 255 , 254 , 255 ): 1 , ( 255 , 254 , 255 , 255 ): 2 , ( 254 , 255 , 255 , 255 ): 3 } raw_long = 0 # 按列提取 for x in range ( width ): for y in range ( height ): pixel = img . getpixel (( x , y )) if pixel != ( 255 , 255 , 255 , 255 ): # print(pixel) raw_long = raw_long * 4 + table [ pixel ] print ( raw_long ) data = long_to_bytes ( raw_long ) print ( data ) with open ( "out.zip" , 'wb' ) as f : f . write ( data ) |

```
def
 
extract_data_from_img
(
img_name
):

 
img
 
=
 
Image
.
open
(
img_name
)

 
width
,
height
 
=
 
img
.
size

 
# 四进制的表

 
table
 
=
 
{

 
(
255
,
 
255
,
 
255
,
 
254
):
0
,

 
(
255
,
 
255
,
 
254
,
 
255
):
1
,

 
(
255
,
 
254
,
 
255
,
 
255
):
2
,

 
(
254
,
 
255
,
 
255
,
 
255
):
3

 
}

 
raw_long
 
=
 
0

 
# 按列提取

 
for
 
x
 
in
 
range
(
width
):

 
for
 
y
 
in
 
range
(
height
):

 
pixel
 
=
 
img
.
getpixel
((
x
,
y
))

 
if
 
pixel
 
!=
 
(
255
,
 
255
,
 
255
,
 
255
):

 
# print(pixel)

 
raw_long
 
=
 
raw_long
*
4
+
table
[
pixel
]

 

 
print
(
raw_long
)

 
data
 
=
 
long_to_bytes
(
raw_long
)

 
print
(
data
)

 

 
with
 
open
(
"out.zip"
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
data
)
```

还得是感谢B神脚本提供的思路，要不然根本想不到这个原理

运行以上脚本后就可以得到一个ZIP压缩包，但是Windows下直接打开是看不到内容的

因为被压缩的文件内容包括文件名都是 \r 、 \n 、 \t 、 空格 这种空白字符

因此我们在 Linux 下使用脚本解压并提取其中的内容（因为Windows下看不到文件名为空格的文件）

然后里面内容的加密方式其实和上面的原理是一样的，也是四进制，就是具体的对照表是未知的

但是因为一共就四种字符，所以我们可以直接爆破一下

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

| def blankbytes_decode ( raw , blank_character ): raw_long = 0 for c in raw : for i in range ( len ( blank_character )): if c == ord ( blank_character [ i ]): raw_long = raw_long * 4 + i return long_to_bytes ( raw_long ) def blankbytes_brute ( raw ): blank_character_base = [ b " \x09 " , b " \x0a " , b " \x0d " , b " \x20 " ] for perm in permutations ( blank_character_base ): print ( f "Testing permutation: { perm } " ) try : result = blankbytes_decode ( raw , perm ) print ( f "Decoded result: { result } " ) except Exception as e : print ( f "Error with permutation { perm } : { e } " ) |

```
def
 
blankbytes_decode
(
raw
,
 
blank_character
):

 
raw_long
 
=
 
0

 
for
 
c
 
in
 
raw
:

 
for
 
i
 
in
 
range
(
len
(
blank_character
)):

 
if
 
c
 
==
 
ord
(
blank_character
[
i
]):

 
raw_long
 
=
 
raw_long
 
*
 
4
 
+
 
i

 
return
 
long_to_bytes
(
raw_long
)

def
 
blankbytes_brute
(
raw
):

 
blank_character_base
 
=
 
[
b
"
\x09
"
,
 
b
"
\x0a
"
,
 
b
"
\x0d
"
,
 
b
"
\x20
"
]

 
for
 
perm
 
in
 
permutations
(
blank_character_base
):

 
print
(
f
"Testing permutation: 
{
perm
}
"
)

 
try
:

 
result
 
=
 
blankbytes_decode
(
raw
,
 
perm
)

 
print
(
f
"Decoded result: 
{
result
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
f
"Error with permutation 
{
perm
}
: 
{
e
}
"
)
```

爆破后即可得到正确的表和最后的flag： flag{46eade75-846b-4d26-98f7-2cb3cb4686ed}

完整的解题脚本如下：

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 |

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
```

| from Crypto.Util.number import long_to_bytes from itertools import permutations from PIL import Image import pyzipper def extract_data_from_img ( img_name ): img = Image . open ( img_name ) width , height = img . size # 四进制的表 table = { ( 255 , 255 , 255 , 254 ): 0 , ( 255 , 255 , 254 , 255 ): 1 , ( 255 , 254 , 255 , 255 ): 2 , ( 254 , 255 , 255 , 255 ): 3 } raw_long = 0 # 按列提取 for x in range ( width ): for y in range ( height ): pixel = img . getpixel (( x , y )) if pixel != ( 255 , 255 , 255 , 255 ): # print(pixel) raw_long = raw_long * 4 + table [ pixel ] print ( raw_long ) data = long_to_bytes ( raw_long ) print ( data ) with open ( "out.zip" , 'wb' ) as f : f . write ( data ) def blankbytes_decode ( raw , blank_character ): raw_long = 0 for c in raw : for i in range ( len ( blank_character )): if c == ord ( blank_character [ i ]): raw_long = raw_long * 4 + i return long_to_bytes ( raw_long ) def blankbytes_brute ( raw ): blank_character_base = [ b " \x09 " , b " \x0a " , b " \x0d " , b " \x20 " ] for perm in permutations ( blank_character_base ): print ( f "Testing permutation: { perm } " ) try : result = blankbytes_decode ( raw , perm ) print ( f "Decoded result: { result } " ) except Exception as e : print ( f "Error with permutation { perm } : { e } " ) if __name__ == "__main__" : img_name = "image1.png" extract_data_from_img ( img_name ) zip_file = "out.zip" with pyzipper . ZipFile ( zip_file , "r" ) as zip_ref : zip_ref . extract ( " " , "./" ) with open ( " " , "rb" ) as f : data = f . read () res = blankbytes_brute ( data ) print ( res ) |

```
from
 
Crypto.Util.number
 
import
 
long_to_bytes

from
 
itertools
 
import
 
permutations

from
 
PIL
 
import
 
Image

import
 
pyzipper

def
 
extract_data_from_img
(
img_name
):

 
img
 
=
 
Image
.
open
(
img_name
)

 
width
,
height
 
=
 
img
.
size

 
# 四进制的表

 
table
 
=
 
{

 
(
255
,
 
255
,
 
255
,
 
254
):
0
,

 
(
255
,
 
255
,
 
254
,
 
255
):
1
,

 
(
255
,
 
254
,
 
255
,
 
255
):
2
,

 
(
254
,
 
255
,
 
255
,
 
255
):
3

 
}

 
raw_long
 
=
 
0

 
# 按列提取

 
for
 
x
 
in
 
range
(
width
):

 
for
 
y
 
in
 
range
(
height
):

 
pixel
 
=
 
img
.
getpixel
((
x
,
y
))

 
if
 
pixel
 
!=
 
(
255
,
 
255
,
 
255
,
 
255
):

 
# print(pixel)

 
raw_long
 
=
 
raw_long
*
4
+
table
[
pixel
]

 

 
print
(
raw_long
)

 
data
 
=
 
long_to_bytes
(
raw_long
)

 
print
(
data
)

 

 
with
 
open
(
"out.zip"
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
data
)

def
 
blankbytes_decode
(
raw
,
 
blank_character
):

 
raw_long
 
=
 
0

 
for
 
c
 
in
 
raw
:

 
for
 
i
 
in
 
range
(
len
(
blank_character
)):

 
if
 
c
 
==
 
ord
(
blank_character
[
i
]):

 
raw_long
 
=
 
raw_long
 
*
 
4
 
+
 
i

 
return
 
long_to_bytes
(
raw_long
)

def
 
blankbytes_brute
(
raw
):

 
blank_character_base
 
=
 
[
b
"
\x09
"
,
 
b
"
\x0a
"
,
 
b
"
\x0d
"
,
 
b
"
\x20
"
]

 
for
 
perm
 
in
 
permutations
(
blank_character_base
):

 
print
(
f
"Testing permutation: 
{
perm
}
"
)

 
try
:

 
result
 
=
 
blankbytes_decode
(
raw
,
 
perm
)

 
print
(
f
"Decoded result: 
{
result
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
f
"Error with permutation 
{
perm
}
: 
{
e
}
"
)

if
 
__name__
 
==
 
"__main__"
:

 
img_name
 
=
 
"image1.png"

 
extract_data_from_img
(
img_name
)

 
zip_file
 
=
 
"out.zip"

 
with
 
pyzipper
.
ZipFile
(
zip_file
,
"r"
)
 
as
 
zip_ref
:

 
zip_ref
.
extract
(
" "
,
"./"
)

 
with
 
open
(
" "
,
"rb"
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

 
res
 
=
 
blankbytes_brute
(
data
)

 
print
(
res
)
```

B站讲解视频中的脚本如下：

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 |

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
```

| from PIL import Image from itertools import permutations from Crypto.Util.number import long_to_bytes def func1 (): img = Image . open ( "image1.png" ) width , height = img . size # 34 34 pixel_dic = {} for y in range ( height ): for x in range ( width ): pixel = img . getpixel (( x , y )) if pixel not in pixel_dic : pixel_dic [ pixel ] = 1 else : pixel_dic [ pixel ] += 1 print ( pixel_dic ) def func2 (): img = Image . open ( "image1.png" ) width , height = img . size img2 = Image . new ( "RGBA" ,( width , height ),( 0 , 0 , 0 , 255 )) for y in range ( height ): for x in range ( width ): pixel = img . getpixel (( x , y )) # if pixel == (255, 255, 255, 255): # img2.putpixel((x,y),(255,255,255,255)) # if pixel == (255, 255, 255, 254): # img2.putpixel((x,y),(255,255,255,254)) # if pixel == (255, 255, 254, 255): # img2.putpixel((x,y),(255,255,254,255)) # if pixel == (255, 254, 255, 255): # img2.putpixel((x,y),(255,254,255,255)) # if pixel == (254, 255, 255, 255): # img2.putpixel((x,y),(254,255,255,255)) img2 . show () def deocde_img ( perm ): img = Image . open ( "image1.png" ) width , height = img . size # 34 34 res = 0 # ** 注意需要按列提取 ** for x in range ( width ): for y in range ( height ): pixel = img . getpixel (( x , y )) if pixel != ( 255 , 255 , 255 , 255 ): for idx , item in enumerate ( perm ): if pixel == item : res = res * 4 + idx print ( f " { '=' * 20 } { perm } { '=' * 20 } " ) print ( res ) print ( long_to_bytes ( res )) def func3 (): table_list = [( 255 , 255 , 255 , 254 ),( 255 , 255 , 254 , 255 ),( 255 , 254 , 255 , 255 ),( 254 , 255 , 255 , 255 )] for perm in permutations ( table_list ): # print(perm) deocde_img ( perm ) def func4 (): perm = [( 255 , 255 , 255 , 254 ),( 255 , 255 , 254 , 255 ),( 255 , 254 , 255 , 255 ),( 254 , 255 , 255 , 255 )] img = Image . open ( "image1.png" ) width , height = img . size # 34 34 res = 0 # ** 注意需要按列提取 ** for x in range ( width ): for y in range ( height ): pixel = img . getpixel (( x , y )) if pixel != ( 255 , 255 , 255 , 255 ): for idx , item in enumerate ( perm ): if pixel == item : res = res * 4 + idx print ( res ) print ( long_to_bytes ( res )) with open ( "1.zip" , 'wb' ) as f : f . write ( long_to_bytes ( res )) def decode_cipher ( perm ): res = 0 with open ( "flag" , 'rb' ) as f : data = f . read () # print(data) for item in data : for idx , elem in enumerate ( perm ): if item == elem : res = 4 * res + idx print ( f " { '=' * 20 } { perm } { '=' * 20 } " ) print ( res ) print ( long_to_bytes ( res )) def func5 (): with open ( "flag" , "rb" ) as f : data = f . read () # print(data) elem_list = [ ord ( ' \n ' ), ord ( ' \t ' ), ord ( ' ' ), ord ( ' \r ' )] for perm in permutations ( elem_list ): # print(perm) decode_cipher ( perm ) if __name__ == "__main__" : # func1() # func2() # func3() # func4() func5 () |

```
from
 
PIL
 
import
 
Image

from
 
itertools
 
import
 
permutations

from
 
Crypto.Util.number
 
import
 
long_to_bytes

def
 
func1
():

 
img
 
=
 
Image
.
open
(
"image1.png"
)

 
width
,
 
height
 
=
 
img
.
size
 
# 34 34 

 
pixel_dic
 
=
 
{}

 
for
 
y
 
in
 
range
(
height
):

 
for
 
x
 
in
 
range
(
width
):

 
pixel
 
=
 
img
.
getpixel
((
x
,
y
))

 
if
 
pixel
 
not
 
in
 
pixel_dic
:

 
pixel_dic
[
pixel
]
 
=
 
1

 
else
:

 
pixel_dic
[
pixel
]
 
+=
 
1

 

 
print
(
pixel_dic
)

def
 
func2
():

 
img
 
=
 
Image
.
open
(
"image1.png"
)

 
width
,
 
height
 
=
 
img
.
size

 
img2
 
=
 
Image
.
new
(
"RGBA"
,(
width
,
height
),(
0
,
0
,
0
,
255
))

 
for
 
y
 
in
 
range
(
height
):

 
for
 
x
 
in
 
range
(
width
):

 
pixel
 
=
 
img
.
getpixel
((
x
,
y
))

 
# if pixel == (255, 255, 255, 255):

 
# img2.putpixel((x,y),(255,255,255,255))

 
# if pixel == (255, 255, 255, 254):

 
# img2.putpixel((x,y),(255,255,255,254))

 
# if pixel == (255, 255, 254, 255):

 
# img2.putpixel((x,y),(255,255,254,255))

 
# if pixel == (255, 254, 255, 255):

 
# img2.putpixel((x,y),(255,254,255,255))

 
# if pixel == (254, 255, 255, 255):

 
# img2.putpixel((x,y),(254,255,255,255))

 
img2
.
show
()

 

 

def
 
deocde_img
(
perm
):

 
img
 
=
 
Image
.
open
(
"image1.png"
)

 
width
,
 
height
 
=
 
img
.
size
 
# 34 34 

 
res
 
=
 
0

 
# ** 注意需要按列提取 **

 
for
 
x
 
in
 
range
(
width
):

 
for
 
y
 
in
 
range
(
height
):

 
pixel
 
=
 
img
.
getpixel
((
x
,
y
))

 
if
 
pixel
 
!=
 
(
255
,
 
255
,
 
255
,
 
255
):

 
for
 
idx
,
item
 
in
 
enumerate
(
perm
):

 
if
 
pixel
 
==
 
item
:

 
res
 
=
 
res
*
4
 
+
 
idx

 
print
(
f
"
{
'='
*
20
}
 
{
perm
}
 
{
'='
*
20
}
"
)

 
print
(
res
)

 
print
(
long_to_bytes
(
res
))
 

 

 

def
 
func3
():

 
table_list
 
=
 
[(
255
,
 
255
,
 
255
,
 
254
),(
255
,
 
255
,
 
254
,
 
255
),(
255
,
 
254
,
 
255
,
 
255
),(
254
,
 
255
,
 
255
,
 
255
)]

 
for
 
perm
 
in
 
permutations
(
table_list
):

 
# print(perm)

 
deocde_img
(
perm
)

 

 

def
 
func4
():

 
perm
 
=
 
[(
255
,
 
255
,
 
255
,
 
254
),(
255
,
 
255
,
 
254
,
 
255
),(
255
,
 
254
,
 
255
,
 
255
),(
254
,
 
255
,
 
255
,
 
255
)]

 
img
 
=
 
Image
.
open
(
"image1.png"
)

 
width
,
 
height
 
=
 
img
.
size
 
# 34 34 

 
res
 
=
 
0

 
# ** 注意需要按列提取 **

 
for
 
x
 
in
 
range
(
width
):

 
for
 
y
 
in
 
range
(
height
):

 
pixel
 
=
 
img
.
getpixel
((
x
,
y
))

 
if
 
pixel
 
!=
 
(
255
,
 
255
,
 
255
,
 
255
):

 
for
 
idx
,
item
 
in
 
enumerate
(
perm
):

 
if
 
pixel
 
==
 
item
:

 
res
 
=
 
res
*
4
 
+
 
idx

 
print
(
res
)

 
print
(
long_to_bytes
(
res
))

 

 
with
 
open
(
"1.zip"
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
long_to_bytes
(
res
))
 

def
 
decode_cipher
(
perm
):

 
res
 
=
 
0

 
with
 
open
(
"flag"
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

 
# print(data)

 
for
 
item
 
in
 
data
:

 
for
 
idx
,
elem
 
in
 
enumerate
(
perm
):

 
if
 
item
 
==
 
elem
:

 
res
 
=
 
4
 
*
 
res
 
+
 
idx

 
print
(
f
"
{
'='
*
20
}
 
{
perm
}
 
{
'='
*
20
}
"
)

 
print
(
res
)

 
print
(
long_to_bytes
(
res
))

 

 

def
 
func5
():

 
with
 
open
(
"flag"
,
"rb"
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

 
# print(data)

 

 
elem_list
 
=
 
[
ord
(
'
\n
'
),
ord
(
'
\t
'
),
ord
(
' '
),
ord
(
'
\r
'
)]

 
for
 
perm
 
in
 
permutations
(
elem_list
):

 
# print(perm)

 
decode_cipher
(
perm
)

if
 
__name__
 
==
 
"__main__"
:

 
# func1()

 
# func2()

 
# func3()

 
# func4()

 
func5
()
```

## [SOLVED] 题目名称 道可道，非常道 (2024 ISCC 博弈对抗赛)

非常感谢 @Aura 师傅最后的奇思妙想，发现了频谱图中的二维码需要旋转，给这道题画上了圆满的句号。 题目附件： https://pan.baidu.com/s/1dyDJ_az_smtX6exFLinavg?pwd=pnet 提取码: pnet

非常感谢 @Aura 师傅最后的奇思妙想，发现了频谱图中的二维码需要旋转，给这道题画上了圆满的句号。

题目附件： https://pan.baidu.com/s/1dyDJ_az_smtX6exFLinavg?pwd=pnet 提取码: pnet

赛后主办方给出了本题考察的知识点：

题面信息如下：
一个热衷于研究道家文化的人在伏羲画像前留下了一个皮箱。
Hint: 暴力破解密码：iscc1234

题面信息如下：
一个热衷于研究道家文化的人在伏羲画像前留下了一个皮箱。
Hint: 暴力破解密码：iscc1234

附件给了两个txt还有三个7z压缩包

皮箱封条.txt 的内容如下：

大衍数列，来源于《乾坤谱》中对易传“大衍之数五十”的推论。主要用于解释中国传统文化中的太极衍生原理。 数列中的每一项，都代表太极衍生过程中，曾经经历过的两仪数量总和。是中华传统文化中隐藏着的世界数学史上第一道数列题。 请依据下面的提示总结出大衍数列的通项式 0，2，4，8，12，18，24，32，40，50，60，72，84，98…… 最后请求出第22002244位是多少？（好像他比较喜欢十六进制）

大衍数列，来源于《乾坤谱》中对易传“大衍之数五十”的推论。主要用于解释中国传统文化中的太极衍生原理。

数列中的每一项，都代表太极衍生过程中，曾经经历过的两仪数量总和。是中华传统文化中隐藏着的世界数学史上第一道数列题。

请依据下面的提示总结出大衍数列的通项式

0，2，4，8，12，18，24，32，40，50，60，72，84，98……

最后请求出第22002244位是多少？（好像他比较喜欢十六进制）

解决该问题的脚本如下，最后算出答案是 242049370517768 ，十六进制是 dc2482bf7108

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

| lst = [ 0 ] * 22002245 for i in range ( 1 , 22002245 ): if i % 2 == 1 : lst [ i ] = ( i * i - 1 ) // 2 else : lst [ i ] = ( i * i ) // 2 res = lst [ 22002244 ] print ( res , hex ( res ), hex ( res )[ 2 :]) # 242049370517768 0xdc2482bf7108 dc2482bf7108 |

```
lst
 
=
 
[
0
]
 
*
 
22002245

for
 
i
 
in
 
range
(
1
,
22002245
):

 
if
 
i
 
%
 
2
 
==
 
1
:

 
lst
[
i
]
 
=
 
(
i
 
*
 
i
 
-
 
1
)
 
//
 
2

 
else
:

 
lst
[
i
]
 
=
 
(
i
 
*
 
i
)
 
//
 
2

 

res
 
=
 
lst
[
22002244
]

print
(
res
,
hex
(
res
),
hex
(
res
)[
2
:])

# 242049370517768 0xdc2482bf7108 dc2482bf7108
```

尝试使用得到的答案去解压压缩包，但是发现不是解压密码，不知道哪里出问题了，因此打算直接爆破了

先用下面这个脚本生成所�
