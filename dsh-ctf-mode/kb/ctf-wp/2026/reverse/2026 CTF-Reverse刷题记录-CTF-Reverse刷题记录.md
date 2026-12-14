<!-- 来源：https://goodlunatic.github.io/posts/b7a1d1b/ ｜ 抓取：2026-10-13 17:45 ｜ 发布：2026-01-15 -->
# CTF-Reverse刷题记录

> 赛事：2026 CTF-Reverse刷题记录 ｜ 方向：reverse ｜ 原文：https://goodlunatic.github.io/posts/b7a1d1b/
> 发布日期：2026-01-15 ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# CTF-Reverse刷题记录

科研和项目中经常要用到逆向相关的知识，于是准备猛猛刷题，猛猛学逆向

## 专题系列

### 安卓逆向

#### Frida相关

这里主要就是学习一下 Frida Hook 脚本的编写

脚本的基本格式如下：

| 1 2 3 4 5 6 7 8 |

```
1

2

3

4

5

6

7

8
```

| Java . perform ( function () { var < class_reference > = Java . use ( "<package_name>.<class>" ); < class_reference > . < method_to_hook > . implementation = function ( < args > ) { /* OUR OWN IMPLEMENTATION OF THE METHOD */ } }) |

```
Java
.
perform
(
function
()
 
{

 
var
 
<
class_reference
>
 
=
 
Java
.
use
(
"<package_name>.<class>"
);

 
<
class_reference
>
.
<
method_to_hook
>
.
implementation
 
=
 
function
(
<
args
>
)
 
{

 
/*

 OUR OWN IMPLEMENTATION OF THE METHOD

 */

 
}

})
```

程序的包名可以连上ADB后用 frida-ps -Uai 获取

jadx反编译一下apk，程序的逻辑很简单，就是比较用户的输入和随机生成的值

这里有两种Hook方式，分别是Hook get_random() 和 check() 这两个函数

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

| function hook_1 () { var utils = Java . use ( 'com.ad2001.frida0x1.MainActivity' ); utils . get_random . implementation = function () { console . log ( "get_random() is hooked" ); var res = this . get_random (); console . log ( "The return value is " + res ); console . log ( "The value to bypass the check " + ( res * 2 + 4 )); return res ; } } function hook_2 () { var utils = Java . use ( "com.ad2001.frida0x1.MainActivity" ); // 重载方法 utils . check . overload ( 'int' , 'int' ). implementation = function ( a , b ) { console . log ( "check() is hooked" ); this . check ( 4 , 12 ); } } function main () { Java . perform ( function () { // hook_1(); hook_2 (); }); } setImmediate ( main ); |

```
function
 
hook_1
()
 
{

 
var
 
utils
 
=
 
Java
.
use
(
'com.ad2001.frida0x1.MainActivity'
);

 
utils
.
get_random
.
implementation
 
=
 
function
 
()
 
{

 
console
.
log
(
"get_random() is hooked"
);

 
var
 
res
 
=
 
this
.
get_random
();

 
console
.
log
(
"The return value is "
 
+
 
res
);

 
console
.
log
(
"The value to bypass the check "
 
+
 
(
res
 
*
 
2
 
+
 
4
));

 
return
 
res
;

 
}

}

function
 
hook_2
()
 
{

 
var
 
utils
 
=
 
Java
.
use
(
"com.ad2001.frida0x1.MainActivity"
);

 
// 重载方法

 
utils
.
check
.
overload
(
'int'
,
 
'int'
).
implementation
 
=
 
function
 
(
a
,
 
b
)
 
{

 
console
.
log
(
"check() is hooked"
);

 
this
.
check
(
4
,
 
12
);

 
}

}

function
 
main
()
 
{

 
Java
.
perform
(
function
 
()
 
{

 
// hook_1();

 
hook_2
();

 
});

}

setImmediate
(
main
);
```

发现代码里写了 get_flag() ，但是没有调用，因此我们主动调用一下即可

就是这里要注意，使用frida运行hook代码后，可能会hook不到

我们修改一下hook脚本再保存即可，加个空格或者不修改直接 Ctrl+S

| 1 2 3 4 |

```
1

2

3

4
```

| function hook_2 () { var utils = Java . use ( 'com.ad2001.frida0x2.MainActivity' ); utils . get_flag ( 4919 ); } |

```
function
 
hook_2
()
 
{

 
var
 
utils
 
=
 
Java
.
use
(
'com.ad2001.frida0x2.MainActivity'
);

 
utils
.
get_flag
(
4919
);

}
```

修改 Checker类 的 code变量 的值为512即可

| 1 2 3 4 5 |

```
1

2

3

4

5
```

| function hook_3 () { console . log ( "hook_3() is called" ); var Checker = Java . use ( 'com.ad2001.frida0x3.Checker' ); Checker . code . value = 512 ; } |

```
function
 
hook_3
()
 
{

 
console
.
log
(
"hook_3() is called"
);

 
var
 
Checker
 
=
 
Java
.
use
(
'com.ad2001.frida0x3.Checker'
);

 
Checker
.
code
.
value
 
=
 
512
;

}
```

主动调用非静态态方法，即主动调用从dex中动态加载的方法，使用 $new() 创建一个实例即可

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

| function hook_4 () { console . log ( "hook_4() is called" ); var Check = Java . use ( 'com.ad2001.frida0x4.Check' ); var check_obj = Check . $new (); var res = check_obj . get_flag ( 1337 ); console . log ( res ); } |

```
function
 
hook_4
()
 
{

 
console
.
log
(
"hook_4() is called"
);

 
var
 
Check
 
=
 
Java
.
use
(
'com.ad2001.frida0x4.Check'
);

 
var
 
check_obj
 
=
 
Check
.
$new
();

 
var
 
res
 
=
 
check_obj
.
get_flag
(
1337
);

 
console
.
log
(
res
);

}
```

直接使用 Frida 创建 MainActivity 或任何 Android 组件的实例可能会很棘手，这是由于 Android 的生命周期和线程规则所导致的。Android 组件（如 Activity 的子类）依赖应用程序的 context 才能正常运行，而在 Frida 中你可能缺少必要的 context。 Android UI 组件通常需要在一个关联了 Looper 的特定线程上运行。如果你在处理 UI 相关的任务，请确保你在一个已激活 Looper 的 main thread 上操作。 Activity 是 Android 应用程序更大的 lifecycle 的一部分。创建 MainActivity 的实例可能需要 app 处于特定状态，而通过 Frida 来管理整个 lifecycle 并不是一件简单的事。 总之，直接为 MainActivity 创建实例并不是一个好主意。

直接使用 Frida 创建 MainActivity 或任何 Android 组件的实例可能会很棘手，这是由于 Android 的生命周期和线程规则所导致的。Android 组件（如 Activity 的子类）依赖应用程序的 context 才能正常运行，而在 Frida 中你可能缺少必要的 context。

Android UI 组件通常需要在一个关联了 Looper 的特定线程上运行。如果你在处理 UI 相关的任务，请确保你在一个已激活 Looper 的 main thread 上操作。

Activity 是 Android 应用程序更大的 lifecycle 的一部分。创建 MainActivity 的实例可能需要 app 处于特定状态，而通过 Frida 来管理整个 lifecycle 并不是一件简单的事。

总之，直接为 MainActivity 创建实例并不是一个好主意。

那么解决方案是什么呢？ 当一个 Android 应用启动时，系统会自动创建一个 MainActivity 的实例（或者是在 AndroidManifest.xml 文件中指定的 launcher activity）。 MainActivity 实例的创建是 Android 应用 lifecycle 的一部分。因此我们可以直接使用 Frida 来获取 MainActivity 已有的实例，然后调用 flag() 方法来获取我们想要的 flag。

那么解决方案是什么呢？

当一个 Android 应用启动时，系统会自动创建一个 MainActivity 的实例（或者是在 AndroidManifest.xml 文件中指定的 launcher activity）。 MainActivity 实例的创建是 Android 应用 lifecycle 的一部分。因此我们可以直接使用 Frida 来获取 MainActivity 已有的实例，然后调用 flag() 方法来获取我们想要的 flag。

在 Frida 中，对一个已有实例调用方法是很容易实现的。为此我们将使用两个 API：

Java.performNow ：用于在 Java runtime 上下文中执行代码的函数。

Java.choose ：在运行时枚举指定 Java 类（作为第一个参数传入）的所有实例。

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

| function hook_5 () { // 使用 Java.choose 在运行时查找 MainActivity 的已有实例 Java . choose ( 'com.ad2001.frida0x5.MainActivity' , { // 每找到一个实例就会触发一次 onMatch onMatch : function ( instance ) { console . log ( "Instance found" ); // 打印找到实例的提示 instance . flag ( 1337 ); // 用找到的实例直接调用 flag() 方法，传入参数 1337 }, // 枚举完成后触发，这里不需要做任何处理，留空即可 onComplete : function () { } }); } function main () { // 使用 Java.performNow 在 Java runtime 上下文中立即执行代码 // 与 Java.perform 的区别是：performNow 不需要等待 JS runtime 准备好 Java . performNow ( function () { hook_5 (); }); } // 确保脚本注入完成后再执行 main，避免时序问题 setImmediate ( main ); |

```
function
 
hook_5
()
 
{

 
// 使用 Java.choose 在运行时查找 MainActivity 的已有实例

 
Java
.
choose
(
'com.ad2001.frida0x5.MainActivity'
,
 
{

 

 
// 每找到一个实例就会触发一次 onMatch

 
onMatch
:
 
function
 
(
instance
)
 
{

 
console
.
log
(
"Instance found"
);
 
// 打印找到实例的提示

 
instance
.
flag
(
1337
);
 
// 用找到的实例直接调用 flag() 方法，传入参数 1337

 
},

 

 
// 枚举完成后触发，这里不需要做任何处理，留空即可

 
onComplete
:
 
function
 
()
 
{
 
}

 
});

}

function
 
main
()
 
{

 
// 使用 Java.performNow 在 Java runtime 上下文中立即执行代码

 
// 与 Java.perform 的区别是：performNow 不需要等待 JS runtime 准备好

 
Java
.
performNow
(
function
 
()
 
{

 
hook_5
();

 
});

}

// 确保脚本注入完成后再执行 main，避免时序问题

setImmediate
(
main
);
```

hook 方法 （等别人来调用）→ 用 Java.perform

主动调用实例方法 （我去找实例来执行）→ 用 Java.performNow

和之前一样，需要主动调用 MainActivity 中的 get_flag 方法

但是这里还需要传入一个Checker，并给里面的两个参数还需要等于指定值

因此我们使用 Java.choose 找到 MainActivity 的实例，并新建一个 Checker 实例并赋值

最后调用 MainActivity.get_flag 传入 Checker 实例即可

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

| function hook_6 () { Java . choose ( "com.ad2001.frida0x6.MainActivity" , { onMatch : function ( instance ) { var Checker = Java . use ( "com.ad2001.frida0x6.Checker" ); var Checker_obj = Checker . $new (); Checker_obj . num1 . value = 1234 ; Checker_obj . num2 . value = 4321 ; instance . get_flag ( Checker_obj ); }, onComplete : function () { } }); } function main () { Java . performNow ( function () { hook_6 (); }); } setImmediate ( main ); |

```
function
 
hook_6
()
 
{

 
Java
.
choose
(
"com.ad2001.frida0x6.MainActivity"
,
 
{

 
onMatch
:
function
(
instance
)
 
{

 
var
 
Checker
 
=
 
Java
.
use
(
"com.ad2001.frida0x6.Checker"
);

 
var
 
Checker_obj
 
=
 
Checker
.
$new
();

 
Checker_obj
.
num1
.
value
 
=
 
1234
;

 
Checker_obj
.
num2
.
value
 
=
 
4321
;

 
instance
.
get_flag
(
Checker_obj
);

 
},

 
onComplete
:
function
()
 
{

 
}

 
});

}

function
 
main
()
 
{

 
Java
.
performNow
(
function
 
()
 
{

 
hook_6
();

 
});

}

setImmediate
(
main
);
```

Checker类自己写好了构造器，直接传入参数新建实例即可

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

| function hook_7 () { Java . choose ( "com.ad2001.frida0x7.MainActivity" , { onMatch : function ( instance ) { var Checker = Java . use ( "com.ad2001.frida0x7.Checker" ); var Checker_obj = Checker . $new ( 513 , 513 ); instance . flag ( Checker_obj ); }, onComplete : function () { } }); } |

```
function
 
hook_7
()
 
{

 
Java
.
choose
(
"com.ad2001.frida0x7.MainActivity"
,
 
{

 
onMatch
:
function
(
instance
)
 
{

 
var
 
Checker
 
=
 
Java
.
use
(
"com.ad2001.frida0x7.Checker"
);

 
var
 
Checker_obj
 
=
 
Checker
.
$new
(
513
,
513
);

 
instance
.
flag
(
Checker_obj
);

 
},

 
onComplete
:
function
()
 
{

 
}

 
});

}
```

本题涉及到了 Hook 原生类中的函数

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 |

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
```

| package com.ad2001.frida0x8 ; import android.os.Bundle ; import android.view.View ; import android.widget.Button ; import android.widget.EditText ; import android.widget.Toast ; import androidx.appcompat.app.AppCompatActivity ; import com.ad2001.frida0x8.databinding.ActivityMainBinding ; /* loaded from: classes4.dex */ public class MainActivity extends AppCompatActivity { private ActivityMainBinding binding ; Button btn ; EditText edt ; public native int cmpstr ( String str ); static { System . loadLibrary ( "frida0x8" ); } @Override // androidx.fragment.app.FragmentActivity, androidx.activity.ComponentActivity, androidx.core.app.ComponentActivity, android.app.Activity protected void onCreate ( Bundle savedInstanceState ) { super . onCreate ( savedInstanceState ); ActivityMainBinding inflate = ActivityMainBinding . inflate ( getLayoutInflater ()); this . binding = inflate ; setContentView ( inflate . getRoot ()); this . edt = ( EditText ) findViewById ( R . id . editTextText ); Button button = ( Button ) findViewById ( R . id . button ); this . btn = button ; button . setOnClickListener ( new View . OnClickListener () { // from class: com.ad2001.frida0x8.MainActivity.1 @Override // android.view.View.OnClickListener public void onClick ( View v ) { String ip = MainActivity . this . edt . getText (). toString (); int res = MainActivity . this . cmpstr ( ip ); if ( res == 1 ) { Toast . makeText ( MainActivity . this , "YEY YOU GOT THE FLAG " + ip , 1 ). show (); } else { Toast . makeText ( MainActivity . this , "TRY AGAIN" , 1 ). show (); } } }); } } |

```
package
 
com.ad2001.frida0x8
;

import
 
android.os.Bundle
;

import
 
android.view.View
;

import
 
android.widget.Button
;

import
 
android.widget.EditText
;

import
 
android.widget.Toast
;

import
 
androidx.appcompat.app.AppCompatActivity
;

import
 
com.ad2001.frida0x8.databinding.ActivityMainBinding
;

/* loaded from: classes4.dex */

public
 
class
 
MainActivity
 
extends
 
AppCompatActivity
 
{

 
private
 
ActivityMainBinding
 
binding
;

 
Button
 
btn
;

 
EditText
 
edt
;

 
public
 
native
 
int
 
cmpstr
(
String
 
str
);

 
static
 
{

 
System
.
loadLibrary
(
"frida0x8"
);

 
}

 
@Override
 
// androidx.fragment.app.FragmentActivity, androidx.activity.ComponentActivity, androidx.core.app.ComponentActivity, android.app.Activity

 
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
);

 
ActivityMainBinding
 
inflate
 
=
 
ActivityMainBinding
.
inflate
(
getLayoutInflater
());

 
this
.
binding
 
=
 
inflate
;

 
setContentView
(
inflate
.
getRoot
());

 
this
.
edt
 
=
 
(
EditText
)
 
findViewById
(
R
.
id
.
editTextText
);

 
Button
 
button
 
=
 
(
Button
)
 
findViewById
(
R
.
id
.
button
);

 
this
.
btn
 
=
 
button
;

 
button
.
setOnClickListener
(
new
 
View
.
OnClickListener
()
 
{
 
// from class: com.ad2001.frida0x8.MainActivity.1

 
@Override
 
// android.view.View.OnClickListener

 
public
 
void
 
onClick
(
View
 
v
)
 
{

 
String
 
ip
 
=
 
MainActivity
.
this
.
edt
.
getText
().
toString
();

 
int
 
res
 
=
 
MainActivity
.
this
.
cmpstr
(
ip
);

 
if
 
(
res
 
==
 
1
)
 
{

 
Toast
.
makeText
(
MainActivity
.
this
,
 
"YEY YOU GOT THE FLAG "
 
+
 
ip
,
 
1
).
show
();

 
}
 
else
 
{

 
Toast
.
makeText
(
MainActivity
.
this
,
 
"TRY AGAIN"
,
 
1
).
show
();

 
}

 
}

 
});

 
}

}
```

加密函数 cmpstr() 在so里，解压apk后，拿IDA打开so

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

| bool __fastcall Java_com_ad2001_frida0x8_MainActivity_cmpstr ( __int64 a1 , __int64 a2 , __int64 a3 ) { int v4 ; // [xsp+20h] [xbp-C0h] int i ; // [xsp+24h] [xbp-BCh] char * s1 ; // [xsp+30h] [xbp-B0h] char s2 [ 100 ]; // [xsp+74h] [xbp-6Ch] BYREF __int64 v10 ; // [xsp+D8h] [xbp-8h] v10 = * ( _QWORD * )( _ReadStatusReg ( TPIDR_EL0 ) + 40 ); s1 = ( char * ) _JNIEnv :: GetStringUTFChars (); for ( i = 0 ; i < __strlen_chk ( "GSJEB|OBUJWF`MBOE~" , 0xFFFFFFFFFFFFFFFFLL ); ++ i ) s2 [ i ] = aGsjebObujwfMbo [ i ] - 1 ; s2 [ __strlen_chk ( "GSJEB|OBUJWF`MBOE~" , 0xFFFFFFFFFFFFFFFFLL )] = 0 ; v4 = strcmp ( s1 , s2 ); __android_log_print ( 3 , "input " , "%s" , s1 ); __android_log_print ( 3 , "Password" , "%s" , s2 ); _JNIEnv :: ReleaseStringUTFChars ( a1 , a3 , ( __int64 ) s1 ); _ReadStatusReg ( TPIDR_EL0 ); return v4 == 0 ; } |

```
bool
 
__fastcall
 
Java_com_ad2001_frida0x8_MainActivity_cmpstr
(
__int64
 
a1
,
 
__int64
 
a2
,
 
__int64
 
a3
)

{

 
int
 
v4
;
 
// [xsp+20h] [xbp-C0h]

 
int
 
i
;
 
// [xsp+24h] [xbp-BCh]

 
char
 
*
s1
;
 
// [xsp+30h] [xbp-B0h]

 
char
 
s2
[
100
];
 
// [xsp+74h] [xbp-6Ch] BYREF

 
__int64
 
v10
;
 
// [xsp+D8h] [xbp-8h]

 
v10
 
=
 
*
(
_QWORD
 
*
)(
_ReadStatusReg
(
TPIDR_EL0
)
 
+
 
40
);

 
s1
 
=
 
(
char
 
*
)
_JNIEnv
::
GetStringUTFChars
();

 
for
 
(
 
i
 
=
 
0
;
 
i
 
<
 
__strlen_chk
(
"GSJEB|OBUJWF`MBOE~"
,
 
0xFFFFFFFFFFFFFFFFLL
);
 
++
i
 
)

 
s2
[
i
]
 
=
 
aGsjebObujwfMbo
[
i
]
 
-
 
1
;

 
s2
[
__strlen_chk
(
"GSJEB|OBUJWF`MBOE~"
,
 
0xFFFFFFFFFFFFFFFFLL
)]
 
=
 
0
;

 
v4
 
=
 
strcmp
(
s1
,
 
s2
);

 
__android_log_print
(
3
,
 
"input "
,
 
"%s"
,
 
s1
);

 
__android_log_print
(
3
,
 
"Password"
,
 
"%s"
,
 
s2
);

 
_JNIEnv
::
ReleaseStringUTFChars
(
a1
,
 
a3
,
 
(
__int64
)
s1
);

 
_ReadStatusReg
(
TPIDR_EL0
);

 
return
 
v4
 
==
 
0
;

}
```

发现这里把Password也在日志信息里打印了，因此我们可以直接logcat获取

| 1 2 |

```
1

2
```

| # 用以下命令打印目标应用的日志 adb logcat --pid = $( adb shell pidof -s com.ad2001.frida0x8 ) |

```
# 用以下命令打印目标应用的日志

adb logcat --pid
=
$(
adb shell pidof -s com.ad2001.frida0x8
)
```

除此之外，我们还发现里面调用了strcmp函数，其中第二个参数就是Password

因此我们也可以Hook这个strcmp函数

FRIDA_VERSION < 17：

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

| function hook_8 () { var strcmp_adr = Module . findExportByName ( "libc.so" , "strcmp" ); Interceptor . attach ( strcmp_adr , { onEnter : function ( args ) { var arg0 = Memory . readUtf8String ( args [ 0 ]); // first argument var flag = Memory . readUtf8String ( args [ 1 ]); // second argument if ( arg0 . includes ( "123" )) { console . log ( "Hookin the strcmp function" ); console . log ( "Input " + arg0 ); console . log ( "The flag is " + flag ); } }, onLeave : function ( retval ) { // Modify or log return value if needed } }); } function main () { Java . performNow ( function () { hook_8 (); }); } setImmediate ( main ); // Input 123 // The flag is FRIDA{NATIVE_LAND} |

```
function
 
hook_8
()
 
{

 
var
 
strcmp_adr
 
=
 
Module
.
findExportByName
(
"libc.so"
,
 
"strcmp"
);

 
Interceptor
.
attach
(
strcmp_adr
,
 
{

 
onEnter
:
 
function
 
(
args
)
 
{

 
var
 
arg0
 
=
 
Memory
.
readUtf8String
(
args
[
0
]);
 
// first argument

 
var
 
flag
 
=
 
Memory
.
readUtf8String
(
args
[
1
]);
 
// second argument

 
if
 
(
arg0
.
includes
(
"123"
))
 
{

 
console
.
log
(
"Hookin the strcmp function"
);

 
console
.
log
(
"Input "
 
+
 
arg0
);

 
console
.
log
(
"The flag is "
+
 
flag
);

 
}

 
},

 
onLeave
:
 
function
 
(
retval
)
 
{

 
// Modify or log return value if needed

 
}

 
});

}

function
 
main
()
 
{

 
Java
.
performNow
(
function
 
()
 
{

 
hook_8
();

 
});

}

setImmediate
(
main
);

// Input 123

// The flag is FRIDA{NATIVE_LAND}
```

FRIDA_VERSION >= 17:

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

| Process . attachModuleObserver ({ onAdded : function ( module ) { if ( module . name === "libfrida0x8.so" ) { var strcmp_adr = module . getExportByName ( "strcmp" ); Interceptor . attach ( strcmp_adr , { onEnter : function ( args ) { if ( args [ 0 ]. isNull () || args [ 1 ]. isNull ()) return ; var str1 = args [ 0 ]. readCString (); var str2 = args [ 1 ]. readCString (); if ( str1 === "Hello" ) { console . log ( " Our Input: " + str1 + " Secret: " + str2 ); } } }); } }, onRemoved : function ( module ) {} }); |

```
Process
.
attachModuleObserver
({

 
onAdded
:
 
function
 
(
module
)
 
{

 
if
 
(
module
.
name
 
===
 
"libfrida0x8.so"
)
 
{

 
var
 
strcmp_adr
 
=
 
module
.
getExportByName
(
"strcmp"
);

 
Interceptor
.
attach
(
strcmp_adr
,
 
{

 
onEnter
:
 
function
 
(
args
)
 
{

 
if
 
(
args
[
0
].
isNull
()
 
||
 
args
[
1
].
isNull
())
 
return
;

 
var
 
str1
 
=
 
args
[
0
].
readCString
();

 
var
 
str2
 
=
 
args
[
1
].
readCString
();

 
if
 
(
str1
 
===
 
"Hello"
)
 
{

 
console
.
log
(
" Our Input: "
 
+
 
str1
 
+
 
" Secret: "
 
+
 
str2
);

 
}

 
}

 
});

 
}

 
},

 
onRemoved
:
 
function
 
(
module
)
 
{}

});
```

Hook原生函数 check_flag() ，然后把返回值修改为1337即可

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

| function hook_9 () { var check_addr = Module . enumerateExports ( "liba0x9.so" )[ 0 ][ "address" ]; console . log ( check_addr ); Interceptor . attach ( check_addr ,{ onEnter : function ( args ){ console . log ( "check_func called" ); }, onLeave : function ( retval ){ retval . replace ( 1337 ); } }) } function main () { Java . performNow ( function () { hook_9 (); }); } setImmediate ( main ); |

```
function
 
hook_9
()
 
{

 
var
 
check_addr
 
=
 
Module
.
enumerateExports
(
"liba0x9.so"
)[
0
][
"address"
];

 
console
.
log
(
check_addr
);

 
Interceptor
.
attach
(
check_addr
,{

 
onEnter
:
 
function
(
args
){

 
console
.
log
(
"check_func called"
);

 
},

 
onLeave
:
 
function
(
retval
){

 
retval
.
replace
(
1337
);

 
}

 
})

}

function
 
main
()
 
{

 
Java
.
performNow
(
function
 
()
 
{

 
hook_9
();

 
});

}

setImmediate
(
main
);
```

主动调用原生函数 get_flag() ，并且传入两个和为3的参数即可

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

| __int64 __fastcall get_flag ( __int64 result , int a2 ) { int i ; // [xsp+Ch] [xbp-44h] char v3 [ 20 ]; // [xsp+34h] [xbp-1Ch] BYREF __int64 v4 ; // [xsp+48h] [xbp-8h] v4 = * ( _QWORD * )( _ReadStatusReg ( TPIDR_EL0 ) + 40 ); if ( ( _DWORD ) result + a2 == 3 ) { for ( i = 0 ; i < __strlen_chk ( "FPE>9q8A>BK-)20A-#Y" , 0xFFFFFFFFFFFFFFFF LL ); ++ i ) v3 [ i ] = aFpe9q8aBk20aY [ i ] + 2 * i ; v3 [ 19 ] = 0 ; result = __android_log_print ( 3 , "FLAG" , "Decrypted Flag: %s" , v3 ); } _ReadStatusReg ( TPIDR_EL0 ); return result ; } |

```
__int64
 
__fastcall
 
get_flag
(
__int64
 
result
,
 
int
 
a2
)

{

 
int
 
i
;
 
// [xsp+Ch] [xbp-44h]

 
char
 
v3
[
20
];
 
// [xsp+34h] [xbp-1Ch] BYREF

 
__int64
 
v4
;
 
// [xsp+48h] [xbp-8h]

 
v4
 
=
 
*
(
_QWORD
 
*
)(
_ReadStatusReg
(
TPIDR_EL0
)
 
+
 
40
);

 
if
 
(
 
(
_DWORD
)
result
 
+
 
a2
 
==
 
3
 
)

 
{

 
for
 
(
 
i
 
=
 
0
;
 
i
 
<
 
__strlen_chk
(
"FPE>9q8A>BK-)20A-#Y"
,
 
0xFFFFFFFFFFFFFFFF
LL
);
 
++
i
 
)

 
v3
[
i
]
 
=
 
aFpe9q8aBk20aY
[
i
]
 
+
 
2
 
*
 
i
;

 
v3
[
19
]
 
=
 
0
;

 
result
 
=
 
__android_log_print
(
3
,
 
"FLAG"
,
 
"Decrypted Flag: %s"
,
 
v3
);

 
}

 
_ReadStatusReg
(
TPIDR_EL0
);

 
return
 
result
;

}
```

先在 adb 中开启 logcat 监听

| 1 2 |

```
1

2
```

| pidof -s com.ad2001.frida0xa logcat --pid = 19660 |

```
pidof -s com.ad2001.frida0xa

logcat --pid
=
19660
```

frida -U -f com.ad2001.frida0xa 后终端输入如下内容

| 1 2 3 |

```
1

2

3
```

| var funcAddr = Module . findBaseAddress ( "libfrida0xa.so" ). add ( 0x1DD60 ); var get_flag = new NativeFunction ( funcAddr , 'void' , [ 'long' , 'int' ]); get_flag ( 2 , 1 ); |

```
var
 
funcAddr
 
=
 
Module
.
findBaseAddress
(
"libfrida0xa.so"
).
add
(
0x1DD60
);

var
 
get_flag
 
=
 
new
 
NativeFunction
(
funcAddr
 
,
 
'void'
,
 
[
'long'
,
 
'int'
]);

get_flag
(
2
,
 
1
);
```

或者 frida -U -f com.ad2001.frida0xa -l 1.js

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

| function hook_A () { var funcAddr = Module . findBaseAddress ( "libfrida0xa.so" ). add ( 0x1DD60 ); var get_flag = new NativeFunction ( funcAddr , 'void' , [ 'long' , 'int' ]); get_flag ( 2 , 1 ); } function main () { Java . performNow ( function () { hook_A (); }); } setImmediate ( main ); |

```
function
 
hook_A
()
 
{

 
var
 
funcAddr
 
=
 
Module
.
findBaseAddress
(
"libfrida0xa.so"
).
add
(
0x1DD60
);

 
var
 
get_flag
 
=
 
new
 
NativeFunction
(
funcAddr
 
,
 
'void'
,
 
[
'long'
,
 
'int'
]);

 
get_flag
(
2
,
 
1
);

}

function
 
main
()
 
{

 
Java
.
performNow
(
function
 
()
 
{

 
hook_A
();

 
});

}

setImmediate
(
main
);
```

然后在 logcat 中即可得到 flag

参考链接： https://github.com/DERE-ad2001/Frida-Labs/blob/main/Frida%200x8/Solution/Solution.md

和之前一样，关键逻辑在so文件里，因此我们用IDA反编译so文件

发现F5反编译后得到的 get_flag() 函数是空的，但是汇编中有如下内容：

注意我这里反汇编的是arm架构下的so

注意我这里反汇编的是arm架构下的so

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

| . text : 0000000000015220 ; __unwind { . text : 0000000000015220 SUB SP , SP , # 0x60 . text : 0000000000015224 STP X29 , X30 , [ SP , # 0x50 + var_s0 ] . text : 000000000001522 8 ADD X29 , SP , # 0x50 . text : 000000000001522 C STUR X0 , [ X29 , # var_18 ] . text : 0000000000015230 STUR X1 , [ X29 , # var_20 ] . text : 0000000000015234 MOV W8 , # 0xDEADBEEF . text : 000000000001523 C STUR W8 , [ X29 , # var_24 ] . text : 0000000000015240 LDUR W8 , [ X29 , # var_24 ] . text : 0000000000015244 SUBS W8 , W8 , # 0x539 . text : 000000000001524 8 B . NE loc_1532C . text : 000000000001524 C B loc_15250 |

```
.
text
:
0000000000015220
 
;
 
__unwind
 
{

.
text
:
0000000000015220
 
SUB
 
SP
,
 
SP
,
 
#
0x60

.
text
:
0000000000015224
 
STP
 
X29
,
 
X30
,
 
[
SP
,
#
0x50
+
var_s0
]

.
text
:
000000000001522
8
 
ADD
 
X29
,
 
SP
,
 
#
0x50

.
text
:
000000000001522
C
 
STUR
 
X0
,
 
[
X29
,
#
var_18
]

.
text
:
0000000000015230
 
STUR
 
X1
,
 
[
X29
,
#
var_20
]

.
text
:
0000000000015234
 
MOV
 
W8
,
 
#
0xDEADBEEF

.
text
:
000000000001523
C
 
STUR
 
W8
,
 
[
X29
,
#
var_24
]

.
text
:
0000000000015240
 
LDUR
 
W8
,
 
[
X29
,
#
var_24
]

.
text
:
0000000000015244
 
SUBS
 
W8
,
 
W8
,
 
#
0x539

.
text
:
000000000001524
8
 
B
.
NE
 
loc_1532C

.
text
:
000000000001524
C
 
B
 
loc_15250
```

如果是x86架构下的so，得到的是如下内容

如果是x86架构下的so，得到的是如下内容

| 1 2 3 4 5 6 7 8 9 |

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
```

| . text : 00000000000170 B0 ; __unwind { . text : 00000000000170 B0 000 55 push rbp . text : 00000000000170 B1 00 8 48 89 E5 mov rbp , rsp . text : 00000000000170 B4 00 8 48 83 EC 50 sub rsp , 50 h . text : 00000000000170 B8 05 8 48 89 7 D E8 mov [ rbp + var_18 ], rdi . text : 00000000000170 BC 05 8 48 89 75 E0 mov [ rbp + var_20 ], rsi . text : 00000000000170 C0 05 8 C7 45 DC EF BE AD DE mov [ rbp + var_24 ], 0 DEADBEEFh . text : 00000000000170 C7 05 8 81 7 D DC 39 05 00 00 cmp [ rbp + var_24 ], 539 h . text : 00000000000170 CE 05 8 0F 85 D2 00 00 00 jnz loc_171A6 |

```
.
text
:
00000000000170
B0
 
;
 
__unwind
 
{

.
text
:
00000000000170
B0
 
000
 
55
 
push
 
rbp

.
text
:
00000000000170
B1
 
00
8
 
48
 
89
 
E5
 
mov
 
rbp
,
 
rsp

.
text
:
00000000000170
B4
 
00
8
 
48
 
83
 
EC
 
50
 
sub
 
rsp
,
 
50
h

.
text
:
00000000000170
B8
 
05
8
 
48
 
89
 
7
D
 
E8
 
mov
 
[
rbp
+
var_18
],
 
rdi

.
text
:
00000000000170
BC
 
05
8
 
48
 
89
 
75
 
E0
 
mov
 
[
rbp
+
var_20
],
 
rsi

.
text
:
00000000000170
C0
 
05
8
 
C7
 
45
 
DC
 
EF
 
BE
 
AD
 
DE
 
mov
 
[
rbp
+
var_24
],
 
0
DEADBEEFh

.
text
:
00000000000170
C7
 
05
8
 
81
 
7
D
 
DC
 
39
 
05
 
00
 
00
 
cmp
 
[
rbp
+
var_24
],
 
539
h

.
text
:
00000000000170
CE
 
05
8
 
0F
 
85
 
D2
 
00
 
00
 
00
 
jnz
 
loc_171A6
```

两个汇编大致的意思都一样，就是给一个值复制 0xdeadbeef ，然后与 0x539 比较，如果相等就跳转

但是这里很明显不会相等，因此永远不会跳转，所以反编译后出来的函数是空的

但是我们可以在 ghidra 中关闭这项优化让它显示这段反编译代码： Edit -> Tools Option -> Analysis -> Eliminate unreachable code

关闭以后就可以得到如下反编译后的代码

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

| void Java_com_ad2001_frida0xb_MainActivity_getFlag ( void ) { uint uVar1 ; void * pvVar2 ; uint local_18 ; if ( false ) { uVar1 = __strlen_chk ( "j~ehmWbmxezisdmogi~Q" , 0xffffffff ); pvVar2 = operator . new []( uVar1 + 1 ); for ( local_18 = 0 ; local_18 < uVar1 ; local_18 = local_18 + 1 ) { * ( byte * )(( int ) pvVar2 + local_18 ) = "j~ehmWbmxezisdmogi~Q" [ local_18 ] ^ 0x2c ; } * ( undefined1 * )(( int ) pvVar2 + local_18 ) = 0 ; __android_log_print ( 3 , "FLAG :" , & DAT_0001687e , pvVar2 ); if ( pvVar2 != ( void * ) 0x0 ) { operator . delete []( pvVar2 ); } } return ; } |

```
void
 
Java_com_ad2001_frida0xb_MainActivity_getFlag
(
void
)

{

 
uint
 
uVar1
;

 
void
 
*
pvVar2
;

 
uint
 
local_18
;

 

 
if
 
(
false
)
 
{

 
uVar1
 
=
 
__strlen_chk
(
"j~ehmWbmxezisdmogi~Q"
,
0xffffffff
);

 
pvVar2
 
=
 
operator
.
new
[](
uVar1
 
+
 
1
);

 
for
 
(
local_18
 
=
 
0
;
 
local_18
 
<
 
uVar1
;
 
local_18
 
=
 
local_18
 
+
 
1
)
 
{

 
*
(
byte
 
*
)((
int
)
pvVar2
 
+
 
local_18
)
 
=
 
"j~ehmWbmxezisdmogi~Q"
[
local_18
]
 
^
 
0x2c
;

 
}

 
*
(
undefined1
 
*
)((
int
)
pvVar2
 
+
 
local_18
)
 
=
 
0
;

 
__android_log_print
(
3
,
"FLAG :"
,
&
DAT_0001687e
,
pvVar2
);

 
if
 
(
pvVar2
 
!=
 
(
void
 
*
)
0x0
)
 
{

 
operator
.
delete
[](
pvVar2
);

 
}

 
}

 
return
;

}
```

这里我们就可以使用 X86Writer 或 Arm64Writer 去修改 jnz -> nop 或 B.NE -> B

具体的使用方法可以参考官方文档：

https://frida.re/docs/javascript-api/#x86writer

https://frida.re/docs/javascript-api/#arm64writer

但是当前目标写入的位置在 .text 段，但是这个段默认是没有写的权限的，因此我们直接修改会导致程序崩溃

这里就可以使用 Memory.protect() 去修改这一段内存区域的保护属性

这部分的内容详见上面的参考链接

x86架构下的hook脚本：

我们可以用ghidra中的 0x20e2a 地址减去基址 0x00010000 来得到偏移。 然后再把这个偏移加回模块基址，就能得到jnz指令的真实地址。

我们可以用ghidra中的 0x20e2a 地址减去基址 0x00010000 来得到偏移。

然后再把这个偏移加回模块基址，就能得到jnz指令的真实地址。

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

| var jnz = Module . getBaseAddress ( "libfrida0xb.so" ). add ( 0x20e2a - 0x00010000 ); Memory . protect ( jnz , 0x1000 , "rwx" ); var writer = new X86Writer ( jnz ); try { // 当使用新指令覆盖旧指令时，必须保证新指令的长度足以覆盖旧指令的长度 // 因为原jnz指令的长度为6，所以这里要 PutNop() 六次 writer . putNop () writer . putNop () writer . putNop () writer . putNop () writer . putNop () writer . putNop () writer . flush (); // 将修改刷新到内存 } finally { writer . dispose (); // 释放 X86Writer 占用的资源 } |

```
var
 
jnz
 
=
 
Module
.
getBaseAddress
(
"libfrida0xb.so"
).
add
(
0x20e2a
 
-
 
0x00010000
);

Memory
.
protect
(
jnz
,
 
0x1000
,
 
"rwx"
);

var
 
writer
 
=
 
new
 
X86Writer
(
jnz
);

try
 
{

 
// 当使用新指令覆盖旧指令时，必须保证新指令的长度足以覆盖旧指令的长度

 
// 因为原jnz指令的长度为6，所以这里要 PutNop() 六次

 
writer
.
putNop
()

 
writer
.
putNop
()

 
writer
.
putNop
()

 
writer
.
putNop
()

 
writer
.
putNop
()

 
writer
.
putNop
()

 
writer
.
flush
();
 
// 将修改刷新到内存

}
 
finally
 
{

 
writer
.
dispose
();
 
// 释放 X86Writer 占用的资源

}
```

ARM架构下的hook脚本：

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

| function hook_B () { var addr = Module . findBaseAddress ( "libfrida0xb.so" ). add ( 0x15248 ); Memory . protect ( addr , 0x1000 , "rwx" ); var writer = new Arm64Writer ( addr ); var target = Module . findBaseAddress ( "libfrida0xb.so" ). add ( 0x1524c ); try { writer . putBImm ( target ); // 在 b.ne 的位置写入 <b target> 指令 writer . flush (); } finally { writer . dispose (); } } function main () { Java . performNow ( function () { hook_B (); }); } setImmediate ( main ); |

```
function
 
hook_B
()
 
{

 
var
 
addr
 
=
 
Module
.
findBaseAddress
(
"libfrida0xb.so"
).
add
(
0x15248
);

 
Memory
.
protect
(
addr
,
 
0x1000
,
 
"rwx"
);

 
var
 
writer
 
=
 
new
 
Arm64Writer
(
addr
);

 
var
 
target
 
=
 
Module
.
findBaseAddress
(
"libfrida0xb.so"
).
add
(
0x1524c
);

 
try
 
{

 
writer
.
putBImm
(
target
);
 
// 在 b.ne 的位置写入 <b target> 指令

 
writer
.
flush
();

 
}
 
finally
 
{

 
writer
.
dispose
();

 
}

}

function
 
main
()
 
{

 
Java
.
performNow
(
function
 
()
 
{

 
hook_B
();

 
});

}

setImmediate
(
main
);
```

FRIDA_VERSION >= 17:

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 |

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
```

| Process . attachModuleObserver ({ onAdded : function ( module ) { if ( module . name === "libfrida0xb.so" ) { console . log ( `Found libfrida0xb.so at: ${ module . base } ` ); const targetAddress = module . base . add ( 0x15248 ); Memory . patchCode ( targetAddress , 4 , ( code ) => { const cw = new Arm64Writer ( code , { pc : targetAddress }); cw . putNop (); cw . flush (); console . log ( `Instruction at ${ targetAddress } successfully patched with NOP!` ); }); } }, onRemoved : function ( module ) {} }); |

```
Process
.
attachModuleObserver
({

 
onAdded
:
 
function
(
module
)
 
{

 
if
 
(
module
.
name
 
===
 
"libfrida0xb.so"
)
 
{

 
console
.
log
(
`Found libfrida0xb.so at: 
${
module
.
base
}
`
);

 
const
 
targetAddress
 
=
 
module
.
base
.
add
(
0x15248
);

 
Memory
.
patchCode
(
targetAddress
,
 
4
,
 
(
code
)
 
=>
 
{

 
const
 
cw
 
=
 
new
 
Arm64Writer
(
code
,
 
{
 
pc
:
 
targetAddress
 
});

 
cw
.
putNop
();

 
cw
.
flush
();

 
console
.
log
(
`Instruction at 
${
targetAddress
}
 successfully patched with NOP!`
);

 
});

 
}

 
},

 
onRemoved
:
 
function
(
module
)
 
{}

});
```

最后用logcat监听日志，然后运行frida脚本即可得到flag

| 1 |

```
1
```

| logcat | grep "FLAG" |

```
logcat 
|
 grep 
"FLAG"
```

#### 看雪上的三道例题

参考链接：https://bbs.kanxue.com/thread-260550.htm

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 |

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
```

| function main (){ Java . perform ( function (){ // 获取目标类的包装对象（可用于 Hook 方法、调用静态方法、访问静态字段） var VVVVV = Java . use ( "com.kanxue.pediy1.VVVVV" ); // 替换 VVVV 方法的实现（观察型 Hook，不影响原有逻辑） VVVVV . VVVV . implementation = function ( x , y ){ var res = this . VVVV ( x , y ); // 调用原始方法 console . log ( "x,y,res" , x , y , res ); return res ; // 必须 return，否则调用方收到 undefined } }) } // 脚本加载完成后立即异步执行 main，比直接调用更安全 setImmediate ( main ) |

```
function
 
main
(){

 
Java
.
perform
(
function
(){

 
// 获取目标类的包装对象（可用于 Hook 方法、调用静态方法、访问静态字段）

 
var
 
VVVVV
 
=
 
Java
.
use
(
"com.kanxue.pediy1.VVVVV"
);

 
// 替换 VVVV 方法的实现（观察型 Hook，不影响原有逻辑）

 
VVVVV
.
VVVV
.
implementation
 
=
 
function
(
x
,
 
y
){

 
var
 
res
 
=
 
this
.
VVVV
(
x
,
 
y
);
 
// 调用原始方法

 
console
.
log
(
"x,y,res"
,
 
x
,
 
y
,
 
res
);

 
return
 
res
;
 
// 必须 return，否则调用方收到 undefined

 
}

 
})

}

// 脚本加载完成后立即异步执行 main，比直接调用更安全

setImmediate
(
main
)
```

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 |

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
```

| function hook_1 () { var VVVVV = Java . use ( "com.kanxue.pediy1.VVVVV" ); Java . openClassFile ( "/data/local/tmp/r0gson.dex" ). load (); const gosn = Java . use ( "com.r0ysue.gson.Gson" ); VVVVV . eeeee . implementation = function ( x ) { var res = this . eeeee ( x ); // console.log("x,res", x, res); console . log ( "x,res" , x , gosn . $new (). toJson ( res )); return res ; } } function hook_2 () { var VVVVV = Java . use ( "com.kanxue.pediy1.VVVVV" ); var ByteString = Java . use ( "com.android.okhttp.okio.ByteString" ); var pSign = Java . use ( "java.lang.String" ). $new ( "6f452303f18605510aac694b0f5736beebf110bf" ). getBytes (); console . log ( "pSign" , pSign ); // console.log("pSign_hex", ByteString.of(pSign).hex()); for ( var i = 9999 ; i < 100000 ; i ++ ) { var v = Java . use ( "java.lang.String" ). $new ( String ( i )); var vSign = VVVVV . eeeee ( v ); console . log ( "[+] " , i , ":" , vSign ); // byte[] 是 Java 引用类型，== 比较的是内存地址而非内容，需转成字符串基本类型后才能用 == 正确比较值。 if ( ByteString . of ( vSign ). hex () == ByteString . of ( pSign ). hex ()) { console . log ( "[+] find it! " , i ); break ; } } } function hook_3 () { var VVVVV = Java . use ( "com.kanxue.pediy1.VVVVV" ); Java . openClassFile ( "/data/local/tmp/r0gson.dex" ). load (); const gosn = Java . use ( "com.r0ysue.gson.Gson" ); VVVVV . eeeee . implementation = function ( x ) { var res = this . eeeee ( x ); console . log ( "[+] 输入的内容: x,res" , x , gosn . $new (). toJson ( res )); // 创建一个 Java byte[] 数组, 'byte' 用来指定元素类型 var value = Java . array ( 'byte' , [ 54 , 102 , 52 , 53 , 50 , 51 , 48 , 51 , 102 , 49 , 56 , 54 , 48 , 53 , 53 , 49 , 48 , 97 , 97 , 99 , 54 , 57 , 52 , 98 , 48 , 102 , 53 , 55 , 51 , 54 , 98 , 101 , 101 , 98 , 102 , 49 , 49 , 48 , 98 , 102 ]) console . log ( "[+] 修改后的内容: v" , gosn . $new (). toJson ( value )); return value ; } } function main () { Java . perform ( function () { hook_3 (); }); } setImmediate ( main ); |

```
function
 
hook_1
()
 
{

 
var
 
VVVVV
 
=
 
Java
.
use
(
"com.kanxue.pediy1.VVVVV"
);

 
Java
.
openClassFile
(
"/data/local/tmp/r0gson.dex"
).
load
();

 
const
 
gosn
 
=
 
Java
.
use
(
"com.r0ysue.gson.Gson"
);

 
VVVVV
.
eeeee
.
implementation
 
=
 
function
 
(
x
)
 
{

 
var
 
res
 
=
 
this
.
eeeee
(
x
);

 
// console.log("x,res", x, res);

 
console
.
log
(
"x,res"
,
 
x
,
 
gosn
.
$new
().
toJson
(
res
));

 
return
 
res
;

 
}

}

function
 
hook_2
()
 
{

 
var
 
VVVVV
 
=
 
Java
.
use
(
"com.kanxue.pediy1.VVVVV"
);

 
var
 
ByteString
 
=
 
Java
.
use
(
"com.android.okhttp.okio.ByteString"
);

 
var
 
pSign
 
=
 
Java
.
use
(
"java.lang.String"
).
$new
(
"6f452303f18605510aac694b0f5736beebf110bf"
).
getBytes
();

 
console
.
log
(
"pSign"
,
 
pSign
);

 
// console.log("pSign_hex", ByteString.of(pSign).hex());

 
for
 
(
var
 
i
 
=
 
9999
;
 
i
 
<
 
100000
;
 
i
++
)
 
{

 
var
 
v
 
=
 
Java
.
use
(
"java.lang.String"
).
$new
(
String
(
i
));

 
var
 
vSign
 
=
 
VVVVV
.
eeeee
(
v
);

 
console
.
log
(
"[+] "
,
 
i
,
 
":"
,
 
vSign
);

 
// byte[] 是 Java 引用类型，== 比较的是内存地址而非内容，需转成字符串基本类型后才能用 == 正确比较值。

 
if
 
(
ByteString
.
of
(
vSign
).
hex
()
 
==
 
ByteString
.
of
(
pSign
).
hex
())
 
{

 
console
.
log
(
"[+] find it! "
,
 
i
);

 
break
;

 
}

 
}

}

function
 
hook_3
()
 
{

 
var
 
VVVVV
 
=
 
Java
.
use
(
"com.kanxue.pediy1.VVVVV"
);

 
Java
.
openClassFile
(
"/data/local/tmp/r0gson.dex"
).
load
();

 
const
 
gosn
 
=
 
Java
.
use
(
"com.r0ysue.gson.Gson"
);

 
VVVVV
.
eeeee
.
implementation
 
=
 
function
 
(
x
)
 
{

 
var
 
res
 
=
 
this
.
eeeee
(
x
);

 
console
.
log
(
"[+] 输入的内容: x,res"
,
 
x
,
 
gosn
.
$new
().
toJson
(
res
));

 
// 创建一个 Java byte[] 数组, 'byte' 用来指定元素类型

 
var
 
value
 
=
 
Java
.
array
(
'byte'
,
 
[
54
,
 
102
,
 
52
,
 
53
,
 
50
,
 
51
,
 
48
,
 
51
,
 
102
,
 
49
,
 
56
,
 
54
,
 
48
,
 
53
,
 
53
,
 
49
,
 
48
,
 
97
,
 
97
,
 
99
,
 
54
,
 
57
,
 
52
,
 
98
,
 
48
,
 
102
,
 
53
,
 
55
,
 
51
,
 
54
,
 
98
,
 
101
,
 
101
,
 
98
,
 
102
,
 
49
,
 
49
,
 
48
,
 
98
,
 
102
])

 
console
.
log
(
"[+] 修改后的内容: v"
,
 
gosn
.
$new
().
toJson
(
value
));

 
return
 
value
;

 
}

}

function
 
main
()
 
{

 
Java
.
perform
(
function
 
()
 
{

 
hook_3
();

 
});

}

setImmediate
(
main
);
```

因为 DexClassLoader 是 App 运行时动态创建的，在脚本加载阶段它还不存在 所以我们这里要先去堆中找已有的实例

因为 DexClassLoader 是 App 运行时动态创建的，在脚本加载阶段它还不存在

所以我们这里要先去堆中找已有的实例

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 |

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
```

| function hookDex ( st , ed ) { Java . perform ( function () { // 从堆中找到 MainActivity 实例，主动触发 loadDexClass() // 目的：让 App 加载目标 dex，使 VVVVV 类进入内存 Java . choose ( "com.kanxue.pediy1.MainActivity" , { onMatch : function ( instance ) { console . log ( "found instance:" , instance ); console . log ( "invoke loadDexClass!" , instance . loadDexClass ()); }, onComplete () { } }); // 从堆中找到 DexClassLoader 实例，替换全局 ClassLoader // 使 Java.use() 能够找到动态加载的类 Java . choose ( "dalvik.system.DexClassLoader" , { onMatch : function ( loader ) { Java . classFactory . loader = loader ; console . log ( "the Loader:" , Java . classFactory . loader ); }, onComplete : function () { } }); // 获取动态加载的目标类 var VVVVV_Class = Java . use ( "com.kanxue.pediy1.VVVVV" ); console . log ( "VVVVV_Class:" , VVVVV_Class ); // 创建 Java String 和 ByteString 对象，准备暴力枚举 // ByteString 是 okhttp 提供的工具类，用于将 byte[] 转成十六进制字符串 // 目的：byte[] 不能直接用 == 比较内容，转成 hex 字符串后才能比较 var JavaString = Java . use ( "java.lang.String" ); var ByteString = Java . use ( "com.android.okhttp.okio.ByteString" ); var pSign = JavaString . $new ( "7c133979c8fc45943815792c0288300687cf0a16" ). getBytes (); var pSign_hex = ByteString . of ( pSign ). hex (); console . log ( "pSign:" , pSign ); console . log ( "pSign_hex:" , pSign_hex ); // 暴力枚举 10000 ~ 100000，逐个调用 eeeee() 计算 hash for ( var i = st ; i < ed ; i ++ ) { // 将数字转成 Java String 作为入参 var v = JavaString . $new ( String ( i )); // 调用目标类的 eeeee 方法，计算当前数字的 hash var vSign = VVVVV_Class . eeeee ( v ); var vSign_hex = ByteString . of ( vSign ). hex (); console . log ( "[+]" , i , ":" , vSign_hex ); if ( vSign_hex == pSign_hex ) { console . log ( "Found! i=" + i ); break ; } } }); } // hookDex(60000,70000); // Found! i=66999 |

```
function
 
hookDex
(
st
,
ed
)
 
{

 
Java
.
perform
(
function
 
()
 
{

 
// 从堆中找到 MainActivity 实例，主动触发 loadDexClass()

 
// 目的：让 App 加载目标 dex，使 VVVVV 类进入内存

 
Java
.
choose
(
"com.kanxue.pediy1.MainActivity"
,
 
{

 
onMatch
:
 
function
 
(
instance
)
 
{

 
console
.
log
(
"found instance:"
,
 
instance
);

 
console
.
log
(
"invoke loadDexClass!"
,
 
instance
.
loadDexClass
());

 
},

 
onComplete
()
 
{
 
}

 
});

 
// 从堆中找到 DexClassLoader 实例，替换全局 ClassLoader

 
// 使 Java.use() 能够找到动态加载的类

 
Java
.
choose
(
"dalvik.system.DexClassLoader"
,
 
{

 
onMatch
:
 
function
 
(
loader
)
 
{

 
Java
.
classFactory
.
loader
 
=
 
loader
;

 
console
.
log
(
"the Loader:"
,
 
Java
.
classFactory
.
loader
);

 
},

 
onComplete
:
 
function
 
()
 
{
 
}

 
});

 
// 获取动态加载的目标类

 
var
 
VVVVV_Class
 
=
 
Java
.
use
(
"com.kanxue.pediy1.VVVVV"
);

 
console
.
log
(
"VVVVV_Class:"
,
 
VVVVV_Class
);

 
// 创建 Java String 和 ByteString 对象，准备暴力枚举

 
// ByteString 是 okhttp 提供的工具类，用于将 byte[] 转成十六进制字符串

 
// 目的：byte[] 不能直接用 == 比较内容，转成 hex 字符串后才能比较

 
var
 
JavaString
 
=
 
Java
.
use
(
"java.lang.String"
);

 
var
 
ByteString
 
=
 
Java
.
use
(
"com.android.okhttp.okio.ByteString"
);

 
var
 
pSign
 
=
 
JavaString
.
$new
(
"7c133979c8fc45943815792c0288300687cf0a16"
).
getBytes
();

 
var
 
pSign_hex
 
=
 
ByteString
.
of
(
pSign
).
hex
();

 
console
.
log
(
"pSign:"
,
 
pSign
);

 
console
.
log
(
"pSign_hex:"
,
 
pSign_hex
);

 
// 暴力枚举 10000 ~ 100000，逐个调用 eeeee() 计算 hash

 
for
 
(
var
 
i
 
=
 
st
;
 
i
 
<
 
ed
;
 
i
++
)
 
{

 
// 将数字转成 Java String 作为入参

 
var
 
v
 
=
 
JavaString
.
$new
(
String
(
i
));

 
// 调用目标类的 eeeee 方法，计算当前数字的 hash

 
var
 
vSign
 
=
 
VVVVV_Class
.
eeeee
(
v
);

 
var
 
vSign_hex
 
=
 
ByteString
.
of
(
vSign
).
hex
();

 
console
.
log
(
"[+]"
,
 
i
,
 
":"
,
 
vSign_hex
);

 
if
 
(
vSign_hex
 
==
 
pSign_hex
)
 
{

 
console
.
log
(
"Found! i="
 
+
 
i
);

 
break
;

 
}

 
}

 
});

}

// hookDex(60000,70000);

// Found! i=66999
```

因为这里直接从10000爆破到99999会爆内存，所以我改成了外部传入范围的方式

因为这里直接从10000爆破到99999会爆内存，所以我改成了外部传入范围的方式

爆破可以得到答案66999，，但是当我们尝试到app中验证的时候，发现并不对

于是我们再回头去看jadx反编译出来的代码

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 |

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
```

| package com.kanxue.pediy1 ; import android.os.Bundle ; import android.util.Log ; import android.view.View ; import android.widget.EditText ; import android.widget.TextView ; import androidx.appcompat.app.AppCompatActivity ; import dalvik.system.DexClassLoader ; import java.io.File ; import java.io.IOException ; import java.lang.reflect.InvocationTargetException ; import java.lang.reflect.Method ; /* JADX INFO: loaded from: classes.dex */ public class MainActivity extends AppCompatActivity { TextView message_tv ; EditText password_et ; EditText username_et ; public native int stringFromJNI ( String str ); static { System . loadLibrary ( "native-lib" ); } @Override // androidx.appcompat.app.AppCompatActivity, androidx.fragment.app.FragmentActivity, androidx.activity.ComponentActivity, androidx.core.app.ComponentActivity, android.app.Activity protected void onCreate ( Bundle savedInstanceState ) { super . onCreate ( savedInstanceState ); setContentView ( R . layout . activity_main ); findViewById ( R . id . button ). setOnClickListener ( new View . OnClickListener () { // from class: com.kanxue.pediy1.MainActivity.1 @Override // android.view.View.OnClickListener public void onClick ( View v ) { MainActivity . this . loadDexClass (); } }); } /* JADX INFO: Access modifiers changed from: private */ public void loadDexClass () { File cacheFile = FileUtils . getCacheDir ( getApplicationContext ()); String internalPath = cacheFile . getAbsolutePath () + File . separator + "classes.dex" ; Log . i ( "assets" , "loadDexClass:internalPath is " + internalPath ); File desFile = new File ( internalPath ); try { desFile . createNewFile (); FileUtils . copyFiles ( this , "classes.dex" , desFile ); } catch ( IOException e ) { e . printStackTrace (); } DexClassLoader dexClassLoader = new DexClassLoader ( internalPath , cacheFile . getAbsolutePath (), null , getClassLoader ()); try { Class VVVVV_class = dexClassLoader . loadClass ( "com.kanxue.pediy1.VVVVV" ); this . password_et = ( EditText ) findViewById ( R . id . editText2 ); this . username_et = ( EditText ) findViewById ( R . id . editText ); this . message_tv = ( TextView ) findViewById ( R . id . textView ); String str = this . username_et . getText (). toString () + this . password_et . getText (). toString (); boolean result = false ; try { try { try { Method publicStaticFunc_method = VVVVV_class . getDeclaredMethod ( "VVVV" , String . class ); result = (( Boolean ) publicStaticFunc_method . invoke ( this , String . valueOf ( stringFromJNI ( str )))). booleanValue (); } catch ( InvocationTargetException e2 ) { e2 . printStackTrace (); } } catch ( IllegalAccessException e3 ) { e3 . printStackTrace (); } } catch ( NoSuchMethodException e4 ) { e4 . printStackTrace (); } if ( result ) { this . message_tv . setText ( "恭喜您，成功了！flag is " + str ); return ; } this . message_tv . setText ( "请继续加油 ~ " ); } catch ( Exception e5 ) { e5 . printStackTrace (); } } } |

```
package
 
com.kanxue.pediy1
;

import
 
android.os.Bundle
;

import
 
android.util.Log
;

import
 
android.view.View
;

import
 
android.widget.EditText
;

import
 
android.widget.TextView
;

import
 
androidx.appcompat.app.AppCompatActivity
;

import
 
dalvik.system.DexClassLoader
;

import
 
java.io.File
;

import
 
java.io.IOException
;

import
 
java.lang.reflect.InvocationTargetException
;

import
 
java.lang.reflect.Method
;

/* JADX INFO: loaded from: classes.dex */

public
 
class
 
MainActivity
 
extends
 
AppCompatActivity
 
{

 
TextView
 
message_tv
;

 
EditText
 
password_et
;

 
EditText
 
username_et
;

 
public
 
native
 
int
 
stringFromJNI
(
String
 
str
);

 
static
 
{

 
System
.
loadLibrary
(
"native-lib"
);

 
}

 
@Override
 
// androidx.appcompat.app.AppCompatActivity, androidx.fragment.app.FragmentActivity, androidx.activity.ComponentActivity, androidx.core.app.ComponentActivity, android.app.Activity

 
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
);

 
setContentView
(
R
.
layout
.
activity_main
);

 
findViewById
(
R
.
id
.
button
).
setOnClickListener
(
new
 
View
.
OnClickListener
()
 
{
 
// from class: com.kanxue.pediy1.MainActivity.1

 
@Override
 
// android.view.View.OnClickListener

 
public
 
void
 
onClick
(
View
 
v
)
 
{

 
MainActivity
.
this
.
loadDexClass
();

 
}

 
});

 
}

 
/* JADX INFO: Access modifiers changed from: private */

 
public
 
void
 
loadDexClass
()
 
{

 
File
 
cacheFile
 
=
 
FileUtils
.
getCacheDir
(
getApplicationContext
());

 
String
 
internalPath
 
=
 
cacheFile
.
getAbsolutePath
()
 
+
 
File
.
separator
 
+
 
"classes.dex"
;

 
Log
.
i
(
"assets"
,
 
"loadDexClass:internalPath is "
 
+
 
internalPath
);

 
File
 
desFile
 
=
 
new
 
File
(
internalPath
);

 
try
 
{

 
desFile
.
createNewFile
();

 
FileUtils
.
copyFiles
(
this
,
 
"classes.dex"
,
 
desFile
);

 
}
 
catch
 
(
IOException
 
e
)
 
{

 
e
.
printStackTrace
();

 
}

 
DexClassLoader
 
dexClassLoader
 
=
 
new
 
DexClassLoader
(
internalPath
,
 
cacheFile
.
getAbsolutePath
(),
 
null
,
 
getClassLoader
());

 
try
 
{

 
Class
 
VVVVV_class
 
=
 
dexClassLoader
.
loadClass
(
"com.kanxue.pediy1.VVVVV"
);

 
this
.
password_et
 
=
 
(
EditText
)
 
findViewById
(
R
.
id
.
editText2
);

 
this
.
username_et
 
=
 
(
EditText
)
 
findViewById
(
R
.
id
.
editText
);

 
this
.
message_tv
 
=
 
(
TextView
)
 
findViewById
(
R
.
id
.
textView
);

 
String
 
str
 
=
 
this
.
username_et
.
getText
().
toString
()
 
+
 
this
.
password_et
.
getText
().
toString
();

 
boolean
 
result
 
=
 
false
;

 
try
 
{

 
try
 
{

 
try
 
{

 
Method
 
publicStaticFunc_method
 
=
 
VVVVV_class
.
getDeclaredMethod
(
"VVVV"
,
 
String
.
class
);

 
result
 
=
 
((
Boolean
)
 
publicStaticFunc_method
.
invoke
(
this
,
 
String
.
valueOf
(
stringFromJNI
(
str
)))).
booleanValue
();

 
}
 
catch
 
(
InvocationTargetException
 
e2
)
 
{

 
e2
.
printStackTrace
();

 
}

 
}
 
catch
 
(
IllegalAccessException
 
e3
)
 
{

 
e3
.
printStackTrace
();

 
}

 
}
 
catch
 
(
NoSuchMethodException
 
e4
)
 
{

 
e4
.
printStackTrace
();

 
}

 
if
 
(
result
)
 
{

 
this
.
message_tv
.
setText
(
"恭喜您，成功了！flag is "
 
+
 
str
);

 
return
;

 
}

 
this
.
message_tv
.
setText
(
"请继续加油 ~ "
);

 
}
 
catch
 
(
Exception
 
e5
)
 
{

 
e5
.
printStackTrace
();

 
}

 
}

}
```

发现是通过原生类中的 stringFromJNI 函数传入我们输入的值的，于是我们提取出so文件并用IDA反编译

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

| __int64 Java_com_kanxue_pediy1_MainActivity_stringFromJNI () { char * s ; // [xsp+20h] [xbp-30h] int v2 ; // [xsp+44h] [xbp-Ch] BYREF __int64 v3 ; // [xsp+48h] [xbp-8h] v3 = * ( _QWORD * )( _ReadStatusReg ( TPIDR_EL0 ) + 40 ); s = ( char * ) _JNIEnv :: GetStringUTFChars (); sscanf ( s , "%d" , & v2 ); return ( unsigned int )( v2 + 1 ); } |

```
__int64
 
Java_com_kanxue_pediy1_MainActivity_stringFromJNI
()

{

 
char
 
*
s
;
 
// [xsp+20h] [xbp-30h]

 
int
 
v2
;
 
// [xsp+44h] [xbp-Ch] BYREF

 
__int64
 
v3
;
 
// [xsp+48h] [xbp-8h]

 
v3
 
=
 
*
(
_QWORD
 
*
)(
_ReadStatusReg
(
TPIDR_EL0
)
 
+
 
40
);

 
s
 
=
 
(
char
 
*
)
_JNIEnv
::
GetStringUTFChars
();

 
sscanf
(
s
,
 
"%d"
,
 
&
v2
);

 
return
 
(
unsigned
 
int
)(
v2
 
+
 
1
);

}
```

发现这个函数的返回值会在输出的基础上加1，所以这道题最后的正确答案应该是 66999 - 1 = 66998

IDA打开so反编译一下，发现有 detect_frida_loop 这个检测frida的函数

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 |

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
```

| void __fastcall __noreturn detect_frida_loop ( void * a1 ) { __pid_t v1 ; // w0 char s1 [ 8 ]; // [xsp+54h] [xbp-19Ch] BYREF int v3 ; // [xsp+5Ch] [xbp-194h] int i ; // [xsp+60h] [xbp-190h] int fd ; // [xsp+64h] [xbp-18Ch] struct sockaddr addr ; // [xsp+68h] [xbp-188h] BYREF void * v7 ; // [xsp+78h] [xbp-178h] __int64 v8 ; // [xsp+80h] [xbp-170h] size_t n ; // [xsp+88h] [xbp-168h] int c ; // [xsp+94h] [xbp-15Ch] __int64 v11 ; // [xsp+98h] [xbp-158h] void * s ; // [xsp+A0h] [xbp-150h] __int64 v13 ; // [xsp+A8h] [xbp-148h] __int64 v14 ; // [xsp+B0h] [xbp-140h] size_t v15 ; // [xsp+B8h] [xbp-138h] int v16 ; // [xsp+C4h] [xbp-12Ch] __int64 v17 ; // [xsp+C8h] [xbp-128h] void * v18 ; // [xsp+D0h] [xbp-120h] __int64 v19 ; // [xsp+D8h] [xbp-118h] int v20 ; // [xsp+E4h] [xbp-10Ch] __int64 v21 ; // [xsp+E8h] [xbp-108h] __int64 v22 ; // [xsp+F0h] [xbp-100h] void * v23 ; // [xsp+F8h] [xbp-F8h] int v24 ; // [xsp+100h] [xbp-F0h] int v25 ; // [xsp+104h] [xbp-ECh] __int64 v26 ; // [xsp+108h] [xbp-E8h] int v27 ; // [xsp+114h] [xbp-DCh] __int64 v28 ; // [xsp+118h] [xbp-D8h] __int64 v29 ; // [xsp+120h] [xbp-D0h] void * v30 ; // [xsp+128h] [xbp-C8h] int v31 ; // [xsp+130h] [xbp-C0h] int v32 ; // [xsp+134h] [xbp-BCh] __int64 v33 ; // [xsp+138h] [xbp-B8h] __int64 v34 ; // [xsp+140h] [xbp-B0h] const char * v35 ; // [xsp+148h] [xbp-A8h] int v36 ; // [xsp+150h] [xbp-A0h] int v37 ; // [xsp+154h] [xbp-9Ch] __int64 v38 ; // [xsp+158h] [xbp-98h] int v39 ; // [xsp+164h] [xbp-8Ch] __int64 v40 ; // [xsp+168h] [xbp-88h] __int64 v41 ; // [xsp+170h] [xbp-80h] const char * v42 ; // [xsp+178h] [xbp-78h] int v43 ; // [xsp+180h] [xbp-70h] int v44 ; // [xsp+184h] [xbp-6Ch] __int64 v45 ; // [xsp+188h] [xbp-68h] __int64 v46 ; // [xsp+190h] [xbp-60h] char * v47 ; // [xsp+198h] [xbp-58h] int v48 ; // [xsp+1A4h] [xbp-4Ch] __int64 v49 ; // [xsp+1A8h] [xbp-48h] __int64 v50 ; // [xsp+1B0h] [xbp-40h] int v51 ; // [xsp+1BCh] [xbp-34h] __int64 v52 ; // [xsp+1C0h] [xbp-30h] __int64 v53 ; // [xsp+1C8h] [xbp-28h] char * v54 ; // [xsp+1D0h] [xbp-20h] int v55 ; // [xsp+1DCh] [xbp-14h] v7 = a1 ; s = & addr ; v11 = 16 ; c = 0 ; n = 16 ; v8 = 16 ; v13 = __memset_chk ( & addr , 0 , 16 , 16 ); addr . sa_family = 2 ; inet_aton ( "0.0.0.0" , ( struct in_addr * ) & addr . sa_data [ 2 ]); while ( 1 ) { for ( i = 1 ; i <= 65533 ; ++ i ) { fd = socket ( 2 , 1 , 0 ); * ( _WORD * ) addr . sa_data = bswap32 (( unsigned __int16 ) i ) >> 16 ; if ( connect ( fd , & addr , 0x10u ) != - 1 ) { v18 = s1 ; v17 = 7 ; v16 = 0 ; v15 = 7 ; v14 = 7 ; v19 = __memset_chk ( s1 , 0 , 7 , 7 ); v24 = fd ; v23 = & unk_14A2 ; v22 = - 1 ; v21 = 1 ; v20 = 0 ; v31 = fd ; v30 = & unk_14A2 ; v29 = - 1 ; v28 = 1 ; v27 = 0 ; v26 = 0 ; v25 = 0 ; sendto ( fd , & unk_14A2 , 1u , 0 , 0 , 0 ); v36 = fd ; v35 = "AUTH \r\n " ; v34 = - 1 ; v33 = 6 ; v32 = 0 ; v43 = fd ; v42 = "AUTH \r\n " ; v41 = - 1 ; v40 = 6 ; v39 = 0 ; v38 = 0 ; v37 = 0 ; sendto ( fd , "AUTH \r\n " , 6u , 0 , 0 , 0 ); usleep ( 0x1F4u ); v48 = fd ; v47 = s1 ; v46 = 7 ; v45 = 6 ; v44 = 64 ; v55 = fd ; v54 = s1 ; v53 = 7 ; v52 = 6 ; v51 = 64 ; v50 = 0 ; v49 = 0 ; v3 = recvfrom ( fd , s1 , 6u , 64 , 0 , 0 ); if ( v3 != - 1 ) { if ( ! strcmp ( s1 , "REJECT" ) ) { v1 = getpid (); kill ( v1 , 9 ); } else { __android_log_print ( 4 , "pediy" , "not FOUND FRIDA SERVER" ); } } } close ( fd ); } } } |

```
void
 
__fastcall
 
__noreturn
 
detect_frida_loop
(
void
 
*
a1
)

{

 
__pid_t
 
v1
;
 
// w0

 
char
 
s1
[
8
];
 
// [xsp+54h] [xbp-19Ch] BYREF

 
int
 
v3
;
 
// [xsp+5Ch] [xbp-194h]

 
int
 
i
;
 
// [xsp+60h] [xbp-190h]

 
int
 
fd
;
 
// [xsp+64h] [xbp-18Ch]

 
struct
 
sockaddr
 
addr
;
 
// [xsp+68h] [xbp-188h] BYREF

 
void
 
*
v7
;
 
// [xsp+78h] [xbp-178h]

 
__int64
 
v8
;
 
// [xsp+80h] [xbp-170h]

 
size_t
 
n
;
 
// [xsp+88h] [xbp-168h]

 
int
 
c
;
 
// [xsp+94h] [xbp-15Ch]

 
__int64
 
v11
;
 
// [xsp+98h] [xbp-158h]

 
void
 
*
s
;
 
// [xsp+A0h] [xbp-150h]

 
__int64
 
v13
;
 
// [xsp+A8h] [xbp-148h]

 
__int64
 
v14
;
 
// [xsp+B0h] [xbp-140h]

 
size_t
 
v15
;
 
// [xsp+B8h] [xbp-138h]

 
int
 
v16
;
 
// [xsp+C4h] [xbp-12Ch]

 
__int64
 
v17
;
 
// [xsp+C8h] [xbp-128h]

 
void
 
*
v18
;
 
// [xsp+D0h] [xbp-120h]

 
__int64
 
v19
;
 
// [xsp+D8h] [xbp-118h]

 
int
 
v20
;
 
// [xsp+E4h] [xbp-10Ch]

 
__int64
 
v21
;
 
// [xsp+E8h] [xbp-108h]

 
__int64
 
v22
;
 
// [xsp+F0h] [xbp-100h]

 
void
 
*
v23
;
 
// [xsp+F8h] [xbp-F8h]

 
int
 
v24
;
 
// [xsp+100h] [xbp-F0h]

 
int
 
v25
;
 
// [xsp+104h] [xbp-ECh]

 
__int64
 
v26
;
 
// [xsp+108h] [xbp-E8h]

 
int
 
v27
;
 
// [xsp+114h] [xbp-DCh]

 
__int64
 
v28
;
 
// [xsp+118h] [xbp-D8h]

 
__int64
 
v29
;
 
// [xsp+120h] [xbp-D0h]

 
void
 
*
v30
;
 
// [xsp+128h] [xbp-C8h]

 
int
 
v31
;
 
// [xsp+130h] [xbp-C0h]

 
int
 
v32
;
 
// [xsp+134h] [xbp-BCh]

 
__int64
 
v33
;
 
// [xsp+138h] [xbp-B8h]

 
__int64
 
v34
;
 
// [xsp+140h] [xbp-B0h]

 
const
 
char
 
*
v35
;
 
// [xsp+148h] [xbp-A8h]

 
int
 
v36
;
 
// [xsp+150h] [xbp-A0h]

 
int
 
v37
;
 
// [xsp+154h] [xbp-9Ch]

 
__int64
 
v38
;
 
// [xsp+158h] [xbp-98h]

 
int
 
v39
;
 
// [xsp+164h] [xbp-8Ch]

 
__int64
 
v40
;
 
// [xsp+168h] [xbp-88h]

 
__int64
 
v41
;
 
// [xsp+170h] [xbp-80h]

 
const
 
char
 
*
v42
;
 
// [xsp+178h] [xbp-78h]

 
int
 
v43
;
 
// [xsp+180h] [xbp-70h]

 
int
 
v44
;
 
// [xsp+184h] [xbp-6Ch]

 
__int64
 
v45
;
 
// [xsp+188h] [xbp-68h]

 
__int64
 
v46
;
 
// [xsp+190h] [xbp-60h]

 
char
 
*
v47
;
 
// [xsp+198h] [xbp-58h]

 
int
 
v48
;
 
// [xsp+1A4h] [xbp-4Ch]

 
__int64
 
v49
;
 
// [xsp+1A8h] [xbp-48h]

 
__int64
 
v50
;
 
// [xsp+1B0h] [xbp-40h]

 
int
 
v51
;
 
// [xsp+1BCh] [xbp-34h]

 
__int64
 
v52
;
 
// [xsp+1C0h] [xbp-30h]

 
__int64
 
v53
;
 
// [xsp+1C8h] [xbp-28h]

 
char
 
*
v54
;
 
// [xsp+1D0h] [xbp-20h]

 
int
 
v55
;
 
// [xsp+1DCh] [xbp-14h]

 
v7
 
=
 
a1
;

 
s
 
=
 
&
addr
;

 
v11
 
=
 
16
;

 
c
 
=
 
0
;

 
n
 
=
 
16
;

 
v8
 
=
 
16
;

 
v13
 
=
 
__memset_chk
(
&
addr
,
 
0
,
 
16
,
 
16
);

 
addr
.
sa_family
 
=
 
2
;

 
inet_aton
(
"0.0.0.0"
,
 
(
struct
 
in_addr
 
*
)
&
addr
.
sa_data
[
2
]);

 
while
 
(
 
1
 
)

 
{

 
for
 
(
 
i
 
=
 
1
;
 
i
 
<=
 
65533
;
 
++
i
 
)

 
{

 
fd
 
=
 
socket
(
2
,
 
1
,
 
0
);

 
*
(
_WORD
 
*
)
addr
.
sa_data
 
=
 
bswap32
((
unsigned
 
__int16
)
i
)
 
>>
 
16
;

 
if
 
(
 
connect
(
fd
,
 
&
addr
,
 
0x10u
)
 
!=
 
-
1
 
)

 
{

 
v18
 
=
 
s1
;

 
v17
 
=
 
7
;

 
v16
 
=
 
0
;

 
v15
 
=
 
7
;

 
v14
 
=
 
7
;

 
v19
 
=
 
__memset_chk
(
s1
,
 
0
,
 
7
,
 
7
);

 
v24
 
=
 
fd
;

 
v23
 
=
 
&
unk_14A2
;

 
v22
 
=
 
-
1
;

 
v21
 
=
 
1
;

 
v20
 
=
 
0
;

 
v31
 
=
 
fd
;

 
v30
 
=
 
&
unk_14A2
;

 
v29
 
=
 
-
1
;

 
v28
 
=
 
1
;

 
v27
 
=
 
0
;

 
v26
 
=
 
0
;

 
v25
 
=
 
0
;

 
sendto
(
fd
,
 
&
unk_14A2
,
 
1u
,
 
0
,
 
0
,
 
0
);

 
v36
 
=
 
fd
;

 
v35
 
=
 
"AUTH
\r\n
"
;

 
v34
 
=
 
-
1
;

 
v33
 
=
 
6
;

 
v32
 
=
 
0
;

 
v43
 
=
 
fd
;

 
v42
 
=
 
"AUTH
\r\n
"
;

 
v41
 
=
 
-
1
;

 
v40
 
=
 
6
;

 
v39
 
=
 
0
;

 
v38
 
=
 
0
;

 
v37
 
=
 
0
;

 
sendto
(
fd
,
 
"AUTH
\r\n
"
,
 
6u
,
 
0
,
 
0
,
 
0
);

 
usleep
(
0x1F4u
);

 
v48
 
=
 
fd
;

 
v47
 
=
 
s1
;

 
v46
 
=
 
7
;

 
v45
 
=
 
6
;

 
v44
 
=
 
64
;

 
v55
 
=
 
fd
;

 
v54
 
=
 
s1
;

 
v53
 
=
 
7
;

 
v52
 
=
 
6
;

 
v51
 
=
 
64
;

 
v50
 
=
 
0
;

 
v49
 
=
 
0
;

 
v3
 
=
 
recvfrom
(
fd
,
 
s1
,
 
6u
,
 
64
,
 
0
,
 
0
);

 
if
 
(
 
v3
 
!=
 
-
1
 
)

 
{

 
if
 
(
 
!
strcmp
(
s1
,
 
"REJECT"
)
 
)

 
{

 
v1
 
=
 
getpid
();

 
kill
(
v1
,
 
9
);

 
}

 
else

 
{

 
__android_log_print
(
4
,
 
"pediy"
,
 
"not FOUND FRIDA SERVER"
);

 
}

 
}

 
}

 
close
(
fd
);

 
}

 
}

}
```

并且发现判断用的函数是 strcmp() ，因此我们可以直接hook这个函数并修改返回值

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

| function hookstrcmp (){ var strcmp_addr = Module . findExportByName ( "libc.so" , "strcmp" ); console . log ( "strcmp_addr:" , strcmp_addr ); Interceptor . attach ( strcmp_addr , { onEnter : function ( args ) { this . isREJECT = false ; var arg0 = Memory . readUtf8String ( args [ 0 ]); // first argument var arg1 = Memory . readUtf8String ( args [ 1 ]); // second argument if ( arg1 . includes ( "REJECT" )) { console . log ( "Hookin the target strcmp function" ); this . isREJECT = true ; } }, onLeave : function ( retval ) { if ( this . isREJECT ) { retval . replace ( 0x1 ); console . log ( "strcmp returned:" , retval ); } } }); } |

```
function
 
hookstrcmp
(){

 
var
 
strcmp_addr
 
=
 
Module
.
findExportByName
(
"libc.so"
,
 
"strcmp"
);

 
console
.
log
(
"strcmp_addr:"
,
 
strcmp_addr
);

 
Interceptor
.
attach
(
strcmp_addr
,
 
{

 
onEnter
:
 
function
 
(
args
)
 
{

 
this
.
isREJECT
 
=
 
false
;

 
var
 
arg0
 
=
 
Memory
.
readUtf8String
(
args
[
0
]);
 
// first argument

 
var
 
arg1
 
=
 
Memory
.
readUtf8String
(
args
[
1
]);
 
// second argument

 
if
 
(
arg1
.
includes
(
"REJECT"
))
 
{

 
console
.
log
(
"Hookin the target strcmp function"
);

 
this
.
isREJECT
 
=
 
true
;

 
}

 
},

 
onLeave
:
 
function
 
(
retval
)
 
{

 
if
 
(
this
.
isREJECT
)
 
{
 

 
retval
.
replace
(
0x1
);

 
console
.
log
(
"strcmp returned:"
,
 
retval
);

 
}

 
}

 
});

}
```

解决了这个问题后，后续的过程就和之前一样了，直接爆破

使用的时候先在命令行输入 hookstrcmp(); ，然后再输入 hookDex(st,ed) 即可

使用的时候先在命令行输入 hookstrcmp(); ，然后再输入 hookDex(st,ed) 即可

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

| function hookstrcmp (){ var strcmp_addr = Module . findExportByName ( "libc.so" , "strcmp" ); console . log ( "strcmp_addr:" , strcmp_addr ); Interceptor . attach ( strcmp_addr , { onEnter : function ( args ) { this . isREJECT = false ; var arg0 = Memory . readUtf8String ( args [ 0 ]); // first argument var arg1 = Memory . readUtf8String ( args [ 1 ]); // second argument if ( arg1 . includes ( "REJECT" )) { console . log ( "Hookin the target strcmp function" ); this . isREJECT = true ; } }, onLeave : function ( retval ) { if ( this . isREJECT ) { retval . replace ( 0x1 ); console . log ( "strcmp returned:" , retval ); } } }); } function hookDex ( st , ed ) { Java . perform ( function () { // 从堆中找到 MainActivity 实例，主动触发 loadDexClass() // 目的：让 App 加载目标 dex，使 VVVVV 类进入内存 Java . choose ( "com.kanxue.pediy1.MainActivity" , { onMatch : function ( instance ) { console . log ( "found instance:" , instance ); console . log ( "invoke loadDexClass!" , instance . loadDexClass ()); }, onComplete () { } }); // 从堆中找到 DexClassLoader 实例，替换全局 ClassLoader // 使 Java.use() 能够找到动态加载的类 Java . choose ( "dalvik.system.DexClassLoader" , { onMatch : function ( loader ) { Java . classFactory . loader = loader ; console . log ( "the Loader:" , Java . classFactory . loader ); }, onComplete : function () { } }); // 获取动态加载的目标类 var VVVVV_Class = Java . use ( "com.kanxue.pediy1.VVVVV" ); console . log ( "VVVVV_Class:" , VVVVV_Class ); // 创建 Java String 和 ByteString 对象，准备暴力枚举 // ByteString 是 okhttp 提供的工具类，用于将 byte[] 转成十六进制字符串 // 目的：byte[] 不能直接用 == 比较内容，转成 hex 字符串后才能比较 var JavaString = Java . use ( "java.lang.String" ); var ByteString = Java . use ( "com.android.okhttp.okio.ByteString" ); var pSign = JavaString . $new ( "971b82e071392d8293e57b39fc5056c731517d4e" ). getBytes (); var pSign_hex = ByteString . of ( pSign ). hex (); console . log ( "pSign:" , pSign ); console . log ( "pSign_hex:" , pSign_hex ); // 暴力枚举 10000 ~ 100000，逐个调用 eeeee() 计算 hash for ( var i = st ; i < ed ; i ++ ) { // 将数字转成 Java String 作为入参 var v = JavaString . $new ( String ( i )); // 调用目标类的 eeeee 方法，计算当前数字的 hash var vSign = VVVVV_Class . eeeee ( v ); var vSign_hex = ByteString . of ( vSign ). hex (); console . log ( "[+]" , i , ":" , vSign_hex ); if ( vSign_hex == pSign_hex ) { console . log ( "Found! i=" + i ); break ; } } }); } |

```
function
 
hookstrcmp
(){

 
var
 
strcmp_addr
 
=
 
Module
.
findExportByName
(
"libc.so"
,
 
"strcmp"
);

 
console
.
log
(
"strcmp_addr:"
,
 
strcmp_addr
);

 
Interceptor
.
attach
(
strcmp_addr
,
 
{

 
onEnter
:
 
function
 
(
args
)
 
{

 
this
.
isREJECT
 
=
 
false
;

 
var
 
arg0
 
=
 
Memory
.
readUtf8String
(
args
[
0
]);
 
// first argument

 
var
 
arg1
 
=
 
Memory
.
readUtf8String
(
args
[
1
]);
 
// second argument

 
if
 
(
arg1
.
includes
(
"REJECT"
))
 
{

 
console
.
log
(
"Hookin the target strcmp function"
);

 
this
.
isREJECT
 
=
 
true
;

 
}

 
},

 
onLeave
:
 
function
 
(
retval
)
 
{

 
if
 
(
this
.
isREJECT
)
 
{
 

 
retval
.
replace
(
0x1
);

 
console
.
log
(
"strcmp returned:"
,
 
retval
);

 
}

 
}

 
});

}

function
 
hookDex
(
st
,
ed
)
 
{

 
Java
.
perform
(
function
 
()
 
{

 
// 从堆中找到 MainActivity 实例，主动触发 loadDexClass()

 
// 目的：让 App 加载目标 dex，使 VVVVV 类进入内存

 
Java
.
choose
(
"com.kanxue.pediy1.MainActivity"
,
 
{

 
onMatch
:
 
function
 
(
instance
)
 
{

 
console
.
log
(
"found instance:"
,
 
instance
);

 
console
.
log
(
"invoke loadDexClass!"
,
 
instance
.
loadDexClass
());

 
},

 
onComplete
()
 
{
 
}

 
});

 
// 从堆中找到 DexClassLoader 实例，替换全局 ClassLoader

 
// 使 Java.use() 能够找到动态加载的类

 
Java
.
choose
(
"dalvik.system.DexClassLoader"
,
 
{

 
onMatch
:
 
function
 
(
loader
)
 
{

 
Java
.
classFactory
.
loader
 
=
 
loader
;

 
console
.
log
(
"the Loader:"
,
 
Java
.
classFactory
.
loader
);

 
},

 
onComplete
:
 
function
 
()
 
{
 
}

 
});

 
// 获取动态加载的目标类

 
var
 
VVVVV_Class
 
=
 
Java
.
use
(
"com.kanxue.pediy1.VVVVV"
);

 
console
.
log
(
"VVVVV_Class:"
,
 
VVVVV_Class
);

 
// 创建 Java String 和 ByteString 对象，准备暴力枚举

 
// ByteString 是 okhttp 提供的工具类，用于将 byte[] 转成十六进制字符串

 
// 目的：byte[] 不能直接用 == 比较内容，转成 hex 字符串后才能比较

 
var
 
JavaString
 
=
 
Java
.
use
(
"java.lang.String"
);

 
var
 
ByteString
 
=
 
Java
.
use
(
"com.android.okhttp.okio.ByteString"
);

 
var
 
pSign
 
=
 
JavaString
.
$new
(
"971b82e071392d8293e57b39fc5056c731517d4e"
).
getBytes
();

 
var
 
pSign_hex
 
=
 
ByteString
.
of
(
pSign
).
hex
();

 
console
.
log
(
"pSign:"
,
 
pSign
);

 
console
.
log
(
"pSign_hex:"
,
 
pSign_hex
);

 
// 暴力枚举 10000 ~ 100000，逐个调用 eeeee() 计算 hash

 
for
 
(
var
 
i
 
=
 
st
;
 
i
 
<
 
ed
;
 
i
++
)
 
{

 
// 将数字转成 Java String 作为入参

 
var
 
v
 
=
 
JavaString
.
$new
(
String
(
i
));

 
// 调用目标类的 eeeee 方法，计算当前数字的 hash

 
var
 
vSign
 
=
 
VVVVV_Class
.
eeeee
(
v
);

 
var
 
vSign_hex
 
=
 
ByteString
.
of
(
vSign
).
hex
();

 
console
.
log
(
"[+]"
,
 
i
,
 
":"
,
 
vSign_hex
);

 
if
 
(
vSign_hex
 
==
 
pSign_hex
)
 
{

 
console
.
log
(
"Found! i="
 
+
 
i
);

 
break
;

 
}

 
}

 
});

}
```

最后的结果也是和第二题一样，需要在爆破得到的结果上再-1： 99998

因为原生类中的 stringFromJNI 函数会再返回值上+1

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

| __int64 Java_com_kanxue_pediy1_MainActivity_stringFromJNI () { char * s ; // [xsp+20h] [xbp-30h] int v2 ; // [xsp+44h] [xbp-Ch] BYREF __int64 v3 ; // [xsp+48h] [xbp-8h] v3 = * ( _QWORD * )( _ReadStatusReg ( TPIDR_EL0 ) + 40 ); s = ( char * ) _JNIEnv :: GetStringUTFChars (); sscanf ( s , "%d" , & v2 ); return ( unsigned int )( v2 + 1 ); } |

```
__int64
 
Java_com_kanxue_pediy1_MainActivity_stringFromJNI
()

{

 
char
 
*
s
;
 
// [xsp+20h] [xbp-30h]

 
int
 
v2
;
 
// [xsp+44h] [xbp-Ch] BYREF

 
__int64
 
v3
;
 
// [xsp+48h] [xbp-8h]

 
v3
 
=
 
*
(
_QWORD
 
*
)(
_ReadStatusReg
(
TPIDR_EL0
)
 
+
 
40
);

 
s
 
=
 
(
char
 
*
)
_JNIEnv
::
GetStringUTFChars
();

 
sscanf
(
s
,
 
"%d"
,
 
&
v2
);

 
return
 
(
unsigned
 
int
)(
v2
 
+
 
1
);

}
```

## 2025 ?CTF

### 8086ASM

题目附件如下， 我在关键部分加了点注释

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 |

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
```

| .MODEL SMALL .STACK 100 H .DATA WELCOME_MSG db ' Welcome to 8086 ASM. ' , 0 DH , 0 AH , ' $ ' INPUT_MSG db ' Input your flag : ' , ' $ ' WRONG_MSG db 0 DH , 0 AH , ' Wrong. ' , 0 DH , 0 AH , ' $ ' CORRECT_MSG db 0 DH , 0 AH , ' Correct. ' , 0 DH , 0 AH , ' $ ' DATA1 DB 0 BBH , 01 BH , 083 H , 08 CH , 036 H , 019 H , 0 CCH , 097 H DB 08 DH , 0 E4H , 097 H , 0 CCH , 00 CH , 048 H , 0 E4H , 01 BH DB 00 EH , 0 D7H , 05 BH , 065 H , 01 BH , 050 H , 096 H , 006 H DB 03 FH , 019 H , 00 CH , 04 FH , 04 EH , 0 F9H , 01 BH , 0 D7H DB 0 CH , 01 DH , 0 A0H , 0 C6H DATA2 DW 01122 H , 03344 H , 01717 H , 09090 H , 0 BBCCH INPUT_BUFFER db 37 dup ( 0 ) BUFFER db 37 dup ( 0 ) .CODE START: MOV AX , @ DATA MOV DS , AX MOV AH , 09 H MOV DX , OFFSET WELCOME_MSG ; 输出WELCOME_MSG INT 21 H MOV DX , OFFSET INPUT_MSG ; 输出INPUT_MSG INT 21 H MOV AH , 0 AH MOV DX , OFFSET INPUT_BUFFER MOV BYTE PTR [ INPUT_BUFFER ], 37 ; 输入Flag INT 21 H CALL ENCRYPT ; 调用Encrypt函数 MOV DI , OFFSET DATA1 MOV SI , OFFSET INPUT_BUFFER + 2 MOV CX , 35 LOOP1: MOV AX , [ DI ] CMP AX , [ SI ] ; 对比密文 JNE WRONG_EXIT INC DI INC SI LOOP LOOP1 JMP CORRECT_EXIT WRONG_EXIT: MOV AH , 09 H LEA DX , WRONG_MSG ; 输出WRONG_MSG INT 21 H JMP EXIT CORRECT_EXIT: MOV AH , 09 H LEA DX , CORRECT_MSG ; 输出CORRECT_MSG INT 21 H JMP EXIT EXIT: MOV AX , 4 C00H INT 21 H ENCRYPT PROC ; Encrypt函数 PUSH AX PUSH BX PUSH CX MOV SI , OFFSET INPUT_BUFFER + 2 MOV BX , OFFSET DATA2 ; DATA2数据 MOV CX , 35 ; 共循环35次 LOOP2: PUSH CX MOV CL , 2 MOV AL , [ SI ] ROR AL , CL ; Flag[i]循环右移2 POP CX MOV [ SI ], AL MOV AX , WORD PTR [ SI ] XOR AX , WORD PTR [ BX ] ; (Word*)(Flag + i) ^= DATA2[i % 5] MOV WORD PTR [ SI ], AX INC SI ADD BX , 2 CMP BX , OFFSET DATA2 + 10 JNE CASE1 MOV BX , OFFSET DATA2 CASE1 : LOOP LOOP2 POP CX POP BX POP AX RET ENCRYPT ENDP END START |

```
.MODEL
 
SMALL

.STACK
 
100
H

.DATA

 
WELCOME_MSG
 
db
 
'
Welcome
 
to
 
8086
ASM.
'
,
 
0
DH
,
 
0
AH
,
 
'
$
'

 
INPUT_MSG
 
db
 
'
Input
 
your
 
flag
:
'
,
 
'
$
'

 
WRONG_MSG
 
db
 
0
DH
,
 
0
AH
,
 
'
Wrong.
'
,
 
0
DH
,
 
0
AH
,
 
'
$
'

 
CORRECT_MSG
 
db
 
0
DH
,
 
0
AH
,
 
'
Correct.
'
,
 
0
DH
,
 
0
AH
,
 
'
$
'
 

 
DATA1
 
DB
 
0
BBH
,
 
01
BH
,
 
083
H
,
 
08
CH
,
 
036
H
,
 
019
H
,
 
0
CCH
,
 
097
H

 
DB
 
08
DH
,
 
0
E4H
,
 
097
H
,
 
0
CCH
,
 
00
CH
,
 
048
H
,
 
0
E4H
,
 
01
BH

 
DB
 
00
EH
,
 
0
D7H
,
 
05
BH
,
 
065
H
,
 
01
BH
,
 
050
H
,
 
096
H
,
 
006
H

 
DB
 
03
FH
,
 
019
H
,
 
00
CH
,
 
04
FH
,
 
04
EH
,
 
0
F9H
,
 
01
BH
,
 
0
D7H

 
DB
 
0
CH
,
 
01
DH
,
 
0
A0H
,
 
0
C6H

 
DATA2
 
DW
 
01122
H
,
 
03344
H
,
 
01717
H
,
 
09090
H
,
 
0
BBCCH
 

 
INPUT_BUFFER
 
db
 
37
 
dup
(
0
)

 
BUFFER
 
db
 
37
 
dup
(
0
)

.CODE

START:

 
MOV
 
AX
,
 
@
DATA

 
MOV
 
DS
,
 
AX

 
MOV
 
AH
,
 
09
H

 
MOV
 
DX
,
 
OFFSET
 
WELCOME_MSG
 
; 输出WELCOME_MSG

 
INT
 
21
H

 
MOV
 
DX
,
 
OFFSET
 
INPUT_MSG
 
; 输出INPUT_MSG

 
INT
 
21
H

 
MOV
 
AH
,
0
AH

 
MOV
 
DX
,
 
OFFSET
 
INPUT_BUFFER

 
MOV
 
BYTE
 
PTR
[
INPUT_BUFFER
],
 
37
 
; 输入Flag

 
INT
 
21
H

 
CALL
 
ENCRYPT
 
; 调用Encrypt函数

 
MOV
 
DI
,
 
OFFSET
 
DATA1

 
MOV
 
SI
,
 
OFFSET
 
INPUT_BUFFER
 
+
 
2

 
MOV
 
CX
,
 
35

LOOP1:

 
MOV
 
AX
,
 
[
DI
]

 
CMP
 
AX
,
 
[
SI
]
 
; 对比密文

 
JNE
 
WRONG_EXIT

 
INC
 
DI

 
INC
 
SI

 
LOOP
 
LOOP1

 
JMP
 
CORRECT_EXIT

WRONG_EXIT:

 
MOV
 
AH
,
09
H

 
LEA
 
DX
,
WRONG_MSG
 
; 输出WRONG_MSG

 
INT
 
21
H

 
JMP
 
EXIT

CORRECT_EXIT:

 
MOV
 
AH
,
09
H

 
LEA
 
DX
,
CORRECT_MSG
 
; 输出CORRECT_MSG 

 
INT
 
21
H

 
JMP
 
EXIT

EXIT:

 
MOV
 
AX
,
 
4
C00H

 
INT
 
21
H

ENCRYPT
 
PROC
 
; Encrypt函数

 
PUSH
 
AX

 
PUSH
 
BX

 
PUSH
 
CX

 
MOV
 
SI
,
 
OFFSET
 
INPUT_BUFFER
 
+
 
2

 
MOV
 
BX
,
 
OFFSET
 
DATA2
 
; DATA2数据

 
MOV
 
CX
,
 
35
 
; 共循环35次

LOOP2:

 
PUSH
 
CX

 
MOV
 
CL
,
 
2

 
MOV
 
AL
,
 
[
SI
]

 
ROR
 
AL
,
 
CL
 
; Flag[i]循环右移2

 
POP
 
CX

 
MOV
 
[
SI
],
 
AL

 
MOV
 
AX
,
 
WORD
 
PTR
[
SI
]

 
XOR
 
AX
,
 
WORD
 
PTR
[
BX
]
 
; (Word*)(Flag + i) ^= DATA2[i % 5]

 
MOV
 
WORD
 
PTR
[
SI
],
 
AX

 
INC
 
SI

 
ADD
 
BX
,
 
2

 
CMP
 
BX
,
 
OFFSET
 
DATA2
 
+
 
10

 
JNE
 
CASE1

 
MOV
 
BX
,
 
OFFSET
 
DATA2
 

CASE1
:

 
LOOP
 
LOOP2

 
POP
 
CX

 
POP
 
BX

 
POP
 
AX

 
RET

ENCRYPT
 
ENDP
 

END
 
START
```

汇编代码加密的大致逻辑如下

| 1 2 3 4 5 6 |

```
1

2

3

4

5

6
```

| Flag [ 35 ]; Data2 [ 5 ] = { 0x1122 , 0x3344 , 0x1717 , 0x9090 , 0xbbcc }; for ( int i = 0 ; i < 35 ; i ++ ) { Flag [ i ] = ror ( Flag [ i ], 2 ); * ( WORD * )( Flag + i ) ^= Data2 [ i % 5 ]; } |

```
Flag
[
35
];

Data2
[
5
]
 
=
{
0x1122
,
 
0x3344
,
 
0x1717
,
 
0x9090
,
 
0xbbcc
};
 

for
 
(
int
 
i
 
=
 
0
;
 
i
 
<
 
35
;
 
i
++
)
 
{

 
Flag
[
i
]
 
=
 
ror
(
Flag
[
i
],
 
2
);

 
*
(
WORD
*
)(
Flag
+
i
)
 
^=
 
Data2
[
i
 
%
 
5
];

}
```

对应的解密脚本如下：

C++版本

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

| #include <iostream> uint8_t rol ( uint8_t val , uint8_t n ) { return ( val << n ) | ( val >> ( 8 - n )); } int main () { uint16_t Key [] = { 0x1122 , 0x3344 , 0x1717 , 0x9090 , 0xBBCC }; uint8_t EncFlag [] = { 0xBB , 0x1B , 0x83 , 0x8C , 0x36 , 0x19 , 0xCC , 0x97 , 0x8D , 0xE4 , 0x97 , 0xCC , 0x0C , 0x48 , 0xE4 , 0x1B , 0x0E , 0xD7 , 0x5B , 0x65 , 0x1B , 0x50 , 0x96 , 0x06 , 0x3F , 0x19 , 0x0C , 0x4F , 0x4E , 0xF9 , 0x1B , 0xD7 , 0x0C , 0x1D , 0xA0 , 0xC6 }; for ( int i = 34 ; i >= 0 ; i -- ) { uint16_t tmp = ( EncFlag [ i + 1 ] << 8 | EncFlag [ i ]); tmp ^= Key [ i % 5 ]; EncFlag [ i ] = tmp & 0xFF ; EncFlag [ i + 1 ] = ( tmp >> 8 ) & 0xFF ; EncFlag [ i ] = rol ( EncFlag [ i ], 2 ); } printf ( "%.36s \n " , EncFlag ); // 只输出前36字节 return 0 ; } // flag{W31c0m3_t0_8086_A5M_W0RlD___!!} |

```
#include
 
<iostream>

uint8_t
 
rol
(
uint8_t
 
val
,
 
uint8_t
 
n
)

{

 
return
 
(
val
 
<<
 
n
)
 
|
 
(
val
 
>>
 
(
8
 
-
 
n
));

}

int
 
main
()

{

 
uint16_t
 
Key
[]
 
=
 
{
0x1122
,
 
0x3344
,
 
0x1717
,
 
0x9090
,
 
0xBBCC
};

 
uint8_t
 
EncFlag
[]
 
=
 
{

 
0xBB
,
 
0x1B
,
 
0x83
,
 
0x8C
,
 
0x36
,
 
0x19
,
 
0xCC
,
 
0x97
,

 
0x8D
,
 
0xE4
,
 
0x97
,
 
0xCC
,
 
0x0C
,
 
0x48
,
 
0xE4
,
 
0x1B
,

 
0x0E
,
 
0xD7
,
 
0x5B
,
 
0x65
,
 
0x1B
,
 
0x50
,
 
0x96
,
 
0x06
,

 
0x3F
,
 
0x19
,
 
0x0C
,
 
0x4F
,
 
0x4E
,
 
0xF9
,
 
0x1B
,
 
0xD7
,

 
0x0C
,
 
0x1D
,
 
0xA0
,
 
0xC6
};

 
for
 
(
int
 
i
 
=
 
34
;
 
i
 
>=
 
0
;
 
i
--
)

 
{

 
uint16_t
 
tmp
 
=
 
(
EncFlag
[
i
 
+
 
1
]
 
<<
 
8
 
|
 
EncFlag
[
i
]);

 
tmp
 
^=
 
Key
[
i
 
%
 
5
];

 
EncFlag
[
i
]
 
=
 
tmp
 
&
 
0xFF
;

 
EncFlag
[
i
 
+
 
1
]
 
=
 
(
tmp
 
>>
 
8
)
 
&
 
0xFF
;

 
EncFlag
[
i
]
 
=
 
rol
(
EncFlag
[
i
],
 
2
);

 
}

 
printf
(
"%.36s
\n
"
,
 
EncFlag
);
 
// 只输出前36字节

 
return
 
0
;

}

// flag{W31c0m3_t0_8086_A5M_W0RlD___!!}
```

Python版本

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

| def rol ( val , n ): return (( val << n ) & 0xFF ) | ( val >> ( 8 - n )) def main (): key = [ 0x1122 , 0x3344 , 0x1717 , 0x9090 , 0xBBCC ] enc_flag = [ 0xBB , 0x1B , 0x83 , 0x8C , 0x36 , 0x19 , 0xCC , 0x97 , 0x8D , 0xE4 , 0x97 , 0xCC , 0x0C , 0x48 , 0xE4 , 0x1B , 0x0E , 0xD7 , 0x5B , 0x65 , 0x1B , 0x50 , 0x96 , 0x06 , 0x3F , 0x19 , 0x0C , 0x4F , 0x4E , 0xF9 , 0x1B , 0xD7 , 0x0C , 0x1D , 0xA0 , 0xC6 ] enc_flag = bytearray ( enc_flag ) for i in range ( 34 , - 1 , - 1 ): val = ( enc_flag [ i + 1 ] << 8 ) | enc_flag [ i ] val ^= key [ i % 5 ] enc_flag [ i ] = val & 0xFF enc_flag [ i + 1 ] = ( val >> 8 ) & 0xFF enc_flag [ i ] = rol ( enc_flag [ i ], 2 ) print ( enc_flag ) # bytearray(b'flag{W31c0m3_t0_8086_A5M_W0RlD___!!}') if __name__ == "__main__" : main () |

```
def
 
rol
(
val
,
 
n
):

 
return
 
((
val
 
<<
 
n
)
 
&
 
0xFF
)
 
|
 
(
val
 
>>
 
(
8
 
-
 
n
))

def
 
main
():

 
key
 
=
 
[
0x1122
,
 
0x3344
,
 
0x1717
,
 
0x9090
,
 
0xBBCC
]

 
enc_flag
 
=
 
[

 
0xBB
,
 
0x1B
,
 
0x83
,
 
0x8C
,
 
0x36
,
 
0x19
,
 
0xCC
,
 
0x97
,

 
0x8D
,
 
0xE4
,
 
0x97
,
 
0xCC
,
 
0x0C
,
 
0x48
,
 
0xE4
,
 
0x1B
,

 
0x0E
,
 
0xD7
,
 
0x5B
,
 
0x65
,
 
0x1B
,
 
0x50
,
 
0x96
,
 
0x06
,

 
0x3F
,
 
0x19
,
 
0x0C
,
 
0x4F
,
 
0x4E
,
 
0xF9
,
 
0x1B
,
 
0xD7
,

 
0x0C
,
 
0x1D
,
 
0xA0
,
 
0xC6

 
]

 
enc_flag
 
=
 
bytearray
(
enc_flag
)

 
for
 
i
 
in
 
range
(
34
,
 
-
1
,
 
-
1
):

 
val
 
=
 
(
enc_flag
[
i
 
+
 
1
]
 
<<
 
8
)
 
|
 
enc_flag
[
i
]

 
val
 
^=
 
key
[
i
 
%
 
5
]

 
enc_flag
[
i
]
 
=
 
val
 
&
 
0xFF

 
enc_flag
[
i
 
+
 
1
]
 
=
 
(
val
 
>>
 
8
)
 
&
 
0xFF

 
enc_flag
[
i
]
 
=
 
rol
(
enc_flag
[
i
],
 
2
)

 
print
(
enc_flag
)

 
# bytearray(b'flag{W31c0m3_t0_8086_A5M_W0RlD___!!}')

if
 
__name__
 
==
 
"__main__"
:

 
main
()
```

### jvav

附件给了个apk，jadx打开发现是kotlin写的代码

定位到关键的check代码

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 |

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
```

| public final class EncKt { public static final byte [] encoder ( String input ) { Intrinsics . checkNotNullParameter ( input , "input" ); byte [] bytes = input . getBytes ( Charsets . UTF_8 ); Intrinsics . checkNotNullExpressionValue ( bytes , "getBytes(...)" ); byte [] encode = Base64 . getEncoder (). encode ( bytes ); Intrinsics . checkNotNullExpressionValue ( encode , "encode(...)" ); return encode ; } public static final byte [] confuser ( byte [] input ) { Intrinsics . checkNotNullParameter ( input , "input" ); int length = input . length ; for ( int i = 0 ; i < length ; i ++ ) { input [ i ] = ( byte ) ( ~ (( input [ i ] + 32 ) ^ 11 )); } return input ; } public static final byte [] rounder ( byte [] input ) { Intrinsics . checkNotNullParameter ( input , "input" ); byte [] bArr = new byte [ input . length ] ; int length = input . length ; for ( int i = 0 ; i < length ; i ++ ) { bArr [ i ] = input [ ( i + 5 ) % input . length ] ; } return bArr ; } public static final boolean checker ( String input ) { Intrinsics . checkNotNullParameter ( input , "input" ); byte [] rounder = rounder ( confuser ( encoder ( input ))); byte [] bArr = { - 89 , 96 , 102 , 118 , - 89 , - 122 , 103 , - 103 , - 125 , - 95 , 114 , 117 , - 116 , - 102 , 114 , - 115 , - 125 , 108 , 110 , 118 , - 91 , - 83 , 101 , - 115 , - 116 , - 114 , 124 , 114 , - 123 , - 87 , - 87 , - 114 , 121 , 108 , 124 , - 114 }; if ( rounder . length != 36 ) { return false ; } int length = rounder . length ; for ( int i = 0 ; i < length ; i ++ ) { if ( rounder [ i ] != bArr [ i ] ) { return false ; } } return true ; } } |

```
public
 
final
 
class
 
EncKt
 
{

 
public
 
static
 
final
 
byte
[]
 
encoder
(
String
 
input
)
 
{

 
Intrinsics
.
checkNotNullParameter
(
input
,
 
"input"
);

 
byte
[]
 
bytes
 
=
 
input
.
getBytes
(
Charsets
.
UTF_8
);

 
Intrinsics
.
checkNotNullExpressionValue
(
bytes
,
 
"getBytes(...)"
);

 
byte
[]
 
encode
 
=
 
Base64
.
getEncoder
().
encode
(
bytes
);

 
Intrinsics
.
checkNotNullExpressionValue
(
encode
,
 
"encode(...)"
);

 
return
 
encode
;

 
}

 
public
 
static
 
final
 
byte
[]
 
confuser
(
byte
[]
 
input
)
 
{

 
Intrinsics
.
checkNotNullParameter
(
input
,
 
"input"
);

 
int
 
length
 
=
 
input
.
length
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
 
length
;
 
i
++
)
 
{

 
input
[
i
]
 
=
 
(
byte
)
 
(
~
((
input
[
i
]
 
+
 
32
)
 
^
 
11
));

 
}

 
return
 
input
;

 
}

 
public
 
static
 
final
 
byte
[]
 
rounder
(
byte
[]
 
input
)
 
{

 
Intrinsics
.
checkNotNullParameter
(
input
,
 
"input"
);

 
byte
[]
 
bArr
 
=
 
new
 
byte
[
input
.
length
]
;

 
int
 
length
 
=
 
input
.
length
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
 
length
;
 
i
++
)
 
{

 
bArr
[
i
]
 
=
 
input
[
(
i
 
+
 
5
)
 
%
 
input
.
length
]
;

 
}

 
return
 
bArr
;

 
}

 
public
 
static
 
final
 
boolean
 
checker
(
String
 
input
)
 
{

 
Intrinsics
.
checkNotNullParameter
(
input
,
 
"input"
);

 
byte
[]
 
rounder
 
=
 
rounder
(
confuser
(
encoder
(
input
)));

 
byte
[]
 
bArr
 
=
 
{
-
89
,
 
96
,
 
102
,
 
118
,
 
-
89
,
 
-
122
,
 
103
,
 
-
103
,
 
-
125
,
 
-
95
,
 
114
,
 
117
,
 
-
116
,
 
-
102
,
 
114
,
 
-
115
,
 
-
125
,
 
108
,
 
110
,
 
118
,
 
-
91
,
 
-
83
,
 
101
,
 
-
115
,
 
-
116
,
 
-
114
,
 
124
,
 
114
,
 
-
123
,
 
-
87
,
 
-
87
,
 
-
114
,
 
121
,
 
108
,
 
124
,
 
-
114
};

 
if
 
(
rounder
.
length
 
!=
 
36
)
 
{

 
return
 
false
;

 
}

 
int
 
length
 
=
 
rounder
.
length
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
 
length
;
 
i
++
)
 
{

 
if
 
(
rounder
[
i
]
 
!=
 
bArr
[
i
]
)
 
{

 
return
 
false
;

 
}

 
}

 
return
 
true
;

 
}

}
```

整体的加密逻辑就是先base64编码，然后混淆以及循环移位了一下

直接写个脚本逆着回去解密即可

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

| import base64 arr = [ - 89 , 96 , 102 , 118 , - 89 , - 122 , 103 , - 103 , - 125 , - 95 , 114 , 117 , - 116 , - 102 , 114 , - 115 , - 125 , 108 , 110 , 118 , - 91 , - 83 , 101 , - 115 , - 116 , - 114 , 124 , 114 , - 123 , - 87 , - 87 , - 114 , 121 , 108 , 124 , - 114 ] ori = arr . copy () for i in range ( len ( arr )): ori [ i ] = arr [( i - 5 ) % len ( arr )] print ( ori ) for i in range ( len ( ori )): ori [ i ] = (((( ~ ori [ i ]) & 0xFF ) ^ 11 ) - 32 ) & 0xFF base64_str = bytes ( ori ) . decode () flag = base64 . b64decode ( base64_str ) print ( flag ) # b'flag{kotl1n_is_also_java}' |

```
import
 
base64

arr
 
=
 
[

 
-
89
,
 
96
,
 
102
,
 
118
,
 
-
89
,
 
-
122
,
 
103
,
 
-
103
,
 
-
125
,
 
-
95
,

 
114
,
 
117
,
 
-
116
,
 
-
102
,
 
114
,
 
-
115
,
 
-
125
,
 
108
,
 
110
,
 
118
,

 
-
91
,
 
-
83
,
 
101
,
 
-
115
,
 
-
116
,
 
-
114
,
 
124
,
 
114
,
 
-
123
,
 
-
87
,

 
-
87
,
 
-
114
,
 
121
,
 
108
,
 
124
,
 
-
114

]

ori
 
=
 
arr
.
copy
()

for
 
i
 
in
 
range
(
len
(
arr
)):

 
ori
[
i
]
 
=
 
arr
[(
i
 
-
 
5
)
 
%
 
len
(
arr
)]

print
(
ori
)

for
 
i
 
in
 
range
(
len
(
ori
)):

 
ori
[
i
]
 
=
 
((((
~
ori
[
i
])
 
&
 
0xFF
)
 
^
 
11
)
 
-
 
32
)
 
&
 
0xFF

base64_str
 
=
 
bytes
(
ori
)
.
decode
()

flag
 
=
 
base64
.
b64decode
(
base64_str
)

print
(
flag
)

# b'flag{kotl1n_is_also_java}'
```

### rand

附件给了个elf，IDA打开，定位到主函数

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 |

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
```

| __int64 __fastcall main ( int a1 , char ** a2 , char ** a3 ) { int cnt ; // ebp size_t len ; // r12 int idx1 ; // r13d int rand_num ; // eax char tmp ; // si __int64 idx2 ; // rax char * s ; // rbx cnt = 256 ; __isoc99_scanf ( & unk_2004 , str1 , a3 ); len = strlen ( str1 ); do { idx1 = rand () % ( int ) len ; rand_num = rand (); // 依次循环要生成2个随机数 tmp = str1 [ idx1 ]; // 因此256次循环生成的随机数总数是512 idx2 = rand_num % ( int ) len ; str1 [ idx1 ] = str1 [ idx2 ]; str1 [ idx2 ] = tmp ; -- cnt ; } while ( cnt ); s = str1 ; do * s ++ ^= rand (); // str1的长度是27，所以这里异或了27次 while ( s != & str1 [( unsigned int )( len - 1 ) + 1 ] ); if ( len == 27 && unk_4010 == * ( _OWORD * ) str1 && byte_401B == xmmword_406B ) puts ( "right !" ); else puts ( "wrong !" ); return 0 ; } |

```
__int64
 
__fastcall
 
main
(
int
 
a1
,
 
char
 
**
a2
,
 
char
 
**
a3
)

{

 
int
 
cnt
;
 
// ebp

 
size_t
 
len
;
 
// r12

 
int
 
idx1
;
 
// r13d

 
int
 
rand_num
;
 
// eax

 
char
 
tmp
;
 
// si

 
__int64
 
idx2
;
 
// rax

 
char
 
*
s
;
 
// rbx

 
cnt
 
=
 
256
;

 
__isoc99_scanf
(
&
unk_2004
,
 
str1
,
 
a3
);

 
len
 
=
 
strlen
(
str1
);

 
do

 
{

 
idx1
 
=
 
rand
()
 
%
 
(
int
)
len
;

 
rand_num
 
=
 
rand
();
 
// 依次循环要生成2个随机数

 
tmp
 
=
 
str1
[
idx1
];
 
// 因此256次循环生成的随机数总数是512

 
idx2
 
=
 
rand_num
 
%
 
(
int
)
len
;

 
str1
[
idx1
]
 
=
 
str1
[
idx2
];

 
str1
[
idx2
]
 
=
 
tmp
;

 
--
cnt
;

 
}

 
while
 
(
 
cnt
 
);

 
s
 
=
 
str1
;

 
do

 
*
s
++
 
^=
 
rand
();
 
// str1的长度是27，所以这里异或了27次

 
while
 
(
 
s
 
!=
 
&
str1
[(
unsigned
 
int
)(
len
 
-
 
1
)
 
+
 
1
]
 
);

 
if
 
(
 
len
 
==
 
27
 
&&
 
unk_4010
 
==
 
*
(
_OWORD
 
*
)
str1
 
&&
 
byte_401B
 
==
 
xmmword_406B
 
)

 
puts
(
"right !"
);

 
else

 
puts
(
"wrong !"
);

 
return
 
0
;

}
```

发现主要逻辑就是，每次随机生成两个下标，交换数组中这两个下标对应的元素，然后重复这个过程256次

交换完成后，再把每个元素异或一个随机数

只要rand出现了，要么是随机数的值域很小可以爆破，要么就是用srand限定了随机数的种子

只要rand出现了，要么是随机数的值域很小可以爆破，要么就是用srand限定了随机数的种子

可以在下面这个函数里找到生成随机数的seed

| 1 2 3 4 |

```
1

2

3

4
```

| void sub_10E0 () { srand ( 12345u ); } |

```
void
 
sub_10E0
()

{

 
srand
(
12345u
);

}
```

得到seed后，我们就可以得到整个随机数序列，从而根据这个序列逆向还原出原始数据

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

| #include <stdio.h> #include <stdlib.h> #include <algorithm> int rands [ 1000 ]; unsigned char ida_chars [] = { 0x5A , 0x66 , 0x86 , 0xCE , 0x46 , 0x23 , 0x75 , 0x30 , 0x18 , 0x6F , 0x5B , 0x7D , 0x4D , 0x4F , 0xF7 , 0xC4 , 0x4A , 0x0D , 0x45 , 0xAE , 0x36 , 0xEF , 0x6B , 0x81 , 0xC1 , 0x82 , 0x03 }; int main () { srand ( 12345 ); for ( int i = 0 ; i < 512 + 27 ; i ++ ) { rands [ i ] = rand (); } for ( int i = 0 ; i < 27 ; i ++ ) { ida_chars [ i ] ^= rands [ 512 + i ] & 0xFF ; // rand()返回的是一个32位整数 } for ( int i = 512 - 1 ; i >= 0 ; i -= 2 ) { int idx1 = rands [ i ] % 27 ; int idx2 = rands [ i - 1 ] % 27 ; std :: swap ( ida_chars [ idx1 ], ida_chars [ idx2 ]); } printf ( "%s \n " , ida_chars ); return 0 ; } // flag{there_1s_s0_many_rand} |

```
#include
 
<stdio.h>

#include
 
<stdlib.h>

#include
 
<algorithm>

int
 
rands
[
1000
];

unsigned
 
char
 
ida_chars
[]
 
=

 
{

 
0x5A
,
 
0x66
,
 
0x86
,
 
0xCE
,
 
0x46
,
 
0x23
,
 
0x75
,
 
0x30
,
 
0x18
,
 
0x6F
,

 
0x5B
,
 
0x7D
,
 
0x4D
,
 
0x4F
,
 
0xF7
,
 
0xC4
,
 
0x4A
,
 
0x0D
,
 
0x45
,
 
0xAE
,

 
0x36
,
 
0xEF
,
 
0x6B
,
 
0x81
,
 
0xC1
,
 
0x82
,
 
0x03
};

int
 
main
()

{

 
srand
(
12345
);

 
for
 
(
int
 
i
 
=
 
0
;
 
i
 
<
 
512
 
+
 
27
;
 
i
++
)

 
{

 
rands
[
i
]
 
=
 
rand
();

 
}

 
for
 
(
int
 
i
 
=
 
0
;
 
i
 
<
 
27
;
 
i
++
)

 
{

 
ida_chars
[
i
]
 
^=
 
rands
[
512
 
+
 
i
]
 
&
 
0xFF
;
 
// rand()返回的是一个32位整数

 
}

 
for
 
(
int
 
i
 
=
 
512
 
-
 
1
;
 
i
 
>=
 
0
;
 
i
 
-=
 
2
)

 
{

 
int
 
idx1
 
=
 
rands
[
i
]
 
%
 
27
;

 
int
 
idx2
 
=
 
rands
[
i
 
-
 
1
]
 
%
 
27
;

 
std
::
swap
(
ida_chars
[
idx1
],
 
ida_chars
[
idx2
]);

 
}

 
printf
(
"%s
\n
"
,
 
ida_chars
);

 
return
 
0
;

}

// flag{there_1s_s0_many_rand}
```

### ezCalculate

IDA打开，定位到加密逻辑

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 |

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
```

| int __fastcall main ( int argc , const char ** argv , const char ** envp ) { size_t v3 ; // r12 unsigned __int64 v4 ; // rdi size_t key_len ; // rbx size_t v6 ; // r8 unsigned __int64 v7 ; // rcx size_t v8 ; // r8 unsigned __int64 v9 ; // rcx __int64 i ; // rax char input [ 248 ]; // [rsp+20h] [rbp-F8h] BYREF _main ( argc , argv , envp ); scanf_constprop_0 ( & unk_14000C000 , input ); v3 = strlen ( input ); if ( ! v3 ) goto LABEL_17 ; v4 = 0 ; do { key_len = strlen ( key ); // "wwqessgxsddkaao123wms" input [ v4 ] += key [ v4 % key_len ]; // "wwqessgxsddkaao123wms" ++ v4 ; } while ( v3 != v4 ); v6 = strlen ( input ); if ( ! v6 ) goto LABEL_17 ; v7 = 0 ; do { input [ v7 ] ^= key [ v7 % key_len ]; // "wwqessgxsddkaao123wms" ++ v7 ; } while ( v6 != v7 ); v8 = strlen ( input ); if ( ! v8 ) goto LABEL_17 ; v9 = 0 ; do { input [ v9 ] -= key [ v9 % key_len ]; // "wwqessgxsddkaao123wms" ++ v9 ; } while ( v8 != v9 ); if ( strlen ( input ) == 21 ) { for ( i = 0 ; i != 21 ; ++ i ) { if ( input [ i ] != answer [ i ] ) { printf ( "wrong" ); return 0 ; } } printf ( "right" ); } else { LABEL_17 : printf ( "incorrect length" ); } return 0 ; } |

```
int
 
__fastcall
 
main
(
int
 
argc
,
 
const
 
char
 
**
argv
,
 
const
 
char
 
**
envp
)

{

 
size_t
 
v3
;
 
// r12

 
unsigned
 
__int64
 
v4
;
 
// rdi

 
size_t
 
key_len
;
 
// rbx

 
size_t
 
v6
;
 
// r8

 
unsigned
 
__int64
 
v7
;
 
// rcx

 
size_t
 
v8
;
 
// r8

 
unsigned
 
__int64
 
v9
;
 
// rcx

 
__int64
 
i
;
 
// rax

 
char
 
input
[
248
];
 
// [rsp+20h] [rbp-F8h] BYREF

 
_main
(
argc
,
 
argv
,
 
envp
);

 
scanf_constprop_0
(
&
unk_14000C000
,
 
input
);

 
v3
 
=
 
strlen
(
input
);

 
if
 
(
 
!
v3
 
)

 
goto
 
LABEL_17
;

 
v4
 
=
 
0
;

 
do

 
{

 
key_len
 
=
 
strlen
(
key
);
 
// "wwqessgxsddkaao123wms"

 
input
[
v4
]
 
+=
 
key
[
v4
 
%
 
key_len
];
 
// "wwqessgxsddkaao123wms"

 
++
v4
;

 
}

 
while
 
(
 
v3
 
!=
 
v4
 
);

 
v6
 
=
 
strlen
(
input
);

 
if
 
(
 
!
v6
 
)

 
goto
 
LABEL_17
;

 
v7
 
=
 
0
;

 
do

 
{

 
input
[
v7
]
 
^=
 
key
[
v7
 
%
 
key_len
];
 
// "wwqessgxsddkaao123wms"

 
++
v7
;

 
}

 
while
 
(
 
v6
 
!=
 
v7
 
);

 
v8
 
=
 
strlen
(
input
);

 
if
 
(
 
!
v8
 
)

 
goto
 
LABEL_17
;

 
v9
 
=
 
0
;

 
do

 
{

 
input
[
v9
]
 
-=
 
key
[
v9
 
%
 
key_len
];
 
// "wwqessgxsddkaao123wms"

 
++
v9
;

 
}

 
while
 
(
 
v8
 
!=
 
v9
 
);

 
if
 
(
 
strlen
(
input
)
 
==
 
21
 
)

 
{

 
for
 
(
 
i
 
=
 
0
;
 
i
 
!=
 
21
;
 
++
i
 
)

 
{

 
if
 
(
 
input
[
i
]
 
!=
 
answer
[
i
]
 
)

 
{

 
printf
(
"wrong"
);

 
return
 
0
;

 
}

 
}

 
printf
(
"right"
);

 
}

 
else

 
{

LABEL_17
:

 
printf
(
"incorrect length"
);

 
}

 
return
 
0
;

}
```

写个脚本逆向还原即可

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

| enc = [ 0x33 , 0x1d , 0x32 , 0x44 , 0x2a , 0x54 , 0x45 , 0x2c , 0x2e , 0x74 , 0x8c , 0x4b , 0x40 , 0x42 , 0x43 , 0x73 , 0x71 , 0x82 , 0x24 , 0x35 , 0x10 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 ] key = "wwqessgxsddkaao123wms" for i in range ( len ( enc )): enc [ i ] = ( enc [ i ] + ord ( key [ i % len ( key )])) & 0xFF for i in range ( len ( enc )): enc [ i ] = ( enc [ i ] ^ ord ( key [ i % len ( key )])) & 0xFF for i in range ( len ( enc )): enc [ i ] = ( enc [ i ] - ord ( key [ i % len ( key )])) & 0xFF print ( bytes ( enc )) # b'flag{Add_X0r_and_Sub}' |

```
enc
 
=
 
[
0x33
,
0x1d
,
0x32
,
0x44
,
0x2a
,
0x54
,
0x45
,
0x2c
,
0x2e
,
0x74
,
0x8c
,
0x4b
,
0x40
,
0x42
,
0x43
,
0x73
,
0x71
,
0x82
,
0x24
,
0x35
,
0x10
,
0x00
,
0x00
,
0x00
,
0x00
,
0x00
,
0x00
,
0x00
,
0x00
,
0x00
,
0x00
,
0x00
]

key
 
=
 
"wwqessgxsddkaao123wms"

for
 
i
 
in
 
range
(
len
(
enc
)):

 
enc
[
i
]
 
=
 
(
enc
[
i
]
 
+
 
ord
(
key
[
i
 
%
 
len
(
key
)]))
 
&
 
0xFF

for
 
i
 
in
 
range
(
len
(
enc
)):

 
enc
[
i
]
 
=
 
(
enc
[
i
]
 
^
 
ord
(
key
[
i
 
%
 
len
(
key
)]))
 
&
 
0xFF

for
 
i
 
in
 
range
(
len
(
enc
)):

 
enc
[
i
]
 
=
 
(
enc
[
i
]
 
-
 
ord
(
key
[
i
 
%
 
len
(
key
)]))
 
&
 
0xFF

print
(
bytes
(
enc
))

# b'flag{Add_X0r_and_Sub}'
```

### ezCSharp

C#写的一个exe，用dnSpy打开，定位到主函数

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 |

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
```

| using System ; // Token: 0x02000004 RID: 4 internal class Program { // Token: 0x06000004 RID: 4 RVA: 0x0000206C File Offset: 0x0000026C private static void Main () { Console . WriteLine ( "Find the program entry point(main)" ); Console . WriteLine ( "(Press Enter to continue...)" ); Console . ReadLine (); EncodedFlagAttribute encodedFlagAttribute = ( EncodedFlagAttribute ) Attribute . GetCustomAttribute ( typeof ( FlagContainer ), typeof ( EncodedFlagAttribute )); string text = Program . DecodeFlag ( encodedFlagAttribute . EncodedValue ); Console . WriteLine ( "Program execution complete. Press any key to exit..." ); Console . ReadKey (); } // Token: 0x06000005 RID: 5 RVA: 0x000020D4 File Offset: 0x000002D4 private static string DecodeFlag ( string encoded ) { char [] array = encoded . ToCharArray (); for ( int i = 0 ; i < array . Length ; i ++) { char c = array [ i ]; char c2 = c ; if ( c2 != '!' ) { switch ( c2 ) { case 'a' : array [ i ] = 'z' ; break ; case 'b' : case 'c' : ... case 'y' : case 'z' : array [ i ] -= '\ u0001 ' ; break ; } } else { array [ i ] = '_' ; } } return new string ( array ); } // Token: 0x04000002 RID: 2 private static volatile string [] __hints = new string [] { "Locate the 'FlagContainer' class in the Program Resource Manager" , "Submit in format: flag{xxxx}" }; } |

```
using
 
System
;

// Token: 0x02000004 RID: 4

internal
 
class
 
Program

{

 
// Token: 0x06000004 RID: 4 RVA: 0x0000206C File Offset: 0x0000026C

 
private
 
static
 
void
 
Main
()

 
{

 
Console
.
WriteLine
(
"Find the program entry point(main)"
);

 
Console
.
WriteLine
(
"(Press Enter to continue...)"
);

 
Console
.
ReadLine
();

 
EncodedFlagAttribute
 
encodedFlagAttribute
 
=
 
(
EncodedFlagAttribute
)
Attribute
.
GetCustomAttribute
(
typeof
(
FlagContainer
),
 
typeof
(
EncodedFlagAttribute
));

 
string
 
text
 
=
 
Program
.
DecodeFlag
(
encodedFlagAttribute
.
EncodedValue
);

 
Console
.
WriteLine
(
"Program execution complete. Press any key to exit..."
);

 
Console
.
ReadKey
();

 
}

 
// Token: 0x06000005 RID: 5 RVA: 0x000020D4 File Offset: 0x000002D4

 
private
 
static
 
string
 
DecodeFlag
(
string
 
encoded
)

 
{

 
char
[]
 
array
 
=
 
encoded
.
ToCharArray
();

 
for
 
(
int
 
i
 
=
 
0
;
 
i
 
<
 
array
.
Length
;
 
i
++)

 
{

 
char
 
c
 
=
 
array
[
i
];

 
char
 
c2
 
=
 
c
;

 
if
 
(
c2
 
!=
 
'!'
)

 
{

 
switch
 
(
c2
)

 
{

 
case
 
'a'
:

 
array
[
i
]
 
=
 
'z'
;

 
break
;

 
case
 
'b'
:

 
case
 
'c'
:

 
...

 
case
 
'y'
:

 
case
 
'z'
:

 
array
[
i
]
 
-=
 
'\
u0001
'
;

 
break
;

 
}

 
}

 
else

 
{

 
array
[
i
]
 
=
 
'_'
;

 
}

 
}

 
return
 
new
 
string
(
array
);

 
}

 
// Token: 0x04000002 RID: 2

 
private
 
static
 
volatile
 
string
[]
 
__hints
 
=
 
new
 
string
[]

 
{

 
"Locate the 'FlagContainer' class in the Program Resource Manager"
,

 
"Submit in format: flag{xxxx}"

 
};

}
```

大致的逻辑就是b-z所有字符减1，a变成z，其实就是偏移量为-1的凯撒加密

点击 FlagContainer ，可以看到密文

| 1 |

```
1
```

| [EncodedFlag("D1ucj0u!tqjwf!fohjoffsjoh!xj!epspqz!ju!gvo!2025")] |

```
[EncodedFlag("D1ucj0u!tqjwf!fohjoffsjoh!xj!epspqz!ju!gvo!2025")]
```

写个脚本解密即可

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 |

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
```

| enc = "D1ucj0u!tqjwf!fohjoffsjoh!xj!epspqz!ju!gvo!2025" def caesar_decrypt ( ciphertext , shift ): decrypted = "" for char in ciphertext : if char . isalpha (): offset = 65 if char . isupper () else 97 decrypted += chr (( ord ( char ) - offset + shift ) % 26 + offset ) elif char . isdigit (): decrypted += char else : decrypted += '_' return decrypted print ( caesar_decrypt ( enc , - 1 )) # C1tbi0t_spive_engineering_wi_doropy_it_fun_2025 |

```
enc
 
=
 
"D1ucj0u!tqjwf!fohjoffsjoh!xj!epspqz!ju!gvo!2025"

def
 
caesar_decrypt
(
ciphertext
,
 
shift
):

 
decrypted
 
=
 
""

 
for
 
char
 
in
 
ciphertext
:

 
if
 
char
.
isalpha
():

 
offset
 
=
 
65
 
if
 
char
.
isupper
()
 
else
 
97

 
decrypted
 
+=
 
chr
((
ord
(
char
)
 
-
 
offset
 
+
 
shift
)
 
%
 
26
 
+
 
offset
)

 
elif
 
char
.
isdigit
():

 
decrypted
 
+=
 
char

 
else
:

 
decrypted
 
+=
 
'_'

 
return
 
decrypted

print
(
caesar_decrypt
(
enc
,
 
-
1
))

# C1tbi0t_spive_engineering_wi_doropy_it_fun_2025
```

### PlzDebugMe

加密算法就是个简答的异或，但是需要动调去获取sub_401656()函数返回的密钥

| 1 2 3 4 |

```
1

2

3

4
```

| int __cdecl sub_40167D ( unsigned __int8 a1 ) { return ( unsigned __int8 ) sub_401656 () ^ a1 ; } |

```
int
 
__cdecl
 
sub_40167D
(
unsigned
 
__int8
 
a1
)

{

 
return
 
(
unsigned
 
__int8
)
sub_401656
()
 
^
 
a1
;

}
```

并且因为程序是逐字节进行比较，一旦比不上就会 return 0 退出程序

因此为了能一口气动态出所有的密钥，我们可以把 return 0 给 NOP 了

然后在下面异或的这行下断点动调，记录每次寄存器 al 的值即可

| 1 |

```
1
```

| . text : 0040168 E 008 30 45 FC xor [ ebp + var_4 ], al |

```
.
text
:
0040168
E
 
008
 
30
 
45
 
FC
 
xor
 
[
ebp
+
var_4
],
 
al
```

动调出所有的密钥后，写个脚本异或即可得到flag

| 1 2 3 4 5 6 |

```
1

2

3

4

5

6
```

| data = [ 0x5b , 0x50 , 0xa1 , 0x25 , 0x84 , 0x8e , 0x61 , 0xc4 , 0x6b , 0xbb , 0xae , 0x5 , 0xb , 0xc6 , 0x3d , 0x42 , 0x5a , 0xfb , 0xc1 , 0xc9 , 0x4e , 0xe9 , 0x8d , 0x50 , 0x91 , 0x87 , 0x87 , 0x24 , 0xad , 0xaf , 0xd5 , 0x36 ] num = [ 0x3D , 0x3C , 0xC0 , 0x42 , 0xFF , 0XD7 , 0x51 , 0xb1 , 0x34 , 0xf0 , 0xc0 , 0x35 , 0x7c , 0x99 , 0x75 , 0x72 , 0x2d , 0xa4 , 0xb5 , 0xf9 , 0x11 , 0xad , 0xbe , 0x32 , 0xe4 , 0xe0 , 0xa6 , 0x5 , 0x8c , 0x8e , 0xf4 , 0x4b ] for i in range ( len ( data )): print ( chr (( data [ i ] ^ num [ i ]) & 0xff ), end = '' ) # flag{Y0u_Kn0w_H0w_t0_D3bug!!!!!} |

```
data
=
[
0x5b
,
0x50
,
0xa1
,
0x25
,
0x84
,
0x8e
,
0x61
,
0xc4
,
0x6b
,
0xbb
,
0xae
,
0x5
,
0xb
,
0xc6
,
0x3d
,
0x42
,
0x5a
,
0xfb
,
0xc1
,
0xc9
,
0x4e
,
0xe9
,
0x8d
,
0x50
,
0x91
,
0x87
,
0x87
,
0x24
,
0xad
,
0xaf
,
0xd5
,
0x36
]

num
=
[
0x3D
,
0x3C
,
0xC0
,
0x42
,
0xFF
,
0XD7
,
0x51
,
0xb1
,
0x34
,
0xf0
,
0xc0
,
0x35
,
0x7c
,
0x99
,
0x75
,
0x72
,
0x2d
,
0xa4
,
0xb5
,
0xf9
,

 
0x11
,
0xad
,
0xbe
,
0x32
,
0xe4
,
0xe0
,
0xa6
,
0x5
,
0x8c
,
0x8e
,
0xf4
,
0x4b
]

for
 
i
 
in
 
range
(
len
(
data
)):

 
print
(
chr
((
data
[
i
]
^
num
[
i
])
 
&
 
0xff
),
 
end
=
''
)

 
# flag{Y0u_Kn0w_H0w_t0_D3bug!!!!!}
```

### Flowers

去花指令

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

| int __fastcall main ( int argc , const char ** argv , const char ** envp ) { int v3 ; // kr00_4 unsigned int i_1 ; // [rsp+30h] [rbp-10h] int k ; // [rsp+34h] [rbp-Ch] int j ; // [rsp+38h] [rbp-8h] unsigned int i ; // [rsp+3Ch] [rbp-4h] _main ( argc , argv , envp ); printf ( "you may need to remove junk code \n " ); printf ( "flag start with flag{ \n " ); scanf ( "%s" , input ); if ( ( len ( input ) & 3 ) != 0 ) { i_1 = 4 - ( int ) len ( input ) % 4 ; for ( i = 0 ; i < i_1 ; ++ i ) * ( _WORD * ) & input [ strlen ( input )] = 35 ; } v3 = len ( input ); for ( j = 0 ; j < v3 / 4 ; ++ j ) (( void ( __fastcall * )( char * , void * )) enc )( & input [ 8 * j ], & _data_start__ ); if ( ( unsigned int ) len ( input ) == 48 ) { for ( k = 0 ; k <= 47 ; ++ k ) { if ( input [ k ] != ans [ k ] ) goto LABEL_14 ; } printf ( "right \n " ); return 0 ; } else { LABEL_14 : printf ( "wrong \n " ); return 0 ; } } |

```
int
 
__fastcall
 
main
(
int
 
argc
,
 
const
 
char
 
**
argv
,
 
const
 
char
 
**
envp
)

{

 
int
 
v3
;
 
// kr00_4

 
unsigned
 
int
 
i_1
;
 
// [rsp+30h] [rbp-10h]

 
int
 
k
;
 
// [rsp+34h] [rbp-Ch]

 
int
 
j
;
 
// [rsp+38h] [rbp-8h]

 
unsigned
 
int
 
i
;
 
// [rsp+3Ch] [rbp-4h]

 
_main
(
argc
,
 
argv
,
 
envp
);

 
printf
(
"you may need to remove junk code
\n
"
);

 
printf
(
"flag start with flag{
\n
"
);

 
scanf
(
"%s"
,
 
input
);

 
if
 
(
 
(
len
(
input
)
 
&
 
3
)
 
!=
 
0
 
)

 
{

 
i_1
 
=
 
4
 
-
 
(
int
)
len
(
input
)
 
%
 
4
;

 
for
 
(
 
i
 
=
 
0
;
 
i
 
<
 
i_1
;
 
++
i
 
)

 
*
(
_WORD
 
*
)
&
input
[
strlen
(
input
)]
 
=
 
35
;

 
}

 
v3
 
=
 
len
(
input
);

 
for
 
(
 
j
 
=
 
0
;
 
j
 
<
 
v3
 
/
 
4
;
 
++
j
 
)

 
((
void
 
(
__fastcall
 
*
)(
char
 
*
,
 
void
 
*
))
enc
)(
&
input
[
8
 
*
 
j
],
 
&
_data_start__
);

 
if
 
(
 
(
unsigned
 
int
)
len
(
input
)
 
==
 
48
 
)

 
{

 
for
 
(
 
k
 
=
 
0
;
 
k
 
<=
 
47
;
 
++
k
 
)

 
{

 
if
 
(
 
input
[
k
]
 
!=
 
ans
[
k
]
 
)

 
goto
 
LABEL_14
;

 
}

 
printf
(
"right
\n
"
);

 
return
 
0
;

 
}

 
else

 
{

LABEL_14
:

 
printf
(
"wrong
\n
"
);

 
return
 
0
;

 
}

}
```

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

| __int64 __fastcall enc ( unsigned int * v , _DWORD * key ) { __int64 result ; // rax int i ; // [rsp+10h] [rbp-10h] unsigned int r ; // [rsp+14h] [rbp-Ch] unsigned int l ; // [rsp+18h] [rbp-8h] int sum ; // [rsp+1Ch] [rbp-4h] sum = 0 ; l = * v ; result = v [ 1 ]; r = v [ 1 ]; for ( i = 0 ; i <= 31 ; ++ i ) { // 其实就是标准的TEA加密，改了个delta l += ( r + sum ) ^ ( 16 * r + * key ) ^ (( r >> 5 ) + key [ 1 ]); sum += 0x114514 ; // delta = 0x114514 result = ( l + sum ) ^ ( 16 * l + key [ 2 ]) ^ (( l >> 5 ) + key [ 3 ]); r += result ; } return result ; } |

```
__int64
 
__fastcall
 
enc
(
unsigned
 
int
 
*
v
,
 
_DWORD
 
*
key
)

{

 
__int64
 
result
;
 
// rax

 
int
 
i
;
 
// [rsp+10h] [rbp-10h]

 
unsigned
 
int
 
r
;
 
// [rsp+14h] [rbp-Ch]

 
unsigned
 
int
 
l
;
 
// [rsp+18h] [rbp-8h]

 
int
 
sum
;
 
// [rsp+1Ch] [rbp-4h]

 
sum
 
=
 
0
;

 
l
 
=
 
*
v
;

 
result
 
=
 
v
[
1
];

 
r
 
=
 
v
[
1
];

 
for
 
(
 
i
 
=
 
0
;
 
i
 
<=
 
31
;
 
++
i
 
)

 
{

 
// 其实就是标准的TEA加密，改了个delta

 
l
 
+=
 
(
r
 
+
 
sum
)
 
^
 
(
16
 
*
 
r
 
+
 
*
key
)
 
^
 
((
r
 
>>
 
5
)
 
+
 
key
[
1
]);

 
sum
 
+=
 
0x114514
;
 
// delta = 0x114514

 
result
 
=
 
(
l
 
+
 
sum
)
 
^
 
(
16
 
*
 
l
 
+
 
key
[
2
])
 
^
 
((
l
 
>>
 
5
)
 
+
 
key
[
3
]);

 
r
 
+=
 
result
;

 
}

 
return
 
result
;

}
```

发现是个 TEA 加密，delta = 0x114514，对照着写个解密脚本即可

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

| #include <stdio.h> #include <cstdint> using namespace std ; void teaDecrypt ( uint32_t * v , uint32_t * k ) { uint32_t sum = 0 , v0 = v [ 0 ], v1 = v [ 1 ]; uint32_t delta = 0x114514 ; sum = delta * 32 ; for ( int i = 0 ; i < 32 ; i ++ ) { v1 -= (( v0 << 4 ) + k [ 2 ]) ^ ( v0 + sum ) ^ (( v0 >> 5 ) + k [ 3 ]); sum -= delta ; v0 -= (( v1 << 4 ) + k [ 0 ]) ^ ( v1 + sum ) ^ (( v1 >> 5 ) + k [ 1 ]); } v [ 0 ] = v0 ; v [ 1 ] = v1 ; } unsigned char ans [ 64 ] = { 0xA5 , 0x15 , 0xA2 , 0x47 , 0x31 , 0x1C , 0x8F , 0xDB , 0x13 , 0xBF , 0x6A , 0x91 , 0x2F , 0x12 , 0x25 , 0xDE , 0x49 , 0x26 , 0xF5 , 0x66 , 0x55 , 0x0E , 0x9B , 0x4E , 0xDF , 0x19 , 0x52 , 0x3D , 0x88 , 0x63 , 0xB6 , 0xCF , 0xDF , 0x19 , 0x52 , 0x3D , 0x88 , 0x63 , 0xB6 , 0xCF , 0xDF , 0x19 , 0x52 , 0x3D , 0x88 , 0x63 , 0xB6 , 0xCF , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 , 0x00 }; int main () { uint32_t key [ 4 ] = { 0x01234567 , 0x89ABCDEF , 0xFEDCBA98 , 0x76543210 }; for ( int i = 0 ; i < 64 ; i += 8 ){ teaDecrypt (( uint32_t * )( ans + i ), key ); } for ( int i = 0 ; i < 64 ; i ++ ){ printf ( "%c" , ans [ i ]); } return 0 ; } // flag{aCupOf_FlowerTea} |

```
#include
 
<stdio.h>

#include
 
<cstdint>

using
 
namespace
 
std
;

void
 
teaDecrypt
(
uint32_t
 
*
v
,
 
uint32_t
 
*
k
)

{

 
uint32_t
 
sum
 
=
 
0
,
 
v0
 
=
 
v
[
0
],
 
v1
 
=
 
v
[
1
];

 
uint32_t
 
delta
 
=
 
0x114514
;

 
sum
 
=
 
delta
 
*
 
32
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
 
32
;
 
i
++
)

 
{

 
v1
 
-=
 
((
v0
 
<<
 
4
)
 
+
 
k
[
2
])
 
^
 
(
v0
 
+
 
sum
)
 
^
 
((
v0
 
>>
 
5
)
 
+
 
k
[
3
]);

 
sum
 
-=
 
delta
;

 
v0
 
-=
 
((
v1
 
<<
 
4
)
 
+
 
k
[
0
])
 
^
 
(
v1
 
+
 
sum
)
 
^
 
((
v1
 
>>
 
5
)
 
+
 
k
[
1
]);

 
}

 
v
[
0
]
 
=
 
v0
;

 
v
[
1
]
 
=
 
v1
;

}

unsigned
 
char
 
ans
[
64
]
 
=
 
{

 
0xA5
,
 
0x15
,
 
0xA2
,
 
0x47
,
 
0x31
,
 
0x1C
,
 
0x8F
,
 
0xDB
,
 
0x13
,
 
0xBF
,
 
0x6A
,

 
0x91
,
 
0x2F
,
 
0x12
,
 
0x25
,
 
0xDE
,
 
0x49
,
 
0x26
,
 
0xF5
,
 
0x66
,
 
0x55
,
 
0x0E
,

 
0x9B
,
 
0x4E
,
 
0xDF
,
 
0x19
,
 
0x52
,
 
0x3D
,
 
0x88
,
 
0x63
,
 
0xB6
,
 
0xCF
,
 
0xDF
,

 
0x19
,
 
0x52
,
 
0x3D
,
 
0x88
,
 
0x63
,
 
0xB6
,
 
0xCF
,
 
0xDF
,
 
0x19
,
 
0x52
,
 
0x3D
,

 
0x88
,
 
0x63
,
 
0xB6
,
 
0xCF
,
 
0x00
,
 
0x00
,
 
0x00
,
 
0x00
,
 
0x00
,
 
0x00
,
 
0x00
,

 
0x00
,
 
0x00
,
 
0x00
,
 
0x00
,
 
0x00
,
 
0x00
,
 
0x00
,
 
0x00
,
 
0x00
};

int
 
main
()

{

 
uint32_t
 
key
[
4
]
 
=
 
{
0x01234567
,
 
0x89ABCDEF
,
 
0xFEDCBA98
,
 
0x76543210
};

 
for
 
(
int
 
i
 
=
 
0
;
 
i
 
<
 
64
;
 
i
 
+=
 
8
){

 
teaDecrypt
((
uint32_t
 
*
)(
ans
 
+
 
i
),
 
key
);

 
}

 
for
 
(
int
 
i
 
=
 
0
;
 
i
 
<
 
64
;
 
i
++
){

 
printf
(
"%c"
,
 
ans
[
i
]);

 
}
 

 
return
 
0
;

}

// flag{aCupOf_FlowerTea}
```

### base

IDA打开

| 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 |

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
```

| __int64 __fastcall main ( int argc , char ** argv ) { const char * encoded_message ; // [rsp+20h] [rbp-20h] const char * encoded_user_alphabet ; // [rsp+28h] [rbp-18h] char * user_plaintext ; // [rsp+30h] [rbp-10h] char * user_alphabet ; // [rsp+38h] [rbp-8h] _main (); if ( argc != 3 ) { printf ( & Format , * argv ); printf ( & Format_ , * argv ); return 1 ; } user_alphabet = argv [ 1 ]; user_plaintext = argv [ 2 ]; printf ( & Format__0 , user_alphabet ); printf ( & Format__1 , user_plaintext ); if ( strlen ( user_alphabet ) != 64 ) { puts_0 ( & Buffer ); return 1 ; } encoded_user_alphabet = base58_encode_str ( user_alphabet ); if ( ! encoded_user_alphabet ) { puts_0 ( & Buffer_ ); return 1 ; } puts_0 ( & Buffer__0 ); if ( ! strcmp ( encoded_user_alphabet , _data_start__ ) ) // "2wvnsjrESxyfytuhEwqChbLLZRtA4VLhf5HgrKNRR3jYZGgyd1XHEhypTQ8b546txjJx7wHgJaJw2mBxbDtS8dCS" { puts_0 ( & Buffer__1 ); puts_0 ( & Buffer__2 ); encoded_message = |

```
__int64
 
__fastcall
 
main
(
int
 
argc
,
 
char
 
**
argv
)

{

 
const
 
char
 
*
encoded_message
;
 
// [rsp+20h] [rbp-20h]

 
const
 
char
 
*
encoded_user_alphabet
;
 
// [rsp+28h] [rbp-18h]

 
char
 
*
user_plaintext
;
 
// [rsp+30h] [rbp-10h]

 
char
 
*
user_alphabet
;
 
// [rsp+38h] [rbp-8h]

 
_main
();

 
if
 
(
 
argc
 
!=
 
3
 
)

 
{

 
printf
(
&
Format
,
 
*
argv
);

 
printf
(
&
Format_
,
 
*
argv
);

 
return
 
1
;

 
}

 
user_alphabet
 
=
 
argv
[
1
];

 
user_plaintext
 
=
 
argv
[
2
];

 
printf
(
&
Format__0
,
 
user_alphabet
);

 
printf
(
&
Format__1
,
 
user_plaintext
);

 
if
 
(
 
strlen
(
user_alphabet
)
 
!=
 
64
 
)

 
{

 
puts_0
(
&
Buffer
);

 
return
 
1
;

 
}

 
encoded_user_alphabet
 
=
 
base58_encode_str
(
user_alphabet
);

 
if
 
(
 
!
encoded_user_alphabet
 
)

 
{

 
puts_0
(
&
Buffer_
);

 
return
 
1
;

 
}

 
puts_0
(
&
Buffer__0
);

 
if
 
(
 
!
strcmp
(
encoded_user_alphabet
,
 
_data_start__
)
 
)
// "2wvnsjrESxyfytuhEwqChbLLZRtA4VLhf5HgrKNRR3jYZGgyd1XHEhypTQ8b546txjJx7wHgJaJw2mBxbDtS8dCS"

 
{

 
puts_0
(
&
Buffer__1
);

 
puts_0
(
&
Buffer__2
);

 
encoded_message
 
=
```
