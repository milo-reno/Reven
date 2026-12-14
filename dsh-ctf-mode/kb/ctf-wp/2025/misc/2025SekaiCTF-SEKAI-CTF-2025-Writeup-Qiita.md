<!-- 来源：https://qiita.com/naokiwa/items/885087f8f97e1d9225ce ｜ 抓取：2026-10-13 18:03 ｜ 发布：2025-08-23 -->
# SEKAI CTF 2025 Writeup - Qiita

> 赛事：2025SekaiCTF ｜ 方向：misc ｜ 原文：https://qiita.com/naokiwa/items/885087f8f97e1d9225ce
> 发布日期：2025-08-23 ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

More than 1 year has passed since last update.

# SEKAI CTF 2025 Writeup

CTF

writeup

sekaictf

# はじめに

チェックしていませんでしたが、 CTFTime を見ていたら開催中だったので参加してみました。 Reverse Engineeringの "Sekai Bank - Signature" だけ解けたのでWriteupを書いておきます。 Binary Exploitaionの "speedpwn 2" はtcache_perthread構造体を書き換えてlibcアドレスをリークさせるのだろうと思っていろいろと試しましたが、うまくいきませんでした。

## 開催概要

言語: 英語

形式: Jeopardy（オンライン）

開催日時: 16 Aug 2025, 10:00 – 18 Aug 2025, 10:00 (UTC+09:00)

https://2025.ctf.sekai.team/ https://github.com/project-sekai-ctf/sekaictf-2025/tree/main

## 使用環境

Windows11 24H2 （ホスト）

VirtualBox 7.0

Ghidra 11.2.1

Ubuntu 24.04.3 LTS （ゲスト）

Python 3.12.3 + pwntools 4.12.0

gdb 15.0.50.20240403-git + pwndbg 2025.04.18

Android Studio Narwhal Feature Drop | 2025.1.2

jadx 1.5.2

## 感想

1問解けて、1054チーム中526位でした。もう1問くらいは解きたかった。 勉強になりそうな問題が多そうなので、来年はしっかりと時間を取って参加したいと思います。

## 目次

Reverse Engineering Sekai Bank - Signature (Easy / 100 pt / 215 solves)

Sekai Bank - Signature (Easy / 100 pt / 215 solves)

# Sekai Bank - Signature

エミューレーターで起動すると上記のようなログイン画面が出ます。 必要になると思ってエミュレーターとfridaをインストールしましたが、結果としては静的解析だけで解けました。

配布されたSekaiBank.apkを展開すると、classes.dexとclasses2.dexがありますが、jadxで確認するとcom.sekai.bankパッケージはclasses2.dexの方に入っています。 ログイン認証の処理を探してみると、 auth/login というAPIを使ってサーバ側に問い合わせているのがわかりますが、その他のAPIとして flag というものも定義されています。

サーバーにAPIにリクエストを投げてみると、X-Signatureヘッダーが必要と言われます。

```
$ curl -X POST "https://sekaibank-api.chals.sekai.team/api/flag" -H "Content-Type: application/json" -d '{"key":"VALUE"}'
{"success":false,"error":"X-Signature header is required"}
```

X-Signatureの値を設定している処理を探すと、com.sekai.bank.network.ApiClientに以下のような処理があります。

```
@Override
 
// okhttp3.Interceptor

 
public
 
Response
 
intercept
(
Interceptor
.
Chain
 
chain
)
 
throws
 
IOException
 
{

 
Request
 
request
 
=
 
chain
.
request
();

 
try
 
{

 
return
 
chain
.
proceed
(
request
.
newBuilder
().
header
(
"X-Signature"
,
 
generateSignature
(
request
)).
build
());

 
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
ApiClient
.
TAG
,
 
"Failed to generate signature: "
 
+
 
e
.
getMessage
());

 
return
 
chain
.
proceed
(
request
);

 
}

 
}

 
private
 
String
 
generateSignature
(
Request
 
request
)
 
throws
 
GeneralSecurityException
,
 
PackageManager
.
NameNotFoundException
,
 
IOException
 
{

 
Signature
[]
 
signingCertificateHistory
;

 
String
 
str
 
=
 
request
.
method
()
 
+
 
"/api"
.
concat
(
getEndpointPath
(
request
))
 
+
 
getRequestBodyAsString
(
request
);

 
SekaiApplication
 
sekaiApplication
 
=
 
SekaiApplication
.
getInstance
();

 
PackageManager
 
packageManager
 
=
 
sekaiApplication
.
getPackageManager
();

 
String
 
packageName
 
=
 
sekaiApplication
.
getPackageName
();

 
try
 
{

 
if
 
(
Build
.
VERSION
.
SDK_INT
 
>=
 
28
)
 
{

 
PackageInfo
 
packageInfo
 
=
 
packageManager
.
getPackageInfo
(
packageName
,
 
134217728
);

 
SigningInfo
 
signingInfo
 
=
 
packageInfo
.
signingInfo
;

 
if
 
(
signingInfo
 
!=
 
null
)
 
{

 
if
 
(
signingInfo
.
hasMultipleSigners
())
 
{

 
signingCertificateHistory
 
=
 
signingInfo
.
getApkContentsSigners
();

 
}
 
else
 
{

 
signingCertificateHistory
 
=
 
signingInfo
.
getSigningCertificateHistory
();

 
}

 
}
 
else
 
{

 
signingCertificateHistory
 
=
 
packageInfo
.
signatures
;

 
}

 
}
 
else
 
{

 
signingCertificateHistory
 
=
 
packageManager
.
getPackageInfo
(
packageName
,
 
64
).
signatures
;

 
}

 
if
 
(
signingCertificateHistory
 
!=
 
null
 
&&
 
signingCertificateHistory
.
length
 
>
 
0
)
 
{

 
MessageDigest
 
messageDigest
 
=
 
MessageDigest
.
getInstance
(
"SHA-256"
);

 
for
 
(
Signature
 
signature
 
:
 
signingCertificateHistory
)
 
{

 
messageDigest
.
update
(
signature
.
toByteArray
());

 
}

 
return
 
calculateHMAC
(
str
,
 
messageDigest
.
digest
());

 
}

 
throw
 
new
 
GeneralSecurityException
(
"No app signature found"
);

 
}
 
catch
 
(
PackageManager
.
NameNotFoundException
 
|
 
NoSuchAlgorithmException
 
e
)
 
{

 
throw
 
new
 
GeneralSecurityException
(
"Unable to extract app signature"
,
 
e
);

 
}

 
}

 
private
 
String
 
calculateHMAC
(
String
 
str
,
 
byte
[]
 
bArr
)
 
throws
 
IllegalStateException
,
 
GeneralSecurityException
 
{

 
Mac
 
mac
 
=
 
Mac
.
getInstance
(
"HmacSHA256"
);

 
mac
.
init
(
new
 
SecretKeySpec
(
bArr
,
 
"HmacSHA256"
));

 
byte
[]
 
bArrDoFinal
 
=
 
mac
.
doFinal
(
str
.
getBytes
(
StandardCharsets
.
UTF_8
));

 
StringBuilder
 
sb
 
=
 
new
 
StringBuilder
();

 
for
 
(
byte
 
b
 
:
 
bArrDoFinal
)
 
{

 
String
 
hexString
 
=
 
Integer
.
toHexString
(
b
 
&
 
UByte
.
MAX_VALUE
);

 
if
 
(
hexString
.
length
()
 
==
 
1
)
 
{

 
sb
.
append
(
'0'
);

 
}

 
sb
.
append
(
hexString
);

 
}

 
return
 
sb
.
toString
().
toLowerCase
();

 
}
```

String str = request.method() + "/api".concat(getEndpointPath(request)) + getRequestBodyAsString(request); で定義された文字列から calculateHMAC(str, messageDigest.digest()); でSHA-256のHMACを計算しています。

strの最後にリクエストボディの内容が必要になりますが、リクエストのモデルが以下のようになっているため、 {"unmask_flag":true} になると予想します。

```
package
 
com.sekai.bank.models.requests
;

/* loaded from: C:\Users\user\Desktop\SekaiBank\classes2.dex */

public
 
class
 
FlagRequest
 
{

 
private
 
boolean
 
unmask_flag
;

 
public
 
FlagRequest
(
boolean
 
z
)
 
{

 
this
.
unmask_flag
 
=
 
z
;

 
}

 
public
 
boolean
 
getUnmaskFlag
()
 
{

 
return
 
this
.
unmask_flag
;

 
}

 
public
 
void
 
setUnmaskFlag
(
boolean
 
z
)
 
{

 
this
.
unmask_flag
 
=
 
z
;

 
}

}
```

HMACのキーはsigningInfo.getSigningCertificateHistory()でAPKファイルの署名証明書情報を取得しています。

```
$ apksigner verify --print-certs SekaiBank.apk
Signer #1 certificate DN: C=ID, ST=Bali, L=Indonesia, O=HYPERHUG, OU=Development, CN=Aimar S. Adhitya
Signer #1 certificate SHA-256 digest: 3f3cf8830acc96530d5564317fe480ab581dfc55ec8fe55e67dddbe1fdb605be
Signer #1 certificate SHA-1 digest: 2c9760ee9615adabdee0e228aed91e3d4ebdebdf
Signer #1 certificate MD5 digest: fcab4af1f7411b4ba70ec2fa915dee8e
```

上記を元に、X-Signatureを計算する処理は以下のようになります。

```
import
 
hmac
,
 
hashlib

METHOD
 
=
 
"
POST
"

PATH
 
=
 
"
/flag
"

body_str
=
'
{
"
unmask_flag
"
:true}
'

str
 
=
 
METHOD
 
+
 
"
/api
"
 
+
 
PATH
 
+
 
body_str

FPRINT_HEX
 
=
 
"
3f3cf8830acc96530d5564317fe480ab581dfc55ec8fe55e67dddbe1fdb605be
"

key
 
=
 
bytes
.
fromhex
(
FPRINT_HEX
)

sig
 
=
 
hmac
.
new
(
key
,
 
str
.
encode
(
"
utf-8
"
),
 
hashlib
.
sha256
).
hexdigest
()

print
(
sig
)
```

```
$ python3 calc_hmac.py
440ba2925730d137259f297fd6fba02af2f7b6c414dd16a1ac336e9047cdb8f5
```

この値をX-Signatureヘッダに設定して、再度APIを実行します。ボディには {"unmask_flag":true} を指定します。

```
$ curl -X POST "https://sekaibank-api.chals.sekai.team/api/flag" -H "Content-Type: application/json" -H "X-Signature: 440ba2925730d137259f297fd6fba02af2f7b6c414dd16a1ac336e9047cdb8f5" -d '{"unmask_flag":true}'
SEKAI{are-you-ready-for-the-real-challenge?}
```

SEKAI{are-you-ready-for-the-real-challenge?}

Go to list of users who liked

Go to list of comments

Register as a new user and use Qiita more conveniently

You get articles that match your needs

You can efficiently read back useful information

You can use dark theme
