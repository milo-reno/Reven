<!-- 来源：https://blog.watermelonabc.top/p/6375919/ ｜ 抓取：2026-10-13 17:56 ｜ 发布：2025-10-25 -->
# 2025 强网杯S9 Reverse 复现 - Watermelonabc的Blog

> 赛事：2025强网杯S9 ｜ 方向：reverse ｜ 原文：https://blog.watermelonabc.top/p/6375919/
> 发布日期：2025-10-25 ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# 2025 强网杯S9 Reverse 复现

1 CCB 2026 Half-Final Guangzhou

2 2025 强网杯S9 Reverse 复现 本文

3 LitCTF2025 Personal WriteUP

4 FCTF2025 Personal Writeup

孩子们，我又被 RE 肘击辣 😭

## PolyEncryption #

本题使用 Docker 部署，但是所给的文件不足以本地搭建……

题目只给了一个 dll，拖进 DIE，发现是 .NET，故使用 ILSpy 进行反编译

不要用 dnSpy，因为 dll 用了异步编程，所以编译的时候会编译成状态机的形式。用 dnspy 看的话只能反编译到状态机的代码，用 ilspy 才能完整反编译。

即使我使用 dnSpy 的最新构建版本，依然无法完整反编译…… C# 那篇已经更新信息了。

作为对比，对于 Main 方法，dnSpy 的反编译结果只有 12 行，而 ILSpy 则是足足 284 行！

```
1
// saw, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null
2
// Saw
3
using
 
System
;
4
using
 
System
.
Diagnostics
;
5
using
 
System
.
Net
;
6
using
 
System
.
Net
.
Sockets
;
7
using
 
System
.
Reflection
;
8
using
 
System
.
Security
.
Cryptography
;
9
using
 
System
.
Text
;
10
using
 
System
.
Threading
;
11
using
 
System
.
Threading
.
Tasks
;
12

13
private
 
static
 
async
 
Task
 
Main
(
string
[]
 args
)
14
{
15
 
if
 
(
args
.
Length 
!=
 
1
)
16
 
{
17
 
Console
.
WriteLine
(
"Usage: dotnet saw.dll [input]"
);
18
 
Console
.
WriteLine
(
" where input is 16 hexa bytes (eg abe74e3a9c375b3428bf31d1f8fa49c1)"
);
19
 
Environment
.
Exit
(
1
);
20
 
}
21
 
man
.
BlockSize 
=
 
128
;
22
 
man
.
Mode 
=
 CipherMode
.
CBC
;
23
 
man
.
Padding 
=
 PaddingMode
.
PKCS7
;
24
 
k 
=
 SHA256
.
Create
()
.
ComputeHash
(
Encoding
.
ASCII
.
GetBytes
(
typeof
(
Saw
)
.
Assembly
.
FullName
));
25
 
s
[
1023
]
 
=
 
3207972492L
;
26
 
s
[
1024
]
 
=
 
1190065579L
;
27
 
s
[
1025
]
 
=
 
4165979424L
;
28
 
s
[
1026
]
 
=
 
2693353696L
;
29
 
s
[
1027
]
 
=
 
3628337899L
;
30
 
s
[
1028
]
 
=
 
1707638109L
;
31
 
s
[
1029
]
 
=
 
1003779598L
;
32
 
s
[
1030
]
 
=
 
2653425729L
;
33
 
s
[
1031
]
 
=
 
795752593L
;
34
 
s
[
1032
]
 
=
 
2469382657L
;
35
 
long
[]
 array 
=
 
new
 
long
[
16
];
36
 
Array
.
Copy
(
s
,
 
1017
,
 array
,
 
0
,
 
16
);
37
 
iv 
=
 Array
.
ConvertAll
(
array
,
 
(
long
 x
)
 
=>
 
(
byte
)
x
);
38
 
TcpListener
 tcpListener 
=
 
new
 
TcpListener
(
IPAddress
.
Loopback
,
 
0
);
39
 
tcpListener
.
Start
();
40
 
Process
 p 
=
 Process
.
Start
(
new
 
ProcessStartInfo
(
"python3"
,
 
"-m saw "
 
+
 
((
IPEndPoint
)
tcpListener
.
LocalEndpoint
)
.
Port
)
41
 
{
42
 
Environment 
=
 
{
43
 
{
44
 
"PYTHONPATH"
,
45
 
Assembly
.
GetEntryAssembly
()
.
Location
46
 
}
 
}
47
 
});
48
 
client 
=
 tcpListener
.
AcceptTcpClient
();
49
 
await
 
Hack
();
50
 
await
 
Track
();
51
 
int
 rr 
=
 
0
;
52
 
while
 
(
true
)
53
 
{
54
 
Console
.
Error
.
Write
(
"."
);
55
 
await
 
Shreck
();
56
 
if
 
(
rr 
==
 
0
)
57
 
{
58
 
s
[
32
]
 
=
 Convert
.
ToInt64
(
args
[
0
]
.
Substring
(
0
,
 
8
),
 
16
);
59
 
s
[
33
]
 
=
 Convert
.
ToInt64
(
args
[
0
]
.
Substring
(
8
,
 
8
),
 
16
);
60
 
s
[
34
]
 
=
 Convert
.
ToInt64
(
args
[
0
]
.
Substring
(
16
,
 
8
),
 
16
);
61
 
s
[
35
]
 
=
 Convert
.
ToInt64
(
args
[
0
]
.
Substring
(
24
,
 
8
),
 
16
);
62
 
}
63
 
else
 
if
 
(
rr 
%
 
2
 
==
 
1
)
64
 
{
65
 
if
 
(
rr 
!=
 
1
)
66
 
{
67
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
68
 
{
69
 
34
,
 
38
,
 
13
,
 
204
,
 
106
,
 
91
,
 
87
,
 
35
,
 
115
,
 
198
,
70
 
124
,
 
92
,
 
83
,
 
151
,
 
127
,
 
227
,
 
60
,
 
108
,
 
237
,
 
212
,
71
 
71
,
 
88
,
 
37
,
 
39
,
 
222
,
 
28
,
 
237
,
 
242
,
 
207
,
 
61
,
72
 
89
,
 
65
73
 
}));
74
 
}
75
 
else
76
 
{
77
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
78
 
{
79
 
54
,
 
26
,
 
153
,
 
43
,
 
207
,
 
163
,
 
66
,
 
102
,
 
1
,
 
251
,
80
 
172
,
 
137
,
 
133
,
 
103
,
 
252
,
 
200
,
 
133
,
 
6
,
 
227
,
 
185
,
81
 
100
,
 
190
,
 
49
,
 
220
,
 
132
,
 
230
,
 
14
,
 
201
,
 
184
,
 
28
,
82
 
84
,
 
127
83
 
}));
84
 
sp 
+=
 
3
;
85
 
}
86
 
long
[]
 array2 
=
 s
;
87
 
array2
[
2
]
 
=
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
16
]
88
 
{
89
 
132
,
 
17
,
 
89
,
 
19
,
 
158
,
 
87
,
 
26
,
 
91
,
 
138
,
 
184
,
90
 
20
,
 
203
,
 
22
,
 
142
,
 
33
,
 
67
91
 
}));
92
 
array2 
=
 s
;
93
 
array2
[
3
]
 
=
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
16
]
94
 
{
95
 
98
,
 
124
,
 
165
,
 
114
,
 
4
,
 
73
,
 
122
,
 
239
,
 
35
,
 
224
,
96
 
182
,
 
58
,
 
230
,
 
239
,
 
169
,
 
171
97
 
}));
98
 
if
 
(
rr 
==
 
1
)
99
 
{
100
 
s
[
4
]
 
=
 
1038097261L
;
101
 
}
102
 
else
103
 
{
104
 
s
[
4
]
 
^=
 s
[
3
];
105
 
}
106
 
}
107
 
else
108
 
{
109
 
sp 
-=
 
27
;
110
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
111
 
{
112
 
181
,
 
158
,
 
168
,
 
62
,
 
5
,
 
218
,
 
108
,
 
22
,
 
225
,
 
44
,
113
 
69
,
 
4
,
 
169
,
 
112
,
 
225
,
 
186
,
 
212
,
 
234
,
 
186
,
 
217
,
114
 
245
,
 
102
,
 
219
,
 
46
,
 
107
,
 
236
,
 
2
,
 
37
,
 
80
,
 
8
,
115
 
162
,
 
183
116
 
}));
117
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
118
 
{
119
 
71
,
 
166
,
 
143
,
 
191
,
 
134
,
 
170
,
 
65
,
 
147
,
 
11
,
 
69
,
120
 
123
,
 
125
,
 
140
,
 
156
,
 
32
,
 
225
,
 
68
,
 
85
,
 
198
,
 
59
,
121
 
6
,
 
58
,
 
62
,
 
75
,
 
142
,
 
62
,
 
22
,
 
169
,
 
7
,
 
21
,
122
 
26
,
 
177
123
 
}));
124
 
for
 
(
int
 ii 
=
 
0
;
 ii 
<
 
4
;
 ii
++
)
125
 
{
126
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
127
 
{
128
 
88
,
 
244
,
 
228
,
 
34
,
 
209
,
 
136
,
 
53
,
 
33
,
 
174
,
 
103
,
129
 
199
,
 
211
,
 
90
,
 
244
,
 
91
,
 
46
,
 
98
,
 
141
,
 
50
,
 
45
,
130
 
70
,
 
160
,
 
34
,
 
209
,
 
131
,
 
19
,
 
95
,
 
66
,
 
187
,
 
185
,
131
 
87
,
 
236
132
 
}));
133
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
134
 
{
135
 
59
,
 
134
,
 
219
,
 
11
,
 
168
,
 
34
,
 
42
,
 
6
,
 
142
,
 
30
,
136
 
47
,
 
12
,
 
175
,
 
97
,
 
187
,
 
166
,
 
191
,
 
165
,
 
206
,
 
91
,
137
 
56
,
 
92
,
 
35
,
 
91
,
 
63
,
 
232
,
 
2
,
 
235
,
 
246
,
 
41
,
138
 
249
,
 
60
139
 
}));
140
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
141
 
{
142
 
30
,
 
47
,
 
78
,
 
72
,
 
232
,
 
144
,
 
186
,
 
158
,
 
145
,
 
46
,
143
 
78
,
 
42
,
 
66
,
 
78
,
 
48
,
 
177
,
 
201
,
 
84
,
 
194
,
 
246
,
144
 
32
,
 
77
,
 
153
,
 
26
,
 
204
,
 
139
,
 
24
,
 
149
,
 
70
,
 
89
,
145
 
23
,
 
50
146
 
}));
147
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
148
 
{
149
 
88
,
 
244
,
 
228
,
 
34
,
 
209
,
 
136
,
 
53
,
 
33
,
 
174
,
 
103
,
150
 
199
,
 
211
,
 
90
,
 
244
,
 
91
,
 
46
,
 
98
,
 
141
,
 
50
,
 
45
,
151
 
70
,
 
160
,
 
34
,
 
209
,
 
131
,
 
19
,
 
95
,
 
66
,
 
187
,
 
185
,
152
 
87
,
 
236
153
 
}));
154
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
155
 
{
156
 
59
,
 
134
,
 
219
,
 
11
,
 
168
,
 
34
,
 
42
,
 
6
,
 
142
,
 
30
,
157
 
47
,
 
12
,
 
175
,
 
97
,
 
187
,
 
166
,
 
191
,
 
165
,
 
206
,
 
91
,
158
 
56
,
 
92
,
 
35
,
 
91
,
 
63
,
 
232
,
 
2
,
 
235
,
 
246
,
 
41
,
159
 
249
,
 
60
160
 
}));
161
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
162
 
{
163
 
30
,
 
47
,
 
78
,
 
72
,
 
232
,
 
144
,
 
186
,
 
158
,
 
145
,
 
46
,
164
 
78
,
 
42
,
 
66
,
 
78
,
 
48
,
 
177
,
 
201
,
 
84
,
 
194
,
 
246
,
165
 
32
,
 
77
,
 
153
,
 
26
,
 
204
,
 
139
,
 
24
,
 
149
,
 
70
,
 
89
,
166
 
23
,
 
50
167
 
}));
168
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
169
 
{
170
 
88
,
 
244
,
 
228
,
 
34
,
 
209
,
 
136
,
 
53
,
 
33
,
 
174
,
 
103
,
171
 
199
,
 
211
,
 
90
,
 
244
,
 
91
,
 
46
,
 
98
,
 
141
,
 
50
,
 
45
,
172
 
70
,
 
160
,
 
34
,
 
209
,
 
131
,
 
19
,
 
95
,
 
66
,
 
187
,
 
185
,
173
 
87
,
 
236
174
 
}));
175
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
176
 
{
177
 
59
,
 
134
,
 
219
,
 
11
,
 
168
,
 
34
,
 
42
,
 
6
,
 
142
,
 
30
,
178
 
47
,
 
12
,
 
175
,
 
97
,
 
187
,
 
166
,
 
191
,
 
165
,
 
206
,
 
91
,
179
 
56
,
 
92
,
 
35
,
 
91
,
 
63
,
 
232
,
 
2
,
 
235
,
 
246
,
 
41
,
180
 
249
,
 
60
181
 
}));
182
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
183
 
{
184
 
30
,
 
47
,
 
78
,
 
72
,
 
232
,
 
144
,
 
186
,
 
158
,
 
145
,
 
46
,
185
 
78
,
 
42
,
 
66
,
 
78
,
 
48
,
 
177
,
 
201
,
 
84
,
 
194
,
 
246
,
186
 
32
,
 
77
,
 
153
,
 
26
,
 
204
,
 
139
,
 
24
,
 
149
,
 
70
,
 
89
,
187
 
23
,
 
50
188
 
}));
189
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
190
 
{
191
 
47
,
 
110
,
 
238
,
 
143
,
 
41
,
 
255
,
 
113
,
 
160
,
 
229
,
 
92
,
192
 
84
,
 
132
,
 
31
,
 
128
,
 
72
,
 
253
,
 
98
,
 
154
,
 
102
,
 
114
,
193
 
68
,
 
165
,
 
121
,
 
194
,
 
102
,
 
210
,
 
191
,
 
221
,
 
49
,
 
209
,
194
 
210
,
 
215
195
 
}));
196
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
197
 
{
198
 
59
,
 
134
,
 
219
,
 
11
,
 
168
,
 
34
,
 
42
,
 
6
,
 
142
,
 
30
,
199
 
47
,
 
12
,
 
175
,
 
97
,
 
187
,
 
166
,
 
68
,
 
235
,
 
237
,
 
14
,
200
 
9
,
 
156
,
 
105
,
 
253
,
 
49
,
 
93
,
 
204
,
 
138
,
 
86
,
 
162
,
201
 
159
,
 
183
202
 
}));
203
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
204
 
{
205
 
59
,
 
134
,
 
219
,
 
11
,
 
168
,
 
34
,
 
42
,
 
6
,
 
142
,
 
30
,
206
 
47
,
 
12
,
 
175
,
 
97
,
 
187
,
 
166
,
 
191
,
 
165
,
 
206
,
 
91
,
207
 
56
,
 
92
,
 
35
,
 
91
,
 
63
,
 
232
,
 
2
,
 
235
,
 
246
,
 
41
,
208
 
249
,
 
60
209
 
}));
210
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
211
 
{
212
 
30
,
 
47
,
 
78
,
 
72
,
 
232
,
 
144
,
 
186
,
 
158
,
 
145
,
 
46
,
213
 
78
,
 
42
,
 
66
,
 
78
,
 
48
,
 
177
,
 
201
,
 
84
,
 
194
,
 
246
,
214
 
32
,
 
77
,
 
153
,
 
26
,
 
204
,
 
139
,
 
24
,
 
149
,
 
70
,
 
89
,
215
 
23
,
 
50
216
 
}));
217
 
}
218
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
32
]
219
 
{
220
 
164
,
 
53
,
 
148
,
 
8
,
 
250
,
 
208
,
 
160
,
 
70
,
 
126
,
 
59
,
221
 
160
,
 
104
,
 
222
,
 
18
,
 
194
,
 
130
,
 
172
,
 
224
,
 
232
,
 
3
,
222
 
9
,
 
43
,
 
214
,
 
128
,
 
13
,
 
213
,
 
251
,
 
91
,
 
231
,
 
216
,
223
 
221
,
 
212
224
 
}));
225
 
long
[]
 array2 
=
 s
;
226
 
long
 num 
=
 s
[
1
];
227
 
array2
[
32
]
 
=
 num 
^
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
16
]
228
 
{
229
 
132
,
 
17
,
 
89
,
 
19
,
 
158
,
 
87
,
 
26
,
 
91
,
 
138
,
 
184
,
230
 
20
,
 
203
,
 
22
,
 
142
,
 
33
,
 
67
231
 
}));
232
 
array2 
=
 s
;
233
 
num 
=
 s
[
2
];
234
 
array2
[
33
]
 
=
 num 
^
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
16
]
235
 
{
236
 
98
,
 
124
,
 
165
,
 
114
,
 
4
,
 
73
,
 
122
,
 
239
,
 
35
,
 
224
,
237
 
182
,
 
58
,
 
230
,
 
239
,
 
169
,
 
171
238
 
}));
239
 
array2 
=
 s
;
240
 
num 
=
 s
[
3
];
241
 
array2
[
34
]
 
=
 num 
^
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
16
]
242
 
{
243
 
41
,
 
105
,
 
145
,
 
250
,
 
243
,
 
41
,
 
66
,
 
60
,
 
57
,
 
250
,
244
 
209
,
 
67
,
 
192
,
 
42
,
 
111
,
 
95
245
 
}));
246
 
array2 
=
 s
;
247
 
num 
=
 s
[
4
];
248
 
array2
[
35
]
 
=
 num 
^
 
await
 
Stop
(
await
 
Crack
(
new
 
byte
[
16
]
249
 
{
250
 
46
,
 
125
,
 
65
,
 
197
,
 
84
,
 
64
,
 
181
,
 
17
,
 
52
,
 
236
,
251
 
114
,
 
213
,
 
42
,
 
180
,
 
217
,
 
142
252
 
}));
253
 
}
254
 
if
 
(
rr 
==
 
22
)
255
 
{
256
 
await
 blient
.
GetStream
()
.
WriteAsync
(
new
 
byte
[
15
]
257
 
{
258
 
0
,
 
0
,
 
0
,
 
15
,
 
0
,
 
0
,
 
0
,
 
1
,
 
0
,
 
1
,
259
 
10
,
 
0
,
 
0
,
 
0
,
 
0
260
 
},
 
default
(
CancellationToken
));
261
 
p
.
Kill
();
262
 
_ 
=
 
new
 
byte
[
16
];
263
 
for
 
(
int
 num2 
=
 
0
;
 num2 
<
 
4
;
 num2
++
)
264
 
{
265
 
byte
[]
 bytes 
=
 BitConverter
.
GetBytes
((
uint
)
s
[
32
 
+
 num2
]);
266
 
Array
.
Reverse
(
bytes
);
267
 
Console
.
Write
(
BitConverter
.
ToString
(
bytes
)
.
Replace
(
"-"
,
 
""
));
268
 
}
269
 
Environment
.
Exit
(
0
);
270
 
}
271
 
await
 
Breck
();
272
 
await
 client
.
GetStream
()
.
WriteAsync
(
BitConverter
.
GetBytes
(
0
),
 
default
(
CancellationToken
));
273
 
while
 
(
await
 
Hack
())
274
 
{
275
 
}
276
 
bool
 flag 
=
 
true
;
277
 
while
 
(
flag
)
278
 
{
279
 
flag 
=
 
await
 
Horror
();
280
 
}
281
 
rr
++
;
282
 
}
283
}
```

很明显，要部署 Docker，环境里至少还需要一个 python 脚本，Where is it?

DIE 已经有提示：

此处 DIE 识别不完全正确。识别为 JAR 的实际依然是 ZIP。

此处 DIE 识别不完全正确。识别为 JAR 的实际依然是 ZIP。

DIE 内置的提取器，选择 Binary 模式，“扫描”并“转储全部”：

改 jar 后缀为 zip，解压体积最大的那个 zip（ polyencrypt.dll.9200_2b8c.zip ），得到完整文件：

```
1
d----
 
2025/10/25
 
22:09
 
META-INF
2
-a---
 
2024/5/6
 
4:18
 
338
 
Curse.class
3
-a---
 
2024/5/6
 
4:18
 
2048
 
Curse.dll
4
-a---
 
2024/5/6
 
4:18
 
736
 
Hack.class
5
-a---
 
2024/5/11
 
16:53
 
48524
 
polyencrypt.dll
6
-a---
 
2024/5/11
 
16:53
 
242
 
polyencrypt.runtimeconfig.json
7
-a---
 
2024/5/6
 
4:18
 
1337
 
remote_pdb_LICENSE.txt
8
-a---
 
2024/5/6
 
4:18
 
3985
 
remote_pdb.py
9
-a---
 
2025/10/10
 
22:55
 
69
 
run.sh
10
-a---
 
2024/5/6
 
4:18
 
8823
 
Saw.class
11
-a---
 
2024/5/6
 
4:18
 
5025
 
saw.py
```

### 文章分享

如果这篇文章对你有帮助，欢迎分享给更多人！

部分内容可能已过时

### 评论区

想说些什么呢？
