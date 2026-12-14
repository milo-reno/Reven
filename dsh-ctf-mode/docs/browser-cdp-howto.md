===== PAGE 1 =====
1/6
我怎么控制浏览器 —— 原理 + 最小复现
（给另一个会话看的）
 
一句话：不用 MCP、不用 playwright、不装任何 npm 包。
Chrome DevTools Protocol (CDP) over WebSocket，Node 24 自带 fetch + 
WebSocket 就能驱动。
一、原理（四步）
 
1. 带调试端口起 Chrome
⚠ Chrome 136+ 起，--remote-debugging-port / --remote-debugging-pipe 在
默认数据目录上
一律被忽略，必须配一个非默认 --user-data-dir 。
官方原文：
 
（2025-03-17）
https://developer.chrome.com/blog/remote-debugging-port
2. 问端口要浏览器级 WebSocket 地址
3. 在 WS 上发 JSON-RPC（每条带自增 id ，回包按 id 配对）
chrome.exe --remote-debugging-port=9333 --user-data-dir="<非默认目录>"
GET http://127.0.0.1:9333/json/version   →   { "webSocketDebuggerUrl": 
"ws://127.0.0.1:9333/devtools/browser/<uuid>" }

===== PAGE 2 =====
2/6
命令
作用
Target.createTarget {url}
开新标签页 → 拿 targetId
Target.attachToTarget {targetId, 
flatten:true}
接管该页 → 拿 sessionId
Page.enable / Page.navigate {url}
导航；Page.loadEventFired 
是加载完成事件
Runtime.evaluate {expression, 
returnByValue:true, awaitPromise:true}
页面里跑 JS、读 DOM、发 
fetch
Input.insertText {text}
键盘输入（支持中文）
Input.dispatchMouseEvent 
{type,x,y,button,clickCount}
鼠标点按（先 mousePressed 
再 mouseReleased ）
Page.captureScreenshot {format:'png'}
截图（base64 PNG）
Network.enable + 监听事件
抓全部请求 / XHR 响应体
Target.getTargets
列出所有标签页
带 sessionId 的命令 = 作用于那个页面；不带
的 = 作用于浏览器。
 
4. 登录态不用偷：用 Runtime.evaluate 在页面上下文里直接 fetch() ，
浏览器自动带上该站自己的 cookie / localStorage token。
凭据全程不出浏览器，这是最干净的继承登录态的办法。
二、起浏览器（一条命令）
 
验证：
Start-Process "C:\Program Files\Google\Chrome\Application\chrome.exe" `
  -ArgumentList '--remote-debugging-port=9333 --user-data-
dir="D:\AI\deepseek harness\dsh666\exp\mcp-browser\chrome-profile" --no-
first-run --no-default-browser-check about:blank'

===== PAGE 3 =====
3/6
三、最小可跑代码（零依赖，30 行）
 
curl.exe http://127.0.0.1:9333/json/version
curl.exe http://127.0.0.1:9333/json/list     # 列标签页
// cdp-min.mjs   —— node cdp-min.mjs
const BASE = 'http://127.0.0.1:9333';
const ver = await (await fetch(`${BASE}/json/version`)).json();
const ws = new WebSocket(ver.webSocketDebuggerUrl);
await new Promise((r, j) => { ws.onopen = () => r(); ws.onerror = () => 
j(new Error('WS 连不上')); });
let id = 0; const pending = new Map(); const events = [];
ws.onmessage = (e) => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m.result ?? m.error); 
pending.delete(m.id); }
  else if (m.method) events.push(m);            // 事件：加载完成、网络请求…
};
const send = (method, params = {}, sessionId) => new Promise((res) => {
  const i = ++id; pending.set(i, res);
  ws.send(JSON.stringify({ id: i, method, params, ...(sessionId ? { 
sessionId } : {}) }));
});
const { targetId } = await send('Target.createTarget', { url: 'about:blank' 
});
const { sessionId } = await send('Target.attachToTarget', { targetId, 
flatten: true });
await send('Page.enable', {}, sessionId);
await send('Page.navigate', { url: 'https://example.com' }, sessionId);
await new Promise((r) => setTimeout(r, 2000));
const t = await send('Runtime.evaluate', { expression: 'document.title', 
returnByValue: true }, sessionId);
console.log('标题:', t.result.value);
ws.close();

===== PAGE 4 =====
4/6
脚本
用法
干什么
cdp-
demo.mjs
node cdp-demo.mjs 9333 <outdir>
全流程 demo：导航 / 打
字 / 点击 / 截图
cdp-
eval.mjs
node cdp-eval.mjs 9333 <url> "<js表
达式>"
开页 + 求值一条表达式
probe-
site.mjs
node probe-site.mjs 9333 <url> 
<outdir> [等待ms]
站点侦察：全量请求 + 
XHR 响应体 + 
localStorage + cookie 
+ 链接 + 正文 + 截图
seusus-
api.mjs
node seusus-api.mjs 9333 <api路
径...>
借页面登录态调 API（自动
探测鉴权头类型）
seusus-
ctl.mjs
node seusus-ctl.mjs 
games\|ch\|prob\|dl\|up\|submit ...
SUSCTF 平台作战工具箱
（已限流加固）
plan-
game.mjs
node plan-game.mjs <gid> [--
download <dir>]
全场分型 + 批量下附件
watch-
games.mjs
node watch-games.mjs
盯新场次（纯 HTTP，不依
赖浏览器）
read-edge-
tabs.py
python read-edge-tabs.py <SNSS文件>
从 Edge 会话快照里抽当
前打开的标签页 URL
四、现成脚本（都在 exp/mcp-browser/ ）
 
页面上下文 fetch 的写法（继承登录态的关键）：

===== PAGE 5 =====
5/6
五、六个坑（都实测踩过）
 
1. 默认 profile 不能开调试端口（Chrome 136+）→ 必须 --user-data-dir 指非默
认目录。
2. 已经在跑、启动时没带 flag 的浏览器接管不了（比如用户正开着的 Edge）。
要用同一个 --user-data-dir 重启它才行。好消息：localStorage 在盘上，登录态
不丢 ——
实测杀掉那只 Chrome 的 10 个进程、原 profile 重启，平台 API 依然认同一身份。
3. 别用 /json/new ：新版 Chrome 只接受 PUT，直接用 Target.createTarget 。
4. 事件要按 sessionId 过滤：多标签页时事件混在一起，e.sessionId === sessionId 
才是这页的。
5. 有些站限流回纯文本（例如平台的 Too Many Requests! Wait for Ns ），
直接 JSON.parse 会炸 → 一律先当文本收，判断前缀再解析，并做退避重试。
6. 截图前先 Emulation.setDeviceMetricsOverride 固定视口，否则每张图尺寸飘。
六、多个会话同时用怎么办
 
端口 9333 是全局唯一的：两个会话同时连它会抢 tab、事件互相污染。
推荐：各自开自己的端口 + 自己的 --user-data-dir ，互不干扰。
或：明确「谁持有 9333」，另一方只读文件产物（例如 chal/<gid>/ 里已落盘的题
面/附件）。
共享同一只浏览器时，认领标签页：Target.getTargets 看全量，各自只碰自己 
create 的那个 targetId。
await send('Runtime.evaluate', {
  expression: `(async () => {
    const t = JSON.parse(localStorage.account).token;
    const r = await fetch('/api/whatever', { headers: { Authorization: 
'Bearer ' + t } });
    return { status: r.status, text: await r.text() };
  })()`,
  returnByValue: true, awaitPromise: true,
}, sessionId);

===== PAGE 6 =====
6/6
七、当前状态（2026-10-16 15:4x）
 
9333 上跑着 Chrome/155.0.8059.79，CDP 协议 1.3，profile = exp/mcp-
browser/chrome-profile
该 profile 里有 ctf.seusus.com 的登录态（Lucifer / id=324，token 有效期到 
2026-10-17 14:51）
当前标签页是 about:blank （我重启过），但 localStorage 在盘上 → 打开 
ctf.seusus.com 即自动登录
