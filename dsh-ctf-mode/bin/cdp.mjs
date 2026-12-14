#!/usr/bin/env node
// cdp.mjs —— 零依赖浏览器控制（Chrome DevTools Protocol over WebSocket）
//
// 为什么不用 MCP / playwright / npm 包：Node 24 自带 fetch + WebSocket，CDP 就是 JSON-RPC，
// 一条手写的 WS 客户端就够；少一层依赖就少一处装不上的地方。
//
// 用法（port 默认 9333）：
//   node cdp.mjs version [--port N]                        谁在端口上（没起就提示怎么起）
//   node cdp.mjs list [--port N]                           列标签页
//   node cdp.mjs start [--port N] [--profile DIR]          起一只带调试端口的 Chrome（非默认 profile）
//   node cdp.mjs open <url> [--port N] [--wait ms]         开新标签页 → 导航 → 打印 title/url
//   node cdp.mjs eval <url> "<js表达式>" [--port N]        在页面上下文求值（继承登录态的关键）
//   node cdp.mjs shot <url> <out.png> [--port N]           截图（先固定视口，尺寸才不飘）
//   node cdp.mjs probe <url> <outdir> [--port N] [--wait ms]
//                                                          站点侦察包：请求 / XHR 响应体 / localStorage /
//                                                          cookie / 链接 / 正文 / 截图
//
// 六个坑（本机实测过，别重踩）：
//   1. Chrome 136+ 默认 profile 上调试端口一律被忽略 → 必须给非默认 --user-data-dir。
//   2. 已经跑着、启动时没带 flag 的浏览器接管不了 → 用同一个 user-data-dir 重启它（登录态在盘上，不丢）。
//   3. 别用 GET /json/new（新版只收 PUT）→ 一律用 Target.createTarget。
//   4. 多标签页时事件混流 → 按 e.sessionId 过滤才是这页的。
//   5. 站点限流可能回纯文本（"Too Many Requests! Wait for Ns"）→ 先当文本收，判前缀再 parse，退避重试。
//   6. 截图前先 Emulation.setDeviceMetricsOverride 固定视口。
//
// 多会话纪律：**端口是全局唯一的**，两个会话连同一个端口会抢 tab、事件互相污染。
//   各自 --port + --profile 分开；必须共用时，用 list 认领自己 create 的 targetId，只碰那一个。
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
const cmd = argv[0];
const flag = (name, dflt) => {
  const i = argv.indexOf('--' + name);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : dflt;
};
const positional = argv.filter((a, i) => !a.startsWith('--') && !(i > 0 && argv[i - 1].startsWith('--')));
const PORT = Number(flag('port', process.env.CDP_PORT || 9333));
const BASE = `http://127.0.0.1:${PORT}`;
const WAIT = Number(flag('wait', 2500));

const CHROME_CANDIDATES = [
  process.env.CHROME_PATH,
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
  path.join(process.env.LOCALAPPDATA || '', 'Google\\Chrome\\Application\\chrome.exe'),
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
].filter(Boolean);

async function version() {
  const r = await fetch(`${BASE}/json/version`).catch(() => null);
  if (!r || !r.ok) return null;
  return await r.json();
}

async function connect() {
  const ver = await version();
  if (!ver) throw new Error(`端口 ${PORT} 上没有可控制的浏览器。先跑：node cdp.mjs start --port ${PORT}`);
  const ws = new WebSocket(ver.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = () => res(); ws.onerror = () => rej(new Error('WS 连不上')); });
  let id = 0;
  const pending = new Map();
  const events = [];
  ws.onmessage = (e) => {
    const m = JSON.parse(e.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m.result ?? m.error); pending.delete(m.id); }
    else if (m.method) events.push(m);
  };
  const send = (method, params = {}, sessionId) => new Promise((res) => {
    const i = ++id;
    pending.set(i, res);
    ws.send(JSON.stringify({ id: i, method, params, ...(sessionId ? { sessionId } : {}) }));
  });
  const waitEvent = async (method, sessionId, timeout = WAIT) => {
    const t0 = Date.now();
    while (Date.now() - t0 < timeout) {
      const hit = events.find((e) => e.method === method && (!sessionId || e.sessionId === sessionId));
      if (hit) return hit;
      await new Promise((r) => setTimeout(r, 100));
    }
    return null;
  };
  return { ws, send, events, waitEvent, ver };
}

async function newPage(c, url) {
  const { targetId } = await c.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await c.send('Target.attachToTarget', { targetId, flatten: true });
  await c.send('Page.enable', {}, sessionId);
  await c.send('Network.enable', {}, sessionId);
  await c.send('Emulation.setDeviceMetricsOverride',
    { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false }, sessionId);
  await c.send('Page.navigate', { url }, sessionId);
  await c.waitEvent('Page.loadEventFired', sessionId);
  await new Promise((r) => setTimeout(r, 400));
  return { targetId, sessionId };
}

async function evalInPage(c, sessionId, expression) {
  const r = await c.send('Runtime.evaluate',
    { expression, returnByValue: true, awaitPromise: true }, sessionId);
  if (r?.exceptionDetails) throw new Error('页面求值异常: ' + JSON.stringify(r.exceptionDetails).slice(0, 400));
  return r?.result?.value;
}

// 站点侦察：借页面身份把「能看到什么」一次拿全（登录态不用偷：页面上下文 fetch 自带 cookie）
const PROBE_JS = `(() => ({
  title: document.title, url: location.href,
  text: (document.body?.innerText || '').slice(0, 4000),
  links: [...document.querySelectorAll('a[href]')].map(a => a.href).slice(0, 300),
  forms: [...document.querySelectorAll('form')].map(f => ({ action: f.action, method: f.method, inputs: [...f.elements].map(e => e.name).filter(Boolean) })),
  scripts: [...document.querySelectorAll('script[src]')].map(s => s.src).slice(0, 100),
  localStorage: Object.fromEntries(Object.entries(localStorage).slice(0, 100)),
  sessionStorage: Object.fromEntries(Object.entries(sessionStorage).slice(0, 50)),
  cookie: document.cookie,
}))()`;

async function main() {
  if (!cmd) { console.log(fs.readFileSync(new URL(import.meta.url), 'utf8').split('\n').slice(4, 22).join('\n')); return; }

  if (cmd === 'version') {
    const v = await version();
    console.log(v ? JSON.stringify({ port: PORT, browser: v.Browser, protocol: v['Protocol-Version'], ws: v.webSocketDebuggerUrl }, null, 1)
                 : `端口 ${PORT} 上没有浏览器。起一只：node cdp.mjs start --port ${PORT}`);
    return;
  }

  if (cmd === 'start') {
    const profile = flag('profile', `D:\\AI\\dsh\\cdp-profile-${PORT}`);
    const exe = CHROME_CANDIDATES.find((p) => fs.existsSync(p));
    if (!exe) throw new Error('找不到 chrome.exe，用 --profile 之外请设 CHROME_PATH');
    fs.mkdirSync(profile, { recursive: true });
    const child = spawn(exe, [`--remote-debugging-port=${PORT}`, `--user-data-dir=${profile}`,
      '--no-first-run', '--no-default-browser-check', 'about:blank'], { detached: true, stdio: 'ignore' });
    child.unref();
    for (let i = 0; i < 40; i++) {
      const v = await version();
      if (v) { console.log(JSON.stringify({ started: true, exe, profile, port: PORT, browser: v.Browser, ws: v.webSocketDebuggerUrl }, null, 1)); return; }
      await new Promise((r) => setTimeout(r, 250));
    }
    throw new Error('起了 10 秒还没等到调试端口（profile 是否非默认？端口是否被占？）');
  }

  const c = await connect();
  try {
    if (cmd === 'list') {
      const { targetInfos } = await c.send('Target.getTargets');
      console.log(JSON.stringify(targetInfos.map((t) => ({ id: t.targetId, type: t.type, url: t.url })), null, 1));
      return;
    }
    if (cmd === 'open') {
      const url = positional[1];
      const { sessionId } = await newPage(c, url);
      console.log(JSON.stringify({ url: await evalInPage(c, sessionId, 'location.href'), title: await evalInPage(c, sessionId, 'document.title') }, null, 1));
      return;
    }
    if (cmd === 'eval') {
      const [, url, expr] = positional;
      const { sessionId } = await newPage(c, url);
      console.log(JSON.stringify(await evalInPage(c, sessionId, expr), null, 1));
      return;
    }
    if (cmd === 'shot') {
      const [, url, out] = positional;
      const { sessionId } = await newPage(c, url);
      const shot = await c.send('Page.captureScreenshot', { format: 'png' }, sessionId);
      fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
      fs.writeFileSync(out, Buffer.from(shot.data, 'base64'));
      console.log('screenshot -> ' + path.resolve(out));
      return;
    }
    if (cmd === 'probe') {
      const [, url, outdir] = positional;
      const { sessionId } = await newPage(c, url);
      await new Promise((r) => setTimeout(r, WAIT));
      const page = await evalInPage(c, sessionId, PROBE_JS);
      const reqs = c.events.filter((e) => e.method === 'Network.requestWillBeSent' && e.sessionId === sessionId)
        .map((e) => ({ url: e.params.request.url, method: e.params.request.method, type: e.params.type, headers: e.params.request.headers, postData: e.params.request.postData }));
      const resps = c.events.filter((e) => e.method === 'Network.responseReceived' && e.sessionId === sessionId)
        .map((e) => ({ url: e.params.response.url, status: e.params.response.status, mime: e.params.response.mimeType, type: e.params.type, requestId: e.params.requestId }));
      fs.mkdirSync(outdir, { recursive: true });
      fs.writeFileSync(path.join(outdir, 'requests.jsonl'), reqs.map((r) => JSON.stringify(r)).join('\n'));
      fs.writeFileSync(path.join(outdir, 'responses.jsonl'), resps.map((r) => JSON.stringify(r)).join('\n'));
      fs.writeFileSync(path.join(outdir, 'page.json'), JSON.stringify(page, null, 1));
      fs.writeFileSync(path.join(outdir, 'page.txt'), page.text || '');
      // XHR / fetch 的响应体（题面里最常藏东西的地方）：**先当文本收**，站点限流会回纯文本
      const xdir = path.join(outdir, 'xhr');
      fs.mkdirSync(xdir, { recursive: true });
      let n = 0;
      for (const r of resps.filter((r) => ['XHR', 'Fetch'].includes(r.type)).slice(0, 60)) {
        const body = await c.send('Network.getResponseBody', { requestId: r.requestId }, sessionId).catch(() => null);
        if (!body?.body) continue;
        const raw = body.base64Encoded ? Buffer.from(body.body, 'base64').toString('utf8') : body.body;
        fs.writeFileSync(path.join(xdir, `${String(++n).padStart(2, '0')}_${r.status}_${(r.url.split('/').pop() || 'x').slice(0, 40).replace(/[^\w.-]/g, '_')}.txt`), raw);
      }
      const shot = await c.send('Page.captureScreenshot', { format: 'png' }, sessionId);
      fs.writeFileSync(path.join(outdir, 'shot.png'), Buffer.from(shot.data, 'base64'));
      console.log(JSON.stringify({ outdir: path.resolve(outdir), requests: reqs.length, responses: resps.length, xhrBodies: n, title: page.title, url: page.url, localStorageKeys: Object.keys(page.localStorage || {}), cookieLen: (page.cookie || '').length, links: (page.links || []).length }, null, 1));
      return;
    }
    throw new Error('未知子命令: ' + cmd);
  } finally { c.ws.close(); }
}

main().catch((e) => { console.error('ERR ' + e.message); process.exit(1); });
