#!/usr/bin/env node
// browser.mjs —— 常驻浏览器控制守护（CDP over WebSocket + 本地 HTTP API）
//
// 相比 bin\ctfeval.mjs（每次 spawn Node + 连 CDP + 传 target id + 先写 JS 文件，一次 1~2 秒），
// 本守护长连接复用，并且提供了 MCP 最好用的那部分：**页面快照 + ref 点按**。
//
// 启动（后台）：
//   node bin\browser.mjs serve --port 9777 --cdp 9336
//
// 用法：
//   curl "http://127.0.0.1:9777/tabs"
//   curl "http://127.0.0.1:9777/snap?tab=杨磊磊"                  ← 结构化快照（带 ref）
//   curl -X POST "http://127.0.0.1:9777/click?tab=杨磊磊&ref=23"   ← 按 ref 点（也可以 --data "css选择器"）
//   curl -X POST "http://127.0.0.1:9777/type?tab=杨磊磊&ref=7" --data "文字"
//   curl "http://127.0.0.1:9777/eval?tab=杨磊磊&body=document.title"
//   curl -X POST "http://127.0.0.1:9777/eval?tab=handsOn" --data-binary "@x.js"
//   curl "http://127.0.0.1:9777/nav?tab=handsOn&url=https://example.com"
//   curl "http://127.0.0.1:9777/wait?tab=handsOn&sel=.done&ms=15000"
//   curl "http://127.0.0.1:9777/shot?tab=handsOn&out=exp\\_browser\\a.png"
//   curl "http://127.0.0.1:9777/netlog?tab=handsOn"   /  netdump
//
// tab 取值：标签页 id 前缀 / URL 子串（hands_on、theory）/ 页面里的账号姓名
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { URL, fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
if (argv[0] !== 'serve') {
  console.log('用法: node bin\\browser.mjs serve [--port 9777] [--cdp 9336]');
  process.exit(1);
}
const getArg = (k, d) => { const i = argv.indexOf('--' + k); return i >= 0 ? argv[i + 1] : d; };
const PORT = parseInt(getArg('port', '9777'), 10);
const CDP_PORT = parseInt(getArg('cdp', '9336'), 10);
const CDP = `http://127.0.0.1:${CDP_PORT}`;

const conns = new Map();

function connect(targetId) {
  const existing = conns.get(targetId);
  if (existing && existing.ws && existing.ws.readyState === 1) return Promise.resolve(existing);
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${CDP_PORT}/devtools/page/${targetId}`);
    const conn = { ws, seq: 0, pending: new Map() };
    ws.addEventListener('open', () => { conns.set(targetId, conn); resolve(conn); });
    ws.addEventListener('error', (e) => { conns.delete(targetId); reject(new Error('ws error: ' + (e.message || 'connect failed'))); });
    ws.addEventListener('close', () => { conns.delete(targetId); });
    ws.addEventListener('message', (ev) => {
      let msg;
      try { msg = JSON.parse(typeof ev.data === 'string' ? ev.data : String(ev.data)); } catch (e) { return; }
      if (msg.id && conn.pending.has(msg.id)) {
        const p = conn.pending.get(msg.id);
        conn.pending.delete(msg.id);
        if (msg.error) p.reject(new Error(JSON.stringify(msg.error))); else p.resolve(msg.result);
      }
    });
  });
}

function send(conn, method, params) {
  const id = ++conn.seq;
  return new Promise((resolve, reject) => {
    conn.pending.set(id, { resolve, reject });
    conn.ws.send(JSON.stringify({ id, method, params: params || {} }));
    setTimeout(() => {
      if (conn.pending.has(id)) { conn.pending.delete(id); reject(new Error('CDP timeout: ' + method)); }
    }, 45000);
  });
}

async function listTargets() {
  const r = await fetch(CDP + '/json/list');
  const all = await r.json();
  return all.filter((t) => t.type === 'page' && !/^(devtools|chrome-error)/.test(t.url));
}

async function evalIn(targetId, expr) {
  const conn = await connect(targetId);
  const r = await send(conn, 'Runtime.evaluate', {
    expression: expr, returnByValue: true, awaitPromise: true, userGesture: true, timeout: 40000,
  });
  if (r.exceptionDetails) {
    const d = r.exceptionDetails;
    const msg = (d.exception && (d.exception.description || d.exception.value)) || d.text || 'eval failed';
    throw new Error('页面异常: ' + msg);
  }
  return r.result && r.result.value;
}

async function whoOf(targetId) {
  try { return await evalIn(targetId, "(JSON.parse(sessionStorage.getItem('userInfo')||'{}').name)||''"); }
  catch (e) { return ''; }
}

async function resolveTab(spec) {
  const tabs = await listTargets();
  if (!tabs.length) throw new Error('没有可用标签页');
  if (!spec) return tabs[0];
  const s = String(spec).toLowerCase();
  const byId = tabs.find((t) => t.id.toLowerCase().startsWith(s));
  if (byId) return byId;
  const byUrl = tabs.find((t) => t.url.toLowerCase().includes(s));
  if (byUrl) return byUrl;
  for (const t of tabs) {
    const who = await whoOf(t.id);
    if (who && String(who).toLowerCase().includes(s)) return t;
  }
  throw new Error('找不到标签页 "' + spec + '"；现有：' +
    tabs.map((t) => t.id.slice(0, 8) + ' ' + t.url.slice(0, 60)).join(' | '));
}

// ---------------- 快照脚本（注入页面执行） ----------------
const SNAP_JS = `
(() => {
  document.querySelectorAll('[data-dsh-ref]').forEach((e) => e.removeAttribute('data-dsh-ref'));
  const sel = 'a,button,input,select,textarea,label,' +
    '[role=button],[role=link],[role=tab],[role=radio],[role=checkbox],[role=option],' +
    '[class*=anwer_card],[class*=answer_card],[class*=card],h1,h2,h3,h4,li,td,th';
  const nodes = [];
  let i = 0;
  for (const el of document.querySelectorAll(sel)) {
    const r = el.getBoundingClientRect();
    const st = getComputedStyle(el);
    if ((r.width === 0 && r.height === 0) || st.visibility === 'hidden' || st.display === 'none') continue;
    const txt = (el.innerText || '').trim().replace(/\\s+/g, ' ');
    const val = (el.value !== undefined && el.value !== null) ? String(el.value) : '';
    const ph = el.getAttribute('placeholder') || '';
    const label = txt || val || ph || el.getAttribute('aria-label') || '';
    if (!label && el.tagName !== 'INPUT' && el.tagName !== 'BUTTON') continue;
    i += 1;
    el.setAttribute('data-dsh-ref', String(i));
    const o = { ref: i, tag: el.tagName.toLowerCase(), text: label.slice(0, 90) };
    if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') {
      o.type = el.type || el.tagName.toLowerCase();
      if (val) o.value = val.slice(0, 60);
      if (el.checked) o.checked = true;
      if (ph) o.placeholder = ph.slice(0, 40);
    }
    if (el.disabled) o.disabled = true;
    if (el.className && typeof el.className === 'string') o.cls = el.className.slice(0, 60);
    if (el.tagName === 'A' && el.href) o.href = el.href.slice(0, 100);
    nodes.push(o);
    if (nodes.length >= 220) break;
  }
  return JSON.stringify({ url: location.href, title: document.title, count: nodes.length, nodes });
})()`;

// ---------------- HTTP 服务 ----------------
function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://127.0.0.1');
  const q = Object.fromEntries(u.searchParams);
  const route = u.pathname.replace(/^\/+/, '') || 'tabs';
  const reply = (code, obj) => {
    res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(typeof obj === 'string' ? obj : JSON.stringify(obj, null, 1));
  };
  try {
    if (route === 'ping') return reply(200, { ok: true, cdp: CDP, port: PORT });

    if (route === 'tabs') {
      const tabs = await listTargets();
      const out = [];
      for (const t of tabs) {
        out.push({ id: t.id, short: t.id.slice(0, 8), url: t.url, title: (t.title || '').slice(0, 60), who: await whoOf(t.id) });
      }
      return reply(200, out);
    }

    const tabSpec = q.tab || '';

    if (route === 'nav') {
      const t = await resolveTab(tabSpec);
      const conn = await connect(t.id);
      await send(conn, 'Page.enable');
      await send(conn, 'Page.navigate', { url: q.url || '' });
      return reply(200, { ok: true, tab: t.id });
    }

    if (route === 'shot') {
      const t = await resolveTab(tabSpec);
      const conn = await connect(t.id);
      const r = await send(conn, 'Page.captureScreenshot', { format: 'png' });
      const out = q.out || path.join(process.cwd(), 'shot_' + Date.now() + '.png');
      fs.writeFileSync(out, Buffer.from(r.data, 'base64'));
      return reply(200, { ok: true, path: out, bytes: fs.statSync(out).size });
    }

    if (route === 'snap') {
      const t = await resolveTab(tabSpec);
      const raw = await evalIn(t.id, SNAP_JS);
      const obj = JSON.parse(raw);
      return reply(200, { ok: true, tab: t.id, ...obj });
    }

    if (route === 'eval') {
      let js = q.body || q.js || '';
      if (req.method === 'POST') {
        const b = await readBody(req);
        if (b) js = b;
      }
      if (!js) return reply(400, { error: '需要 JS（?body=… 或 POST body）' });
      const t = await resolveTab(tabSpec);
      return reply(200, { ok: true, tab: t.id, value: await evalIn(t.id, js) });
    }

    if (route === 'click') {
      const bodyTxt = await readBody(req);
      const ref = q.ref || (/^\d+$/.test(bodyTxt.trim()) ? bodyTxt.trim() : '');
      const sel = ref ? '[data-dsh-ref="' + ref + '"]' : (bodyTxt.trim() || q.sel || '');
      if (!sel) return reply(400, { error: '需要 ref= 或选择器' });
      const t = await resolveTab(tabSpec);
      const js = '(() => { const el = document.querySelector(' + JSON.stringify(sel) + '); if (!el) return "NOT_FOUND";' +
        ' el.scrollIntoView({block:"center"});' +
        ' const r = el.getBoundingClientRect();' +
        ' const ev = (ty) => el.dispatchEvent(new MouseEvent(ty, {bubbles:true, clientX:r.left+r.width/2, clientY:r.top+r.height/2}));' +
        ' ev("mousedown"); ev("mouseup"); ev("click");' +
        ' return "CLICKED:" + (el.innerText||"").slice(0,40); })()';
      return reply(200, { ok: true, result: await evalIn(t.id, js) });
    }

    if (route === 'type') {
      const bodyTxt = await readBody(req);
      const ref = q.ref || '';
      const sel = ref ? '[data-dsh-ref="' + ref + '"]' : (q.sel || '');
      const text = q.text !== undefined ? q.text : bodyTxt;
      if (!sel) return reply(400, { error: '需要 ref= 或 sel=' });
      const t = await resolveTab(tabSpec);
      const js = '(() => { const el = document.querySelector(' + JSON.stringify(sel) + '); if (!el) return "NOT_FOUND";' +
        ' el.focus();' +
        ' const d = Object.getOwnPropertyDescriptor(el.__proto__, "value");' +
        ' if (d && d.set) d.set.call(el, ' + JSON.stringify(text) + '); else el.value = ' + JSON.stringify(text) + ';' +
        ' el.dispatchEvent(new Event("input", {bubbles:true}));' +
        ' el.dispatchEvent(new Event("change", {bubbles:true})); return "TYPED"; })()';
      return reply(200, { ok: true, result: await evalIn(t.id, js) });
    }

    if (route === 'wait') {
      const t = await resolveTab(tabSpec);
      const sel = q.sel || '';
      const ms = parseInt(q.ms || '15000', 10);
      const t0 = Date.now();
      while (Date.now() - t0 < ms) {
        const ok = await evalIn(t.id, '!!document.querySelector(' + JSON.stringify(sel) + ')');
        if (ok) return reply(200, { ok: true, waited: Date.now() - t0 });
        await new Promise((r) => setTimeout(r, 400));
      }
      return reply(200, { ok: false, timeout: ms });
    }

    if (route === 'netlog') {
      const t = await resolveTab(tabSpec);
      const js = fs.readFileSync(path.join(HERE, 'netlog.js'), 'utf8');
      return reply(200, { ok: true, result: await evalIn(t.id, js) });
    }

    if (route === 'netdump') {
      const t = await resolveTab(tabSpec);
      const js = fs.readFileSync(path.join(HERE, 'netlog_dump.js'), 'utf8');
      return reply(200, { ok: true, value: await evalIn(t.id, js) });
    }

    return reply(404, {
      error: 'unknown route',
      routes: ['ping', 'tabs', 'snap', 'eval', 'nav', 'click', 'type', 'wait', 'shot', 'netlog', 'netdump'],
    });
  } catch (e) {
    return reply(500, { error: String((e && e.message) || e) });
  }
});

server.listen(PORT, '127.0.0.1', () => {
  console.log('[browser] 守护已起: http://127.0.0.1:' + PORT + '  (CDP ' + CDP + ')');
});
