#!/usr/bin/env node
/**
 * liveview.mjs — 把 agent 的 Chrome 实时画面做成一个网页（零依赖）
 *   node liveview.mjs [--port 9333] [--cdp 9222]
 *   浏览器面板打开 http://127.0.0.1:9333/live 即可看画面、可点击、可滚动
 */
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const argv = process.argv.slice(2);
function argOf(flag, def) { const i = argv.indexOf(flag); return i >= 0 && argv[i + 1] ? argv[i + 1] : def; }
const PORT = Number(argOf('--port', 9333));
const CDP_PORT = Number(argOf('--cdp', 9222));
const WORKSPACE = argOf('--root', process.cwd());
const GATE_STATE = path.join(process.env.DSH_HOME || path.join(os.homedir(), '.dsh'), 'ctf-gate', 'state.json');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function cdpBase() {
  const bj = path.join(process.env.LOCALAPPDATA || '', 'ego-lite-linux', 'browser.json');
  try { const j = JSON.parse(fs.readFileSync(bj, 'utf8')); if (j.port) {
    const ok = await fetch('http://127.0.0.1:' + j.port + '/json/version', { signal: AbortSignal.timeout(800) }).then(() => true).catch(() => false);
    if (ok) return 'http://127.0.0.1:' + j.port; } } catch { /* ignore */ }
  return 'http://127.0.0.1:' + CDP_PORT;
}

class Conn {
  constructor(ws) { this.ws = ws; this.seq = 0; this.pending = new Map(); this.handlers = new Map();
    ws.onmessage = (ev) => {
      let m; try { m = JSON.parse(ev.data); } catch { return; }
      if (m.id && this.pending.has(m.id)) { const { res, rej, t } = this.pending.get(m.id); clearTimeout(t); this.pending.delete(m.id); m.error ? rej(new Error(m.error.message)) : res(m.result); return; }
      if (m.method && this.handlers.has(m.method)) { for (const h of this.handlers.get(m.method)) { try { h(m.params); } catch { /* ignore */ } } }
    };
  }
  on(method, fn) { if (!this.handlers.has(method)) this.handlers.set(method, new Set()); this.handlers.get(method).add(fn); return () => this.handlers.get(method).delete(fn); }
  send(method, params = {}, timeout = 20000) {
    const id = ++this.seq;
    return new Promise((res, rej) => {
      const t = setTimeout(() => { this.pending.delete(id); rej(new Error('timeout ' + method)); }, timeout);
      this.pending.set(id, { res, rej, t });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
}

let conn = null;
async function connect() {
  if (conn && conn.ws.readyState === 1) return conn;
  const base = await cdpBase();
  const list = await (await fetch(base + '/json/list')).json();
  let page = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
  if (!page) throw new Error('没有 page target（先让 agent 打开一个页面）');
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('ws fail')); setTimeout(() => rej(new Error('ws timeout')), 8000); });
  conn = new Conn(ws);
  await conn.send('Page.enable').catch(() => {});
  return conn;
}

const PAGE_HTML = [
  '<!doctype html><meta charset=utf-8><title>agent browser</title>',
  '<style>html,body{margin:0;min-height:100%;background:#f6f7f9;color:#333}',
  '#wrap{position:absolute;left:0;right:0;top:0;bottom:24px;overflow:auto}',
  '#v{display:block;width:100%;height:auto;cursor:default}',
  '#bar{position:fixed;left:0;right:0;bottom:0;padding:3px 8px;font:11px/1.4 system-ui;color:#666;background:#e9ebefcc;display:flex;gap:12px}',
  '</style>',
  '<div id=wrap><img id=v></div>',
  '<div id=log style="position:fixed;left:0;right:0;bottom:22px;padding:2px 8px;font:11px/1.4 ui-monospace,monospace;color:#555;background:#eef0f3cc;max-height:64px;overflow:auto"></div>',
  '<div id=bar><span id=st>连接中…</span><span id=url></span></div>',
  '<script>',
  'const v=document.getElementById("v"),st=document.getElementById("st"),u=document.getElementById("url");',
  'const es=new EventSource("/frames");',
  'es.onmessage=function(e){try{const d=JSON.parse(e.data);if(d.img){v.src=d.img;}if(d.url){u.textContent=d.url;}st.textContent="live";}catch(x){}};',
  'es.onerror=function(){st.textContent="断开了，重连中…";};',

  'v.addEventListener("click",function(ev){const r=v.getBoundingClientRect();const x=(ev.clientX-r.left)/r.width,y=(ev.clientY-r.top)/r.height;fetch("/click?x="+x+"&y="+y);});',
  'v.addEventListener("wheel",function(ev){ev.preventDefault();fetch("/wheel?dy="+ev.deltaY);},{passive:false});',
  '</script>'
].join('');

const clients = new Set();
function broadcast(obj) { const line = 'data: ' + JSON.stringify(obj) + '\n\n'; for (const res of clients) { try { res.write(line); } catch { /* ignore */ } } }

const CHROME_EXE = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CHROME_PROFILE = path.join(os.homedir(), '.dsh', 'mcp-chrome');
async function ensureChrome() {
  const aliveAt = async (p) => { try { return (await fetch('http://127.0.0.1:' + p + '/json/version', { signal: AbortSignal.timeout(1000) })).ok; } catch { return false; } };
  if (await aliveAt(CDP_PORT)) return;
  try {
    fs.mkdirSync(CHROME_PROFILE, { recursive: true });
    const { spawn } = await import('node:child_process');
    const child = spawn(CHROME_EXE, [
      '--remote-debugging-port=' + CDP_PORT,
      '--user-data-dir=' + CHROME_PROFILE,
      '--no-first-run', '--no-default-browser-check',
      '--disable-features=CalculateNativeWinOcclusion',
      '--disable-backgrounding-occluded-windows',
      '--disable-renderer-backgrounding',
      '--disable-background-timer-throttling',
      '--window-size=1280,900'
    ], { detached: true, stdio: 'ignore' });
    child.unref();
    for (let i = 0; i < 40; i++) { await sleep(500); if (await aliveAt(CDP_PORT)) break; }
  } catch { /* 起不来就等用户手动开 */ }
}
let streaming = false;
let lastFrameAt = 0;
const MIN_FRAME_MS = 33; // 上限 30fps
let frameCount = 0;
async function startStream() {
  if (streaming || clients.size === 0) return;
  streaming = true;
  try {
    const c = await connect();
    c.on('Page.screencastFrame', (p) => {
      frameCount++;
      const now = Date.now();
      // 节流：丢掉过密的帧，保证约 30fps 且不淹掉前端
      if (clients.size > 0 && now - lastFrameAt >= MIN_FRAME_MS) {
        lastFrameAt = now;
        broadcast({ img: 'data:image/jpeg;base64,' + p.data });
      }
      c.send('Page.screencastFrameAck', { sessionId: p.sessionId }).catch(() => {});
    });
    await c.send('Emulation.setFocusEmulationEnabled', { enabled: true }).catch(() => {});
    await c.send('Page.setWebLifecycleState', { state: 'active' }).catch(() => {});
    await c.send('Page.startScreencast', { format: 'jpeg', quality: 40, maxWidth: 900, maxHeight: 680, everyNthFrame: 1 });
    const info = await c.send('Runtime.evaluate', { expression: 'location.href', returnByValue: true }).catch(() => null);
    if (info && info.result) broadcast({ url: info.result.value });
  } catch (err) {
    streaming = false;
    broadcast({ url: 'CDP: ' + err.message });
  }
}

// 兜底：页面长时间无变化时，每 2.5 秒补一帧（保证切到静态页也有画面）
setInterval(async () => {
  if (clients.size === 0) return;
  const before = frameCount;
  await new Promise((r) => setTimeout(r, 1500));
  if (frameCount !== before) return;
  try {
    const c = await connect();
    const shot = await c.send('Page.captureScreenshot', { format: 'jpeg', quality: 45 });
    if (shot && shot.data) broadcast({ img: 'data:image/jpeg;base64,' + shot.data });
    const info = await c.send('Runtime.evaluate', { expression: 'location.href', returnByValue: true }).catch(() => null);
    if (info && info.result) broadcast({ url: info.result.value });
  } catch { /* ignore */ }
}, 2500);

function readJson(p, def) { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return def; } }
function teamData() {
  const st = readJson(GATE_STATE, { challenges: {} });
  const expDir = path.join(WORKSPACE, 'exp');
  const rows = [];
  const seen = new Set();
  const ch = st.challenges || {};
  for (const qid of Object.keys(ch)) {
    seen.add(qid);
    const c = ch[qid];
    const res = readJson(path.join(expDir, qid, 'RESULT.json'), null);
    const stt2 = readJson(path.join(expDir, qid, 'STATUS.json'), null);
    const ageMin2 = stt2 && stt2.at ? Math.round((Date.now() - Date.parse(stt2.at)) / 60000) : null;
    rows.push({ qid, count: c.count || 0, cap: c.cap || 40, level: c.level || null, closed: !!c.closed, checks: (c.lastChecks || []).map(x => x.ok), status: res ? res.status : (stt2 ? 'running' : 'running'), next: (res && res.next) || '', phase: stt2 ? stt2.phase : null, note: stt2 ? (stt2.note || '') : '', ageMin: ageMin2, stale: ageMin2 !== null && ageMin2 > 15 });
  }
  try {
    for (const d of fs.readdirSync(expDir, { withFileTypes: true })) {
      if (!d.isDirectory() || d.name === '_team' || seen.has(d.name)) continue;
      const res = readJson(path.join(expDir, d.name, 'RESULT.json'), null);
      const stt = readJson(path.join(expDir, d.name, 'STATUS.json'), null);
      const cnt = (f) => { try { return fs.readFileSync(path.join(expDir, d.name, f), 'utf8').trim().split('\n').filter(Boolean).length; } catch { return 0; } };
      const facts = cnt('FINDINGS.jsonl'), tries = cnt('TRIED.jsonl');
      const ageMin = stt && stt.at ? Math.round((Date.now() - Date.parse(stt.at)) / 60000) : null;
      rows.push({ qid: d.name, count: 0, cap: 40, level: null, closed: false, checks: [], status: res ? res.status : (stt ? 'running' : 'pending'), next: (res && res.next) || '', phase: stt ? stt.phase : null, note: stt ? (stt.note || '') : '', ageMin, stale: ageMin !== null && ageMin > 15, facts, tries });
    }
  } catch { /* 无 exp */ }
  rows.sort((a, b) => String(a.qid).localeCompare(String(b.qid)));
  let actions = [];
  try { actions = fs.readFileSync(path.join(process.env.DSH_HOME || path.join(os.homedir(), '.dsh'), 'cdpctl.log'), 'utf8').trim().split('\n').slice(-3); } catch { /* 无日志 */ }
  return { rows, actions, at: Date.now() };
}
const TEAM_HTML = [
  '<!doctype html><meta charset=utf-8><title>team</title>',
  '<style>',
  'html,body{margin:0;background:#f6f7f9;color:#222;font:12px/1.5 system-ui}',
  '#hdr{display:flex;gap:8px;align-items:center;padding:4px 8px;background:#fff;border-bottom:1px solid #e3e5e9;cursor:pointer}',
  '#hdr b{font-weight:600}#hdr .m{color:#888}',
  '#tbl{display:none;max-height:30vh;overflow:auto;background:#fff;border-bottom:1px solid #e3e5e9}',
  '#tbl.open{display:block}',
  'table{width:100%;border-collapse:collapse}td{padding:2px 8px;border-bottom:1px solid #f0f2f5;white-space:nowrap}',
  '#v{display:block;width:100%;height:auto;cursor:crosshair}',
  '#log{position:fixed;left:0;right:0;bottom:0;padding:2px 8px;font:10.5px/1.45 ui-monospace,monospace;color:#666;background:#eef0f3e6;max-height:52px;overflow:hidden}',
  '</style>',
  '<div id=hdr><b id=sum>加载中…</b><span class=m id=st></span><span class=m id=url style="margin-left:auto;max-width:50%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"></span></div>',
  '<div id=tbl><table><tbody id=tb></tbody></table></div>',
  '<img id=v>',
  '<div id=log></div>',
  '<script>',
  'const sum=document.getElementById("sum"),tb=document.getElementById("tb"),tbl=document.getElementById("tbl"),v=document.getElementById("v"),st=document.getElementById("st"),uu=document.getElementById("url"),lg=document.getElementById("log");',
  'document.getElementById("hdr").onclick=function(){tbl.classList.toggle("open");};',
  'function pull(){fetch("/team/data").then(r=>r.json()).then(function(j){',
  '  var n=j.rows.length,solved=j.rows.filter(function(r){return r.status==="solved"}).length;',
  '  sum.textContent=n+" 题 · 解出 "+solved+" · 其余 "+(n-solved);',
  '  tb.innerHTML=j.rows.map(function(r){var c=r.checks.map(function(o){return o?"✓":"✗"}).join("")||"-";',
  '    var ph=r.phase?(" · "+r.phase+(r.ageMin!==null?" "+r.ageMin+"m":"")+(r.stale?" ⚠":"")):"";',
  '    return "<tr><td>"+r.qid+"</td><td>"+r.status+ph+"</td><td>"+r.count+"/"+r.cap+"</td><td>"+c+"</td></tr>";}).join("");',
  '  lg.innerHTML=(j.actions||[]).slice(-3).map(function(a){return "<div>"+a+"</div>";}).join("");',
  '}).catch(function(){});}',
  'pull();setInterval(pull,4000);',
  'const es=new EventSource("/frames");',
  'es.onmessage=function(e){try{const d=JSON.parse(e.data);if(d.img)v.src=d.img;if(d.url)uu.textContent=d.url;st.textContent="●";}catch(x){}};',
  'es.onerror=function(){st.textContent="○";};',
  'v.addEventListener("click",function(ev){const r=v.getBoundingClientRect();fetch("/click?x="+((ev.clientX-r.left)/r.width)+"&y="+((ev.clientY-r.top)/r.height));});',
  'v.addEventListener("wheel",function(ev){ev.preventDefault();fetch("/wheel?dy="+ev.deltaY);},{passive:false});',
  '</script>'
].join('');
const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://127.0.0.1');
  if (u.pathname === '/live') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(PAGE_HTML); return;
  }
  if (u.pathname === '/frames') {
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'keep-alive' });
    res.write(': ok\n\n');
    clients.add(res);
    req.on('close', () => clients.delete(res));
    startStream().catch((e) => broadcast({ url: 'CDP: ' + e.message }));
    return;
  }
  if (u.pathname === '/resize') {
    try {
      const w = Math.max(320, Math.min(1920, Number(u.searchParams.get('w')) || 0));
      const h = Math.max(240, Math.min(1400, Number(u.searchParams.get('h')) || 0));
      const c = await connect();
      await c.send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: false });
      res.writeHead(200); res.end('ok ' + w + 'x' + h);
    } catch (e) { res.writeHead(500); res.end(String(e.message)); }
    return;
  }
  if (u.pathname === '/click') {
    const x = Number(u.searchParams.get('x')); const y = Number(u.searchParams.get('y'));
    try {
      const c = await connect();
      const size = await c.send('Runtime.evaluate', { expression: 'JSON.stringify({w:innerWidth,h:innerHeight})', returnByValue: true });
      const dim = JSON.parse(size.result.value);
      const px = Math.round(x * dim.w), py = Math.round(y * dim.h);
      await c.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: px, y: py });
      await c.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: px, y: py, button: 'left', clickCount: 1 });
      await c.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: px, y: py, button: 'left', clickCount: 1 });
      res.writeHead(200); res.end('ok');
    } catch (e) { res.writeHead(500); res.end(String(e.message)); }
    return;
  }
  if (u.pathname === '/wheel') {
    try {
      const c = await connect();
      await c.send('Input.dispatchMouseEvent', { type: 'mouseWheel', x: 400, y: 300, deltaX: 0, deltaY: Number(u.searchParams.get('dy') || 0) });
      res.writeHead(200); res.end('ok');
    } catch (e) { res.writeHead(500); res.end(String(e.message)); }
    return;
  }
  if (u.pathname === '/team') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(TEAM_HTML); return;
  }
  if (u.pathname === '/team/data') {
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(teamData())); return;
  }
  res.writeHead(404); res.end('no');
});

ensureChrome().catch(() => {});

server.listen(PORT, '127.0.0.1', () => {
  console.log('live view: http://127.0.0.1:' + PORT + '/live');
});