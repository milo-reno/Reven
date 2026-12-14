#!/usr/bin/env node
/**
 * cdpctl.mjs — 用 CDP 驱动一个真实 Chrome 的单文件工具（零依赖）
 *
 *   node cdpctl.mjs open <url>              打开页面并等加载完
 *   node cdpctl.mjs snap                    列出可交互元素（带序号，供 click/type 用 ref）
 *   node cdpctl.mjs text [selector]         取可见文本（默认 body，截 6000 字）
 *   node cdpctl.mjs click <ref|selector>    点击（ref 来自 snap，如 3；也支持 CSS）
 *   node cdpctl.mjs type <ref|selector> <值> [--enter]
 *   node cdpctl.mjs eval <js表达式>         页面内执行并返回 JSON
 *   node cdpctl.mjs shot [路径]             截图
 *   node cdpctl.mjs tabs                    列出标签页
 *
 * 连接策略：browser.json(ego) → 9222 → 自己拉一个 9222（profile 持久，登录一次即可）
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// 浏览器解析顺序：CHROME_PATH → Chrome 各常见装法 → Edge（同为 Chromium，CDP 一样用）
const CHROME = [
  process.env.CHROME_PATH,
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
  path.join(process.env.LOCALAPPDATA || '', 'Google\\Chrome\\Application\\chrome.exe'),
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
].find((p) => p && fs.existsSync(p)) || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const PROFILE = path.join(os.homedir(), '.dsh', 'mcp-chrome');
const REF_MAP = path.join(os.tmpdir(), 'cdpctl-refs.json');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function alive(base) {
  try { return (await fetch(base + '/json/version', { signal: AbortSignal.timeout(1200) })).ok; } catch { return false; }
}

async function baseUrl() {
  const bj = path.join(process.env.LOCALAPPDATA || '', 'ego-lite-linux', 'browser.json');
  try {
    const j = JSON.parse(fs.readFileSync(bj, 'utf8'));
    if (j.port && await alive('http://127.0.0.1:' + j.port)) return 'http://127.0.0.1:' + j.port;
  } catch { /* ignore */ }
  if (await alive('http://127.0.0.1:9222')) return 'http://127.0.0.1:9222';
  fs.mkdirSync(PROFILE, { recursive: true });
  const child = spawn(CHROME, ['--remote-debugging-port=9222', '--user-data-dir=' + PROFILE, '--no-first-run', '--no-default-browser-check', '--disable-features=CalculateNativeWinOcclusion',
    '--disable-renderer-backgrounding',
    '--disable-background-timer-throttling', '--disable-backgrounding-occluded-windows', '--window-size=1280,900'], { detached: true, stdio: 'ignore' });
  child.unref();
  for (let i = 0; i < 40; i++) { await sleep(400); if (await alive('http://127.0.0.1:9222')) return 'http://127.0.0.1:9222'; }
  throw new Error('Chrome 起不来');
}

class CDP {
  constructor(ws) { this.ws = ws; this.seq = 0; this.pending = new Map(); ws.onmessage = (ev) => {
    let m; try { m = JSON.parse(ev.data); } catch { return; }
    if (m.id && this.pending.has(m.id)) { const { res, rej, t } = this.pending.get(m.id); clearTimeout(t); this.pending.delete(m.id); m.error ? rej(new Error(m.error.message)) : res(m.result); }
  }; }
  send(method, params = {}, timeout = 20000) {
    const id = ++this.seq;
    return new Promise((res, rej) => {
      const t = setTimeout(() => { this.pending.delete(id); rej(new Error('timeout ' + method)); }, timeout);
      this.pending.set(id, { res, rej, t });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expr) {
    const r = await this.send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true, userGesture: true });
    if (r.exceptionDetails) throw new Error((r.exceptionDetails.exception && r.exceptionDetails.exception.description) || 'eval error');
    return r.result ? r.result.value : null;
  }
}

async function connect() {
  const base = await baseUrl();
  const list = await (await fetch(base + '/json/list')).json();
  let page = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
  if (!page) {
    await fetch(base + '/json/new?url=about:blank', { method: 'PUT' }).catch(() => {});
    await sleep(400);
    const again = await (await fetch(base + '/json/list')).json();
    page = again.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
  }
  if (!page) throw new Error('没有 page target');
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('ws fail')); setTimeout(() => rej(new Error('ws timeout')), 8000); });
  return new CDP(ws);
}

function loadRefs() { try { return JSON.parse(fs.readFileSync(REF_MAP, 'utf8')); } catch { return {}; } }
function saveRefs(o) { try { fs.writeFileSync(REF_MAP, JSON.stringify(o)); } catch { /* ignore */ } }

function resolveTarget(arg, refs) {
  if (/^\d+$/.test(String(arg))) {
    const item = refs[String(arg)];
    if (!item) throw new Error('ref ' + arg + ' 不存在，先跑 snap');
    return item;
  }
  return { sel: String(arg) };

}

const cmd = process.argv[2];
const a1 = process.argv[3] || '';
const a2 = process.argv[4] || '';
const rest = process.argv.slice(5);

// 动作日志：让观察窗能看到 agent 刚才做了什么
const LOG = path.join(os.homedir(), '.dsh', 'cdpctl.log');
function logAction() {
  try {
    fs.mkdirSync(path.dirname(LOG), { recursive: true });
    const ts = new Date().toTimeString().slice(0, 8);
    const brief = [cmd, a1, a2].filter(Boolean).join(' ').replace(/\s+/g, ' ').slice(0, 120);
    fs.appendFileSync(LOG, ts + '  ' + brief + '\n', 'utf8');
    const lines = fs.readFileSync(LOG, 'utf8').split('\n');
    if (lines.length > 400) fs.writeFileSync(LOG, lines.slice(-200).join('\n'), 'utf8');
  } catch { /* 日志失败不影响主流程 */ }
}
logAction();
const cdp = await connect();
try {
  await cdp.send('Page.enable').catch(() => {});
  if (cmd === 'open') {
    await cdp.send('Page.navigate', { url: a1 });
    for (let i = 0; i < 60; i++) { await sleep(250); try { if (await cdp.eval('document.readyState') === 'complete') break; } catch { /* 导航中 */ } }
    await sleep(300);
    console.log(JSON.stringify({ ok: true, ...(await cdp.eval('({url:location.href,title:document.title})')) }));
  } else if (cmd === 'snap') {
    const items = await cdp.eval(
      '(function(){var out=[];var els=Array.from(document.querySelectorAll("a,button,input,select,textarea,[role=button],[onclick]"));' +
      'els.forEach(function(e){if(out.length>=80)return;var r=e.getBoundingClientRect();if(r.width<1||r.height<1)return;' +
      'var t=(e.innerText||e.value||e.placeholder||e.getAttribute("aria-label")||"").trim().replace(/\\s+/g," ").slice(0,60);' +
      'out.push({tag:e.tagName.toLowerCase(),type:e.type||"",text:t,href:e.href||"",id:e.id||"",name:e.name||""});});return out;})()'
    );
    const refs = {};
    (items || []).forEach((it, i) => { refs[String(i)] = { sel: null, info: it }; });
    saveRefs(refs);
    console.log(JSON.stringify({ ok: true, count: (items || []).length, items: (items || []).map((it, i) => Object.assign({ ref: i }, it)) }, null, 1));
  } else if (cmd === 'text') {
    const sel = JSON.stringify(a1 || 'body');
    const t = await cdp.eval('(function(){var e=document.querySelector(' + sel + ')||document.body;return e?e.innerText:"";})()');
    console.log(String(t || '').slice(0, 6000));
  } else if (cmd === 'click') {
    const refs = loadRefs();
    const target = resolveTarget(a1, refs);
    let expr;
    if (target.info) {
      const i = Number(a1);
      expr = '(function(){var els=Array.from(document.querySelectorAll("a,button,input,select,textarea,[role=button],[onclick]"));' +
        'var vis=els.filter(function(e){var r=e.getBoundingClientRect();return r.width>1&&r.height>1;});var e=vis[' + i + '];' +
        'if(!e)return {ok:false,reason:"gone"};e.scrollIntoView({block:"center"});e.click();return {ok:true,text:(e.innerText||e.value||"").trim().slice(0,60)};})()';
    } else {
      expr = '(function(){var e=document.querySelector(' + JSON.stringify(target.sel) + ');if(!e)return {ok:false,reason:"notfound"};e.scrollIntoView({block:"center"});e.click();return {ok:true,text:(e.innerText||e.value||"").trim().slice(0,60)};})()';
    }
    console.log(JSON.stringify(await cdp.eval(expr)));
  } else if (cmd === 'type') {
    const refs = loadRefs();
    const target = resolveTarget(a1, refs);
    const val = JSON.stringify(a2);
    const enter = rest.includes('--enter') ? 'true' : 'false';
    let expr;
    if (target.info) {
      const i = Number(a1);
      expr = '(function(){var els=Array.from(document.querySelectorAll("input,textarea,select"));var vis=els.filter(function(e){var r=e.getBoundingClientRect();return r.width>1&&r.height>1;});var e=vis[' + i + '];' +
        'if(!e)return {ok:false,reason:"gone"};e.focus();e.value=' + val + ';e.dispatchEvent(new Event("input",{bubbles:true}));e.dispatchEvent(new Event("change",{bubbles:true}));' +
        'if(' + enter + '){if(e.form&&e.form.requestSubmit)e.form.requestSubmit();else e.dispatchEvent(new KeyboardEvent("keydown",{key:"Enter",keyCode:13,bubbles:true}));}' +
        'return {ok:true,tag:e.tagName};})()';
    } else {
      expr = '(function(){var e=document.querySelector(' + JSON.stringify(target.sel) + ');if(!e)return {ok:false,reason:"notfound"};e.focus();e.value=' + val + ';e.dispatchEvent(new Event("input",{bubbles:true}));e.dispatchEvent(new Event("change",{bubbles:true}));' +
        'if(' + enter + '){if(e.form&&e.form.requestSubmit)e.form.requestSubmit();else e.dispatchEvent(new KeyboardEvent("keydown",{key:"Enter",keyCode:13,bubbles:true}));}' +
        'return {ok:true,tag:e.tagName};})()';
    }
    console.log(JSON.stringify(await cdp.eval(expr)));
  } else if (cmd === 'eval') {
    console.log(JSON.stringify({ ok: true, value: await cdp.eval(a1) }));
  } else if (cmd === 'evalfile') {
    const src = fs.readFileSync(a1, 'utf8');
    console.log(JSON.stringify({ ok: true, value: await cdp.eval(src) }));
  } else if (cmd === 'shot') {
    const out = a1 || path.join(process.cwd(), 'shot-' + Date.now() + '.png');
    const r = await cdp.send('Page.captureScreenshot', { format: 'png' });
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, Buffer.from(r.data, 'base64'));
    console.log(JSON.stringify({ ok: true, path: out, bytes: fs.statSync(out).size }));
  } else if (cmd === 'tabs') {
    const base = await baseUrl();
    const list = await (await fetch(base + '/json/list')).json();
    console.log(JSON.stringify((list || []).filter((t) => t.type === 'page').map((t) => ({ title: t.title, url: t.url })), null, 1));
  } else {
    console.log('用法: open|snap|text|click|type|eval|shot|tabs');
    process.exitCode = 1;
  }
} finally { try { cdp.ws.close(); } catch { /* ignore */ } }
// 同上：WebSocket 刚 close 就 process.exit 会触发 Node 24.17/Windows 的 libuv 断言
if (process.exitCode === undefined || process.exitCode === 0) process.exitCode = 0;