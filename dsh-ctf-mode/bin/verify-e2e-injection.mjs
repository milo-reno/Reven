// End-to-end verification for the CTF preset's `time-context` row.
//
// Drives the shadow web profile (profiles/ctfverify) through CDP in a Chrome that
// already listens on a debugging port: dismiss the preview modal, type a one-line
// prompt into the composer, press Enter, then poll the session log for a REAL
// time-context injection (structural check: user/message with
// source.kind === 'time-context'), not a text match.
//
// Usage:
//   node verify-e2e-injection.mjs --port 9336 --url <shadowUrl> [--prompt "..."] [--out <dir>]
//
// 2026-10-18 用它证明了 ctf 预设的 time-context 真注入：会话 0e88a39c，
// preset=ctf，1 条读数 "Time sampled while preparing turn 1, step 1:
// 2026-10-18T22:49:43+08:00[Asia/Shanghai]"。证据见 dsh666\exp\verify-timectx\EVIDENCE.md。
import fs from 'node:fs';
import path from 'node:path';
import { readSessionText } from './lib/session-log.mjs';

const argv = process.argv.slice(2);
const flag = (name, fallback) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : fallback;
};

const PORT = Number(flag('port', 9336));
const URL_ = flag('url');
const PROMPT = flag('prompt', 'time-context 端到端验证：只回复 ok');
const OUT = flag('out', path.join(process.env.TEMP ?? '.', 'timectx-verify'));
const SESSIONS_ROOT = path.join(process.env.USERPROFILE ?? '', '.dsh', 'sessions');
const DEADLINE_MS = Number(flag('deadline', 180000));

if (!URL_) {
  console.error('need --url <shadow web url>');
  process.exit(2);
}
fs.mkdirSync(OUT, { recursive: true });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function browserWs() {
  const res = await fetch(`http://127.0.0.1:${PORT}/json/version`);
  const info = await res.json();
  return info.webSocketDebuggerUrl;
}

class Cdp {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
      }
    });
  }
  send(method, params = {}, sessionId) {
    const id = ++this.id;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify(payload));
      setTimeout(() => {
        if (this.pending.delete(id)) reject(new Error(`timeout: ${method}`));
      }, 60000);
    });
  }
  async evaluate(expression, sessionId) {
    const r = await this.send(
      'Runtime.evaluate',
      { expression, returnByValue: true, awaitPromise: true },
      sessionId,
    );
    if (r?.exceptionDetails) throw new Error(`page exception: ${JSON.stringify(r.exceptionDetails).slice(0, 300)}`);
    return r?.result?.value;
  }
  close() {
    try {
      this.ws.close();
    } catch {}
  }
}

/** Newest session directory whose header was written after `sinceMs`. */
function newestSessionAfter(sinceMs) {
  const candidates = [];
  for (const dir of fs.readdirSync(SESSIONS_ROOT)) {
    const full = path.join(SESSIONS_ROOT, dir);
    let st;
    try {
      st = fs.statSync(full);
    } catch {
      continue;
    }
    if (!st.isDirectory()) continue;
    for (const sub of fs.readdirSync(full)) {
      const log = path.join(full, sub, 'session.v4.jsonl.zstd');
      if (!fs.existsSync(log)) continue;
      const m = fs.statSync(log).mtimeMs;
      if (m >= sinceMs) candidates.push({ log, m });
    }
  }
  candidates.sort((a, b) => b.m - a.m);
  return candidates[0] ?? null;
}

/** Structural scan: count real time-context injections and read the header preset. */
function inspect(log) {
  const { text } = readSessionText(log);
  let preset = '?';
  let injections = 0;
  let first = '';
  for (const line of text.split('\n')) {
    if (!line.startsWith('{')) continue;
    let ev;
    try {
      ev = JSON.parse(line);
    } catch {
      continue;
    }
    if (ev.type === 'session') preset = ev.agentPreset ?? '?';
    else if (ev.type === 'user/message' && ev.data?.source?.kind === 'time-context') {
      injections++;
      if (!first) first = (ev.data.source.sections?.[0]?.text ?? '').split('\n')[0];
    }
  }
  return { preset, injections, first };
}

const startedAt = Date.now();
const ws = new WebSocket(await browserWs());
await new Promise((resolve, reject) => {
  ws.addEventListener('open', resolve, { once: true });
  ws.addEventListener('error', reject, { once: true });
});
const cdp = new Cdp(ws);

const { targetId } = await cdp.send('Target.createTarget', { url: URL_ });
const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
await cdp.send('Page.enable', {}, sessionId);
await cdp.send('Runtime.enable', {}, sessionId);
console.log(JSON.stringify({ step: 'target', targetId }));
await sleep(6000);

// 1) dismiss the preview-version modal (buttons are rendered by the app shell).
const dismissed = await cdp.evaluate(
  `(() => {
     const btns = [...document.querySelectorAll('button')];
     const b = btns.find((x) => (x.textContent || '').trim() === '继续') || btns.find((x) => (x.textContent || '').includes('继续'));
     if (b) { b.click(); return 'clicked:' + b.textContent.trim(); }
     return 'no-modal';
   })()`,
  sessionId,
);
console.log(JSON.stringify({ step: 'dismiss-modal', dismissed }));
await sleep(1500);

// 2) focus the composer.
const composer = await cdp.evaluate(
  `(() => {
     const el = document.querySelector('[contenteditable="true"]') || document.querySelector('textarea') || document.querySelector('[role="textbox"]');
     if (!el) return 'missing';
     el.focus();
     const r = el.getBoundingClientRect();
     return { tag: el.tagName, cls: String(el.className).slice(0, 80), x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2) };
   })()`,
  sessionId,
);
console.log(JSON.stringify({ step: 'composer', composer }));
if (composer === 'missing') {
  const shot0 = await cdp.send('Page.captureScreenshot', { format: 'png' }, sessionId);
  fs.writeFileSync(path.join(OUT, 'no-composer.png'), Buffer.from(shot0.data, 'base64'));
  cdp.close();
  process.exit(1);
}

// 3) click it with a real mouse event, then type and submit.
await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: composer.x, y: composer.y, button: 'left', clickCount: 1 }, sessionId);
await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: composer.x, y: composer.y, button: 'left', clickCount: 1 }, sessionId);
await sleep(300);
await cdp.send('Input.insertText', { text: PROMPT }, sessionId);
await sleep(500);
const typed = await cdp.evaluate(`(() => { const el = document.querySelector('[contenteditable="true"]') || document.querySelector('textarea'); return (el?.innerText || el?.value || '').slice(0, 120); })()`, sessionId);
console.log(JSON.stringify({ step: 'typed', typed }));

for (const type of ['keyDown', 'keyUp']) {
  await cdp.send(
    'Input.dispatchKeyEvent',
    { type, key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13, text: type === 'keyDown' ? '\r' : undefined },
    sessionId,
  );
}
console.log(JSON.stringify({ step: 'submitted' }));

// 4) wait for the new session and for a real time-context injection.
let found = null;
let result = null;
while (Date.now() - startedAt < DEADLINE_MS) {
  await sleep(4000);
  const cand = found ?? newestSessionAfter(startedAt);
  if (!cand) continue;
  found = cand;
  try {
    const info = inspect(cand.log);
    result = { ...info, log: cand.log };
    if (info.injections > 0) break;
  } catch (error) {
    result = { error: error.message, log: cand.log };
  }
}

const shot = await cdp.send('Page.captureScreenshot', { format: 'png' }, sessionId);
fs.writeFileSync(path.join(OUT, 'final.png'), Buffer.from(shot.data, 'base64'));
cdp.close();

console.log(JSON.stringify({ step: 'result', ...(result ?? { note: 'no session seen before deadline' }), outDir: OUT }, null, 1));
process.exit(result?.injections > 0 ? 0 : 1);
