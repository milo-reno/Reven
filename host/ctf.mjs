#!/usr/bin/env node
/**
 * ctf.mjs — 多平台 CTF 一条龙（零依赖，走 CDP）
 *
 *   ctf probe <url>               看一个页面：按钮/输入框/链接 → 推断适配器 JSON
 *   ctf open <qid|url>            进题：标题/已解/地址（必要时开环境）
 *   ctf pull --ids a,b | --url U  批量拉题面
 *   ctf attach <ids|urls>         开环境 + 下载附件
 *   ctf race --url U|--ids a,b    批量分类 → 附件全下 → 派发清单
 *   ctf submit <qid|url> <flag>   提交并轮询判定
 *   ctf clean --hours 24          清已解题的老附件
 *
 * 适配器: --adapter nssctf|ctfd|gzctf|generic   --adapter-file <json>
 * 其它:   --brief <dir> 写 BRIEF  --root <dir> 工作区  --dest <dir> 附件目录
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

const CDP = process.env.CTF_CDP || 'http://127.0.0.1:9222';  // ctfa 可用 CTF_CDP 环境变量覆盖端口
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const argv = process.argv.slice(2);
const cmd = argv[0];
const argOf = (k, d) => { const i = argv.indexOf('--' + k); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : (i >= 0 ? true : d); };
const ROOT = String(argOf('root', process.cwd()));
const BRIEF = argOf('brief', false);
const DEST = String(argOf('dest', path.join(ROOT, 'exp')));

const BUILTIN = {
  nssctf: {
    match: /nssctf\.cn/,
    pad: (id) => 'https://www.nssctf.cn/problem/' + id,
    list: 'a[href*="/problem/"]',
    listId: /\/problem\/(\d+)/,
    env: ['开启环境', '启动环境'],
    attach: ['附件下载', '下载附件'],
    flag: ['input[placeholder="flag"]'],
    submit: ['提交'],
    solved: ['已解决'],
    envMark: ['附件下载', '关闭环境', '剩余']
  },
  ctfd: {
    match: /ctfd|challenges|ctf\./i,
    pad: (id) => id,
    list: 'a[href*="/challenges"], .challenge-button, .challenge-item',
    listId: /#?([A-Za-z0-9_\-]+)$/,
    env: ['Launch', 'Start', '启动', '开启环境', 'Deploy'],
    attach: ['Download', '下载', '附件'],
    flag: ['#submission-input', 'input[name="submission"]', 'input[placeholder*="flag" i]'],
    submit: ['Submit', '提交'],
    solved: ['Solved', '已解决', 'solved-by'],
    envMark: ['Stop', 'Destroy', '停止', '关闭环境']
  },
  gzctf: {
    match: /gzctf|ctf\./i,
    pad: (id) => id,
    list: 'a[href*="/challenges/"]',
    listId: /\/challenges\/(\d+)/,
    env: ['启动', 'Start', '开启'],
    attach: ['下载', '附件', 'Download'],
    flag: ['input[name="flag"]', 'input[placeholder*="flag" i]', 'input[type="text"]'],
    submit: ['提交', 'Submit'],
    solved: ['已解出', 'Solved', '已解决'],
    envMark: ['销毁', '停止', 'Destroy']
  },
  generic: {
    match: /.*/,
    pad: (id) => id,
    list: 'a[href]',
    listId: /\/(\d+)(\?|$)/,
    env: ['开启环境', '启动环境', 'Start', 'Launch', 'Deploy'],
    attach: ['附件下载', '下载附件', 'Download', '附件'],
    flag: ['input[placeholder*="flag" i]', '#submission-input', 'input[name="flag"]', 'input[name="submission"]'],
    submit: ['提交', 'Submit', 'Check'],
    solved: ['已解决', 'Solved', '已解出', '解出'],
    envMark: ['关闭环境', '剩余', 'Stop']
  }
};

const NAME = argOf('adapter', null);
const FILE = argOf('adapter-file', null);
let A = BUILTIN.nssctf;
if (FILE && FILE !== true) A = Object.assign({}, BUILTIN.generic, JSON.parse(fs.readFileSync(String(FILE), 'utf8')));
else if (NAME && BUILTIN[String(NAME)]) A = BUILTIN[String(NAME)];

class Conn {
  static async open() {
    const list = await (await fetch(CDP + '/json/list')).json();
    const page = (list || []).find(t => t.type === 'page' && t.webSocketDebuggerUrl);
    if (!page) throw new Error('Chrome 不在线（9222 无 page target）');
    const c = new Conn(); c.seq = 0; c.pend = new Map();
    c.ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((res, rej) => { c.ws.onopen = res; c.ws.onerror = () => rej(new Error('ws 失败')); setTimeout(() => rej(new Error('ws 超时')), 8000); });
    c.listeners = [];
    c.ws.onmessage = (ev) => { const m = JSON.parse(ev.data); if (m.id && c.pend.has(m.id)) { const x = c.pend.get(m.id); c.pend.delete(m.id); x(m.result); return; } if (m.method) { for (const h of c.listeners) { try { h(m); } catch { } } } };
    await c.send('Page.enable');
    return c;
  }
  send(method, params = {}, timeout = 25000) {
    const id = ++this.seq;
    return new Promise((res, rej) => {
      const t = setTimeout(() => { this.pend.delete(id); rej(new Error('timeout ' + method)); }, timeout);
      this.pend.set(id, (r) => { clearTimeout(t); res(r); });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async ev(expr) {
    const r = await this.send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true, userGesture: true });
    if (r && r.exceptionDetails) return null;
    return r && r.result ? r.result.value : null;
  }
  async goto(url) {
    await this.send('Page.navigate', { url });
    for (let i = 0; i < 50; i++) { await sleep(250); try { if (await this.ev('document.readyState') === 'complete') break; } catch { } }
    await sleep(900);
  }
  onEvent(fn) { this.listeners.push(fn); }
  close() { try { this.ws.close(); } catch { } }
}

const jsClickByText = (texts) => '(function(){var T=' + JSON.stringify(texts) + ';var els=Array.from(document.querySelectorAll("button,a,div[role=button],span"));var hit=els.find(function(e){var s=(e.innerText||"").trim();return T.some(function(t){return s.indexOf(t)===0;});});if(!hit)return null;hit.click();return (hit.innerText||"").trim().slice(0,20);})()';
const jsHasText = (texts) => '(function(){var T=' + JSON.stringify(texts) + ';var t=document.body.innerText;return T.some(function(x){return t.indexOf(x)>=0;});})()';
const jsFillSubmit = (selectors, flag, submitTexts) => '(function(){var S=' + JSON.stringify(selectors) + ';var T=' + JSON.stringify(submitTexts) + ';var i=null;for(var k=0;k<S.length;k++){i=document.querySelector(S[k]);if(i)break;}if(!i)return "no-input";i.focus();i.value=' + JSON.stringify(flag) + ';i.dispatchEvent(new Event("input",{bubbles:true}));i.dispatchEvent(new Event("change",{bubbles:true}));var b=Array.from(document.querySelectorAll("button,input[type=submit],a")).find(function(e){var s=((e.innerText||e.value||"")+"").replace(/\\s+/g,"");return T.some(function(t){return s===t || s.indexOf(t)===0;});});if(!b)return "no-button";b.click();return "clicked";})()';

async function readStateOnce(c) {
  const raw = await c.ev('(function(){var t=document.body.innerText.replace(/\\s+/g," ");return JSON.stringify({title:document.title,solved:false,hasInput:(function(){var S=' + JSON.stringify(A.flag) + ';for(var i=0;i<S.length;i++){if(document.querySelector(S[i]))return true;}return false;})(),seg:(function(){var i=t.indexOf("\u9898\u76ee\u63cf\u8ff0");return i>=0?t.slice(i,i+600):t.slice(0,600);})(),env:false});})()');
  let o = {}; try { o = JSON.parse(raw); } catch { }
  const solved = await c.ev(jsHasText(A.solved));
  const env = await c.ev(jsHasText(A.envMark));
  const addr = await c.ev('(function(){var m=document.body.innerText.match(/(?:[a-z0-9-]+\\.)+[a-z]{2,}(?::\\d{2,5})|\\b(?:\\d{1,3}\\.){3}\\d{1,3}:\\d{2,5}\\b/g);return m?m[0]:"";})()');
  return Object.assign(o, { solved: !!solved, env: !!env, addr: addr || '' });
}

async function state(c) {
  let s = await readStateOnce(c);
  for (let i = 0; i < 5 && !(s.seg && s.seg.indexOf('题目描述') >= 0); i++) {
    await sleep(400);
    s = await readStateOnce(c);
  }
  return s;
}

async function ensureEnv(c, secs = 50) {
  let st = await state(c);
  // 环境刚开时地址可能还没渲染，返回前补读一次

  if (st.hasInput || st.env) return st;
  const clicked = await c.ev(jsClickByText(A.env));
  if (!clicked) return st;
  for (let i = 0; i < secs; i++) {
    await sleep(1000);
    st = await state(c);
    if (st.hasInput || st.env) return st;
  }
  const last = await state(c);
  if (last.env && !last.addr) { await sleep(2500); const again = await state(c); if (again.addr) return again; }
  return last;
}

// NSSCTF 附件走 /api/problem/<qid>/annex/download/ 返回签名地址，直接取比点按钮可靠
async function fetchAnnex(c, qid, dest) {
  const dir = path.join(dest, String(qid), 'files');
  fs.mkdirSync(dir, { recursive: true });
  let j = null;
  try {
    const raw = await c.ev('fetch("/api/problem/' + qid + '/annex/download/",{credentials:"include"}).then(r=>r.text())');
    j = JSON.parse(raw);
  } catch { }
  const url = j && (typeof j.data === 'string' ? j.data : (j.data && j.data.url));
  if (!url) return { ok: false, files: [] };
  try {
    const name = decodeURIComponent((url.split('filename=')[1] || 'annex.bin').split('&')[0]);
    const r = await fetch(url);
    if (!r.ok) return { ok: false, files: [{ error: 'http ' + r.status }] };
    const buf = Buffer.from(await r.arrayBuffer());
    fs.writeFileSync(path.join(dir, name || 'annex.bin'), buf);
    return { ok: true, files: [{ name: name || 'annex.bin', bytes: buf.length }] };
  } catch (e) { return { ok: false, files: [{ error: String(e && e.message).slice(0, 40) }] }; }
}
async function grabAttachments(c, key, dest) {
  const dir = path.join(dest, String(key), 'files');
  fs.mkdirSync(dir, { recursive: true });
  await c.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: dir, eventsEnabled: true }).catch(() => { });
  await c.send('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: dir }).catch(() => { });
  const before = new Set(fs.readdirSync(dir));
  const clicked = await c.ev('(function(){var T=' + JSON.stringify(A.attach) + ';var els=Array.from(document.querySelectorAll("*"));var cand=els.filter(function(x){var s=(x.innerText||"").trim();return T.some(function(t){return s.indexOf(t)===0;}) && x.childElementCount<=2;});if(!cand.length){var a=Array.from(document.querySelectorAll("a[href]")).filter(function(x){return T.some(function(t){return (x.innerText||"").indexOf(t)>=0;});});if(a.length){a[0].click();return "link";}return 0;}for(var i=0;i<Math.min(cand.length,3);i++){try{cand[i].click();}catch(e){}}return cand.length;})()');
  for (let i = 0; i < 40; i++) { await sleep(500); if (fs.readdirSync(dir).some(f => !before.has(f) && !/\.crdownload$/i.test(f))) break; }
  return { clicked, files: fs.readdirSync(dir).filter(f => !/\.crdownload$/i.test(f)).map(f => { let b = 0; try { b = fs.statSync(path.join(dir, f)).size; } catch { } return { name: f, bytes: b }; }) };
}

function writeBrief(qid, info) {
  if (!BRIEF || BRIEF === true) return;
  const dir = path.join(String(BRIEF), String(qid));
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'BRIEF.md'), [
    '# ' + (info.title || ('题 ' + qid)), '',
    '- 题号: ' + qid,
    '- 状态: ' + (info.solved ? '已解' : '未解'),
    '- 类型: ' + (info.kind || '?'),
    '- 靶机: ' + (info.addr || '(无，看附件)'),
    '- 附件: ' + ((info.files || []).map(f => path.join(DEST, String(qid), 'files', f.name)).join(' ') || '无'),
    '', '## 题面', '', info.seg || '', '',
    '## 规矩（三条，别多写）',
    '- 只写 exp/' + qid + '/，不碰别人目录、不碰 kb',
    '- 回话 ≤200 字 + 最后一行 JSON；不要贴大段日志',
    '- 提交前自查：证据文件里能逐字搜到这条 answer 吗',
    '- 探到东西记事实：ctf.mjs note ' + qid + ' fact "端口/凭据/文件/指纹"',
    '- 收尾先落盘：时间不够或要退出，**先写 RESULT.json 再回话**（别烂尾）',
    '- 可开孙代理（深度已开）：只做只读单点活（审一段代码/跑一个脚本/解一条流量），每父最多 2 个并发、单个 ≤5 分钟，孙代理不写 STATUS/RESULT',
    '- 耗时的机械活丢给孙代理（扫描/爆破/翻写脚本/批量对拍）；关键构造、最终 payload、结论你自己做',
    '- RESULT 里带 evidence：来源命令/URL + 关键响应片段 + 时间（缺证据视为未解）',
    '- 试过一条记尝试：ctf.mjs note ' + qid + ' try "方法"（避免重复走死路）',
    '',
    '## 返回', '',
    '最后一行为 JSON: {"qid":"' + qid + '","status":"solved|blocked","answer":"...","how":"一句话"}'
  ].join('\n'), 'utf8');
}

function padUrl(idOrUrl) {
  const s = String(idOrUrl);
  return /^https?:/i.test(s) ? s : A.pad(s);
}

// 已解缓存：避免对已解出的题重复开环境（列表页没有已解标记，只能本地记）
const SOLVED_CACHE = path.join(ROOT, 'exp', '_solved.json');
function readSolved() {
  const set = new Set();
  try { for (const q of (JSON.parse(fs.readFileSync(SOLVED_CACHE, 'utf8')).qids || [])) set.add(String(q)); } catch { }
  try {
    for (const d of fs.readdirSync(path.join(ROOT, 'exp'), { withFileTypes: true })) {
      if (!d.isDirectory()) continue;
      try { const r = JSON.parse(fs.readFileSync(path.join(ROOT, 'exp', d.name, 'RESULT.json'), 'utf8')); if (r.status === 'solved') set.add(String(d.name)); } catch { }
    }
  } catch { }
  return set;
}
function markSolved(qid) {
  const set = readSolved(); set.add(String(qid));
  try { fs.mkdirSync(path.dirname(SOLVED_CACHE), { recursive: true }); fs.writeFileSync(SOLVED_CACHE, JSON.stringify({ qids: [...set] }, null, 1)); } catch { }
}
const COOKIE_FILE = path.join(os.homedir(), '.dsh', 'ctf-cookies.json');

async function dumpCookies(c) {
  await c.send('Network.enable').catch(() => { });
  const r = await c.send('Network.getCookies', { urls: ['https://www.nssctf.cn'] }).catch(() => null);
  const ck = (r && r.cookies) || [];
  if (ck.length) {
    try { fs.mkdirSync(path.dirname(COOKIE_FILE), { recursive: true }); fs.writeFileSync(COOKIE_FILE, JSON.stringify({ at: new Date().toISOString(), cookies: ck }, null, 1)); } catch { }
  }
  return ck.length;
}

async function restoreCookies(c) {
  if (!fs.existsSync(COOKIE_FILE)) return 0;
  let data; try { data = JSON.parse(fs.readFileSync(COOKIE_FILE, 'utf8')); } catch { return 0; }
  const list = data.cookies || [];
  await c.send('Network.enable').catch(() => { });
  let n = 0;
  for (const k of list) {
    const prm = { name: k.name, value: k.value, domain: k.domain, path: k.path || '/', secure: !!k.secure, httpOnly: !!k.httpOnly };
    if (k.expires && k.expires > 0) prm.expires = k.expires;
    try { await c.send('Network.setCookie', prm); n++; } catch { }
  }
  return n;
}

async function loginState(c) {
  const url = await c.ev('location.href').catch(() => '');
  let n = 0;
  try { const r = await c.send('Network.getCookies', { urls: ['https://www.nssctf.cn'] }); n = ((r && r.cookies) || []).length; } catch { }
  const u = String(url || '');
  return { url: u, cookies: n, onLogin: /\/user\/login|\/login/i.test(u) };
}

async function gotoGuarded(c, url) {
  await c.goto(url);
  let st = await loginState(c);
  if (!st.onLogin) { await dumpCookies(c).catch(() => 0); return st; }
  const restored = await restoreCookies(c);
  if (restored) { await c.goto(url); st = await loginState(c); }
  if (st.onLogin) throw new Error('未登录：请在弹出 Chrome 窗口登录一次（已尝试从 ' + COOKIE_FILE + ' 恢复 ' + restored + ' 条）');
  await dumpCookies(c).catch(() => 0);
  return st;
}

// note 子命令：子代理回报事实/尝试（对应 ARTEX 的 fact / intent），不连浏览器
if (cmd === 'note') {
  const qid = String(argv[1] || 'unknown');
  const kind = String(argv[2] || 'fact');            // fact | try
  const text = String(argv[3] || '');
  const from = String(argOf('from', '') || '');
  const dir = path.join(ROOT, 'exp', qid);
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, kind === 'try' ? 'TRIED.jsonl' : 'FINDINGS.jsonl');
  const rec = { at: new Date().toISOString(), kind, text, from, pid: process.pid };
  fs.appendFileSync(file, JSON.stringify(rec) + '\n');
  console.log(JSON.stringify({ ok: true, file, kind }));
  process.exit(0);
}
// status 子命令：子代理专用，不连浏览器
if (cmd === 'status') {
  const qid = String(argv[1] || 'unknown');
  const phase = String(argv[2] || 'working');
  const note = String(argv[3] || '');
  const dir = path.join(ROOT, 'exp', qid);
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, 'STATUS.json');
  const prev = (() => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return {}; } })();
  const rec = { qid, phase, note, pid: process.pid, at: new Date().toISOString(), history: [].concat(prev.history || [], [phase]).slice(-8) };
  fs.writeFileSync(file, JSON.stringify(rec, null, 1));
  console.log(JSON.stringify({ ok: true, file, phase, at: rec.at }));
  process.exit(0);
}

const c = await Conn.open();
let out;
try {
  if (cmd === 'probe') {
    await gotoGuarded(c, String(argv[1]));
    const dump = JSON.parse(await c.ev('(function(){var btns=Array.from(document.querySelectorAll("button,a,input[type=submit]")).map(function(e){return ((e.innerText||e.value||"")+"").trim();}).filter(Boolean).slice(0,25);var ins=Array.from(document.querySelectorAll("input,textarea")).map(function(e){return {ph:e.placeholder||"",name:e.name||"",type:e.type||"",id:e.id||""};}).slice(0,12);var links=Array.from(document.querySelectorAll("a[href]")).map(function(a){return a.href;}).filter(function(h){return /\\/problem\\/|challenge|\\/files?\\//i.test(h);}).slice(0,12);return JSON.stringify({title:document.title,url:location.href,buttons:btns,inputs:ins,links:links,text:document.body.innerText.replace(/\\s+/g," ").slice(0,300)});})()'));
    const guess = {
      match: '(填域名正则)',
      pad: '(题目 URL 拼接函数)',
      env: dump.buttons.filter(b => /启动|开启|Start|Launch|Deploy|靶机/.test(b)).slice(0, 3),
      attach: dump.buttons.filter(b => /下载|附件|Download/.test(b)).slice(0, 3),
      flag: dump.inputs.map(i => i.ph ? 'input[placeholder="' + i.ph + '"]' : (i.name ? 'input[name="' + i.name + '"]' : '#' + i.id)).filter(Boolean),
      submit: dump.buttons.filter(b => /提交|Submit|Check|验证/.test(b)).slice(0, 3),
      solved: ['已解决', 'Solved', '已解出']
    };
    // 登录态：实测"页面能打开"不等于"能拉题"——未登录时列表是空的、pull 才失败。
    // 这里按文案粗判一次，把结论和下一步直接写在返回值里，省一轮往返。
    const says = (re) => re.test(dump.text || '') || dump.buttons.some((b) => re.test(b));
    const loggedIn = says(/退出|登出|个人中心|我的主页|Logout|Sign out/i);
    const hasLogin = says(/登录|登入|Sign in|Log in/i) && says(/注册|Sign up|Register/i);
    const login = loggedIn ? { logged_in: true } : (hasLogin
      ? { logged_in: false, hint: '未登录：题库列表会是空的，pull/submit 会失败。先 `node D:\\AI\\dsh\\ctf.mjs login`，或直接在这个 9222 浏览器里登录一次再 probe。' }
      : { logged_in: null, hint: '看不出登录态（既没有登录/注册按钮，也没有退出入口）：可能已登录，也可能被反爬拦了。' });
    out = { page: dump, login, suggestedAdapter: guess };

  } else if (cmd === 'open') {
    const target = padUrl(argv[1]);
    await gotoGuarded(c, target);
    const info = await ensureEnv(c);
    const key = (String(argv[1]).match(/\d+/) || ['x'])[0];
    writeBrief(key, info);
    out = { url: target, title: info.title, solved: info.solved, addr: info.addr, env: info.env, hasInput: info.hasInput };

  } else if (cmd === 'pull' || cmd === 'race') {
    let ids = [];
    const idsArg = argOf('ids', ''), urlArg = argOf('url', '');
    if (idsArg && idsArg !== true) ids = String(idsArg).split(',').map(s => s.trim()).filter(Boolean);
    else if (urlArg && urlArg !== true) {
      await gotoGuarded(c, String(urlArg));
      // 等列表渲染（NSSCTF 列表是异步拉的，直接抓会是空）
      for (let i = 0; i < 25; i++) {
        const n = await c.ev('document.querySelectorAll(' + JSON.stringify(A.list) + ').length').catch(() => 0);
        if (n > 0) break;
        await sleep(400);
      }
      const hrefs = JSON.parse(await c.ev('JSON.stringify(Array.from(document.querySelectorAll(' + JSON.stringify(A.list) + ')).map(function(a){return a.getAttribute("href")||(a.dataset&&a.dataset.url)||"";}))') || '[]');
      ids = [...new Set(hrefs.map(h => { const m = String(h).match(A.listId); return m ? (m[1] || m[2]) : null; }).filter(Boolean))];
      if (!ids.length) { out = { error: '列表页没抓到题号，用 ctf probe 看结构后写适配器', hrefs: hrefs.slice(0, 10) }; console.log(JSON.stringify(out, null, 1)); process.exit(0); }
    }
    const rows = [];
    const plan = { attachment: [], container: [], solved: [], failed: [] };
    for (const id of ids) {
      try {
        await gotoGuarded(c, padUrl(id));
        const info0 = await state(c);
        if (readSolved().has(String(id))) { plan.solved.push({ qid: id, title: (info0.title || '').replace(' - CTF 题目 - NSSCTF', ''), solved: true }); continue; }
        if (cmd === 'pull') { plan.container.push({ qid: id, title: info0.title, solved: info0.solved, env: info0.env, seg: (info0.seg || '').slice(0, 120) }); continue; }
        let info = info0;
        if (info.solved) { plan.solved.push({ qid: id, title: info.title, solved: true }); continue; }
        info = await ensureEnv(c);
        const hasAttach = await c.ev(jsHasText(A.attach));
        if (hasAttach) {
          const dl = await grabAttachments(c, id, DEST);
          info.files = dl.files; info.kind = 'attachment';
          writeBrief(id, info);
          plan.attachment.push({ qid: id, title: info.title, files: dl.files });
        } else {
          info.kind = 'container';
          writeBrief(id, info);
          plan.container.push({ qid: id, title: info.title, addr: info.addr });
        }
      } catch (e) { plan.failed.push({ qid: id, error: String(e && e.message).slice(0, 60) }); }
    }
    plan.summary = '附件 ' + plan.attachment.length + ' | 靶机 ' + plan.container.length + ' | 已解 ' + plan.solved.length + ' | 失败 ' + plan.failed.length;
    plan.policy = {
      attachments: '优先全部派发；附件题不占容器，并发上限 6',
      containers: '按波次开：多数平台 3 个、封顶 5 个；一波开满就派，解完关环境再开下一波',
      order: '附件题先行并行，靶机题穿插在等环境启动的空档'
    };
    out = cmd === 'race' ? plan : plan.attachment.concat(plan.container, plan.solved, plan.failed);

  } else if (cmd === 'attach') {
    const list = String(argv[1] || '').split(',').filter(Boolean);
    const destArg = argv[2] && !String(argv[2]).startsWith('--') ? argv[2] : null;
    const dest = String(argOf('dest', null) || destArg || DEST);
    const rows = [];
    for (const id of list) {
      await gotoGuarded(c, padUrl(id));
      const info = await ensureEnv(c);
      let dl = await fetchAnnex(c, id, dest);
      if (!dl.ok) dl = await grabAttachments(c, id, dest);
      info.files = dl.files; writeBrief(id, info);
      rows.push({ id, addr: info.addr, clicked: dl.clicked, files: dl.files });
    }
    out = rows;

  } else if (cmd === 'submit') {
    const target = padUrl(argv[1]);
    const flag = argv[2];
    await gotoGuarded(c, target);
    await ensureEnv(c);
    // 监听提交接口的 JSON 响应（比页面文字可靠）
    await c.send('Network.enable').catch(() => { });
    const apiHits = [];
    c.onEvent(async (m) => {
      if (m.method !== 'Network.responseReceived') return;
      const r = m.params.response;
      if (!/json/i.test(r.mimeType || '')) return;
      if (!/flag|submit|solve|answer|problem/i.test(r.url)) return;
      try {
        const b = await c.send('Network.getResponseBody', { requestId: m.params.requestId });
        apiHits.push({ url: r.url.slice(0, 80), status: r.status, body: String(b.body || '').slice(0, 200) });
      } catch { }
    });
    const submitted = await c.ev(jsFillSubmit(A.flag, flag, A.submit));
    let solved = false, hint = '', apiSolved = null;
    for (let i = 0; i < 15; i++) {
      await sleep(1000);
      const s = await state(c);
      if (s.solved) { solved = true; break; }
      for (const h of apiHits) {
        try {
          const j = JSON.parse(h.body);
          const v = j.solved ?? j.data?.solved;
          if (j.code === 200 || v === true || v === 1) apiSolved = h.url;
          else if (j.code) hint = 'api code=' + j.code + (j.msg || j.message || j.data?.msg ? ' ' + (j.msg || j.message || j.data?.msg) : '');
        } catch { }
      }
      if (apiSolved) { solved = true; break; }
      const m = await c.ev('(function(){var t=document.body.innerText;var m=t.match(/(flag\\s*错误|不正确|提交失败|重复提交|Invalid|Wrong)/i);return m?m[0]:"";})()');
      if (m) { hint = m; break; }
    }
    out = { url: target, submitted, solved, hint, apiSolved, apiHits: apiHits.slice(0, 2) };
    if (solved && submitted === 'clicked') {
      const m = String(argv[1]).match(/\d+/);
      const qid = m ? m[0] : String(argv[1]);
      try {
        const dir = path.join(ROOT, 'exp', qid);
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, 'RESULT.json'), JSON.stringify({ qid, status: 'solved', flag, how: 'ctf submit (api code=200)', at: new Date().toISOString() }, null, 1));
        fs.appendFileSync(path.join(ROOT, 'exp', '_ledger.jsonl'), JSON.stringify({ qid, flag, at: new Date().toISOString(), url: target }) + '\n');
        markSolved(qid);
        out.recorded = path.join(dir, 'RESULT.json');
      } catch (e) { out.recordError = String(e && e.message).slice(0, 60); }
    }

  } else if (cmd === 'login') {
    const saved = await dumpCookies(c);
    const st = await loginState(c);
    out = { saved, file: COOKIE_FILE, url: st.url, cookies: st.cookies, ok: !st.onLogin };

  } else if (cmd === 'selftest') {
    const checks = [];
    const add = (name, pass, detail) => checks.push({ name, pass: !!pass, detail: String(detail === undefined ? '' : detail).slice(0, 90) });
    // Chrome
    let ver = null;
    try { ver = await (await fetch(CDP + '/json/version', { signal: AbortSignal.timeout(2500) })).json(); } catch { }
    add('Chrome 9222', !!ver, ver ? String(ver.Browser).slice(0, 30) : '无响应');
    // 页面 & 登录
    const st = await loginState(c);
    add('页面可用', !!st.url, st.url.slice(0, 60));
    add('已登录', !st.onLogin && st.cookies > 0, 'cookies=' + st.cookies + (st.onLogin ? ' 在登录页' : ''));
    // cookie 备份
    let ck = null;
    try { ck = JSON.parse(fs.readFileSync(COOKIE_FILE, 'utf8')); } catch { }
    add('cookie 备份', !!ck, ck ? (ck.cookies || []).length + ' 条 @ ' + ck.at : '无 ' + COOKIE_FILE);
    // 脚本
    for (const f of ['D:\\AI\\dsh\\ctf.mjs', 'D:\\AI\\dsh\\cdpctl.mjs', 'D:\\AI\\dsh\\liveview.mjs']) add(path.basename(f), fs.existsSync(f));
    // 看板
    let live = false;
    try { const r = await fetch('http://127.0.0.1:9333/team', { signal: AbortSignal.timeout(2500) }); live = r.ok; } catch { }
    add('看板 9333', live);
    // 适配器
    add('适配器', Object.keys(BUILTIN).length >= 4, Object.keys(BUILTIN).join(','));
    out = { pass: checks.filter(x => x.pass).length, total: checks.length, checks };
  } else if (cmd === 'clean') {
    const hours = Number(argOf('hours', 24));
    const cutoff = Date.now() - hours * 3600 * 1000;
    const removed = [];
    const base = path.join(ROOT, 'exp');
    if (fs.existsSync(base)) {
      for (const q of fs.readdirSync(base)) {
        const filesDir = path.join(base, q, 'files');
        if (!fs.existsSync(filesDir)) continue;
        const res = path.join(base, q, 'RESULT.json');
        let keep = true;
        try { if (fs.existsSync(res)) keep = JSON.parse(fs.readFileSync(res, 'utf8')).status !== 'solved'; } catch { }
        if (keep) continue;
        for (const f of fs.readdirSync(filesDir)) {
          const fp = path.join(filesDir, f);
          try { if (fs.statSync(fp).mtimeMs < cutoff) { fs.rmSync(fp, { force: true }); removed.push(q + '/' + f); } } catch { }
        }
      }
    }
    out = { removed: removed.length, files: removed.slice(0, 20) };

  } else {
    out = { adapters: Object.keys(BUILTIN), usage: ['probe <url>', 'open <id|url>', 'pull --ids a,b | --url U', 'attach <ids> [dest]', 'race --url U | --ids a,b', 'submit <id|url> <flag>', 'clean --hours 24', 'login', 'selftest'] };
  }
} finally { c.close(); }
console.log(JSON.stringify(out, null, 1));
// 别在 WebSocket 刚 close 时 process.exit：Node 24.17/Windows 会触发
// libuv 断言（handle->flags & UV_HANDLE_CLOSING），退出码变成 0xC0000409，
// 让调用方误判失败。交给事件循环自然退出。
process.exitCode = 0;