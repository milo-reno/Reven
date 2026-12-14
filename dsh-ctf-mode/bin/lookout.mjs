#!/usr/bin/env node
// lookout.mjs —— 30 秒巡检：子代理状态 → 事件升级到主会话（零依赖）
//
// 设计（2026-10-21）：LLM 不轮询。进程按 tick 读 STATE.jsonl，只在
// flag / ask / error / 静默超时 / 收口 五类事件写 inbox；心跳 5 分钟一行、默认不打印。
// 主控只读 inbox，心跳不进上下文。
//
// 用法：
//   node bin\lookout.mjs watch  [--interval 30] [--stale 180] [--heartbeat 300]
//   node bin\lookout.mjs once   [--json] [--dry]
//   node bin\lookout.mjs inbox  [--lines 8] [--json] [--clear]
//   node bin\lookout.mjs status
//   node bin\lookout.mjs note --qid <id> --event progress --msg "一句话" [--flag <原文>] [--evidence <路径>] [--verdict solved|blocked|partial] [--step N]
//
// 数据：
//   exp/<qid>/STATE.jsonl   子代理每步追加（note 写；一行一个 JSON）
//   exp/_team/active.json   team.mjs 在跑队列（可选）
//   exp/_team/inbox.jsonl   本工具写：{at,level,qid,kind,msg,flag?}
//   exp/_team/lookout.json  去重与冷却状态
import fs from 'node:fs';
import path from 'node:path';
import { workspaceRoot } from './_root.mjs';

const argv = process.argv.slice(2);
const cmd = argv[0] || 'help';
function arg(name, def) {
  const i = argv.indexOf('--' + name);
  if (i < 0) return def;
  const v = argv[i + 1];
  return v && !v.startsWith('--') ? v : true;
}
const has = (name) => argv.includes('--' + name);
const rootArg = arg('root', null);
const ROOT = typeof rootArg === 'string' ? path.resolve(rootArg) : workspaceRoot();
const TEAM = path.join(ROOT, 'exp', '_team');
const INBOX = path.join(TEAM, 'inbox.jsonl');
const LOOKOUT = path.join(TEAM, 'lookout.json');
const ACTIVE = path.join(TEAM, 'active.json');
const STATE = 'STATE.jsonl';
const EVENTS = new Set(['start', 'progress', 'flag', 'stuck', 'error', 'ask', 'done']);
const COOLDOWN = { flag: 0, ask: 300, error: 300, stuck: 300, nostate: 600, solved: 1800, done: 900, heartbeat: 0 };
const ICON = { flag: '🚩', ask: '❓', error: '💥', stuck: '⚠', nostate: '👻', solved: '✅', done: '🏁', heartbeat: '·' };
const HIGH = new Set(['flag', 'ask', 'error', 'stuck', 'solved']);

const nowIso = () => new Date().toISOString();
const hms = (at) => { const d = new Date(at); return Number.isFinite(d.getTime()) ? d.toLocaleTimeString('zh-CN', { hour12: false }) : String(at).slice(11, 19); };
const fmtAge = (sec) => sec < 60 ? Math.max(0, sec).toFixed(0) + 's'
  : sec < 3600 ? (sec / 60).toFixed(1) + 'min'
  : (sec / 3600).toFixed(1) + 'h';

function readJson(file, def) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '')); } catch { return def; }
}
function writeJson(file, obj) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = file + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 1), 'utf8');
  fs.renameSync(tmp, file);
}
function append(file, obj) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.appendFileSync(file, JSON.stringify(obj) + '\n', 'utf8');
}
function tail(file, n = 500) {
  try {
    const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
    return n >= 100000 ? lines : lines.slice(-n);
  } catch { return []; }
}

function loadActive() {
  const set = new Set();
  const a = readJson(ACTIVE, { items: {} });
  for (const k of Object.keys(a.items || {})) set.add(String(k));
  // 兜底：没用 team.mjs 派单时，近 2 小时有 STATE.jsonl 的题目录也算
  try {
    const exp = path.join(ROOT, 'exp');
    for (const e of fs.readdirSync(exp, { withFileTypes: true })) {
      if (!e.isDirectory() || e.name.startsWith('_')) continue;
      try {
        const r = JSON.parse(fs.readFileSync(path.join(exp, e.name, 'RESULT.json'), 'utf8').replace(/^\uFEFF/, ''));
        if (r && r.status === 'solved') continue;
      } catch { /* 无 RESULT 或坏行 */ }
      for (const f of [STATE, 'STATUS.md']) {
        try {
          if (Date.now() - fs.statSync(path.join(exp, e.name, f)).mtimeMs < 2 * 3600e3) { set.add(e.name); break; }
        } catch { /* 无状态文件 */ }
      }
    }
  } catch { /* 无 exp */ }
  return set;
}

function dirActivity(qid) {
  const d = path.join(ROOT, 'exp', qid);
  let m = 0;
  for (const f of [d, path.join(d, 'STATUS.md'), path.join(d, 'RESULT.json')]) {
    try { m = Math.max(m, fs.statSync(f).mtimeMs); } catch { /* 无 */ }
  }
  return m;
}

function readState(qid) {
  const file = path.join(ROOT, 'exp', qid, STATE);
  let exists = false, mtime = 0;
  try { mtime = fs.statSync(file).mtimeMs; exists = true; } catch { mtime = dirActivity(qid); }
  const lines = exists ? tail(file).map((l) => {
    try { return JSON.parse(l.replace(/^\uFEFF/, '')); } catch { return null; }
  }).filter(Boolean) : [];
  const last = lines[lines.length - 1] || null;
  let lastAt = last && last.ts ? Date.parse(String(last.ts).replace(' ', 'T')) : 0;
  if (!Number.isFinite(lastAt) || !lastAt) lastAt = mtime;
  const flagLine = [...lines].reverse().find((x) => x.event === 'flag' && x.flag);
  return { exists, mtime, lines, last, lastAt, steps: lines.length, flagLine };
}

function analyze(qid, st, staleSec, active) {
  const now = Date.now();
  const ageSec = st.exists ? Math.max(0, (now - st.lastAt) / 1000) : null;
  const last = st.last || {};
  const row = {
    qid, exists: st.exists, steps: st.steps, event: last.event || '',
    msg: String(last.msg || '').slice(0, 120), verdict: last.verdict || '',
    ageSec, flag: st.flagLine ? String(st.flagLine.flag) : '', phase: 'idle',
  };
  const alerts = [];
  if (!st.exists) {
    const age = st.lastAt ? Math.max(0, (now - st.lastAt) / 1000) : null;
    row.ageSec = age;
    if (active.has(qid)) {
      if (age != null && age <= staleSec) {
        row.phase = 'run';
        row.event = 'file';
        row.msg = '(无 STATE，按目录 mtime)';
      } else {
        row.phase = 'nostate';
        row.msg = age == null ? '在跑但目录无任何产物' : '在跑但静默 ' + fmtAge(age) + '（无 STATE）';
        alerts.push({ kind: 'nostate', level: 'high', msg: row.msg });
      }
    }
    return { row, alerts };
  }
  if (last.event === 'flag' && last.flag) {
    alerts.push({ kind: 'flag', level: 'high', msg: '候选 flag（来源 ' + (last.evidence || last.msg || 'STATE') + '）', flag: String(last.flag) });
  } else if (last.event === 'ask') {
    alerts.push({ kind: 'ask', level: 'high', msg: last.msg || '子代理请求决策' });
  } else if (last.event === 'error') {
    alerts.push({ kind: 'error', level: 'high', msg: last.msg || '子代理报错' });
  } else if (last.event === 'done') {
    if (last.verdict === 'solved') alerts.push({ kind: 'solved', level: 'high', msg: '收口 solved' + (last.flag ? ' flag=' + last.flag : '') });
    else alerts.push({ kind: 'done', level: 'med', msg: '收口 ' + (last.verdict || 'blocked') + (last.msg ? '：' + last.msg : '') });
  } else if (last.event === 'stuck') {
    alerts.push({ kind: 'stuck', level: 'high', msg: '自报卡住' + (last.msg ? '：' + last.msg : '') });
  } else if (ageSec != null && ageSec > staleSec) {
    alerts.push({ kind: 'stuck', level: 'high', msg: '静默 ' + fmtAge(ageSec) + '（最后事件 ' + (last.event || '无') + '）' });
  }
  row.phase = last.event === 'done' ? (last.verdict || 'done') : (ageSec > staleSec ? 'stale' : 'run');
  return { row, alerts };
}

function prune(lk) {
  const cut = Date.now() - 7 * 86400e3;
  for (const [k, v] of Object.entries(lk.alerts || {})) if (!(v > cut)) delete lk.alerts[k];
  for (const [k, v] of Object.entries(lk.flags || {})) if (!(v > cut)) delete lk.flags[k];
  for (const [k, v] of Object.entries(lk.closed || {})) if (!(v && v.at > cut)) delete lk.closed[k];
  return lk;
}

function scan(opts) {
  const now = Date.now();
  const lk = prune(readJson(LOOKOUT, { alerts: {}, flags: {}, closed: {}, lastHeartbeat: 0 }));
  if (!lk.closed) lk.closed = {};
  const active = loadActive();
  const qids = [...active].sort();
  const rows = [], fresh = [];
  for (const qid of qids) {
    const st = readState(qid);
    const { row, alerts } = analyze(qid, st, opts.staleSec, active);
    rows.push(row);
    // 已收口（solved/blocked/partial/done）只报一次；有新进展就清掉
    const closedKey = ['solved', 'blocked', 'exhausted', 'partial', 'done'].includes(row.phase)
      ? row.phase + (row.flag ? ':' + row.flag : '') : '';
    if (closedKey) {
      if (lk.closed[qid] && lk.closed[qid].key === closedKey) continue;
      lk.closed[qid] = { key: closedKey, at: now };
    } else if (lk.closed[qid]) {
      delete lk.closed[qid];
    }
    for (const a of alerts) {
      const key = a.kind === 'flag' ? qid + ':flag:' + a.flag : qid + ':' + a.kind;
      const cd = (COOLDOWN[a.kind] ?? 300) * 1000;
      if (a.kind === 'flag' && lk.flags[a.flag]) continue;
      if (cd && lk.alerts[key] && now - lk.alerts[key] < cd) continue;
      lk.alerts[key] = now;
      if (a.kind === 'flag') lk.flags[a.flag] = now;
      const rec = { at: new Date(now).toISOString(), level: a.level, qid, kind: a.kind, msg: a.msg, ...(a.flag ? { flag: a.flag } : {}) };
      fresh.push(rec);
      if (opts.write) append(INBOX, rec);
      if (!opts.silent && (opts.write ? HIGH.has(a.kind) : true)) console.log(formatAlert(rec));
    }
  }
  if (opts.write && opts.heartbeatSec > 0 && now - (lk.lastHeartbeat || 0) >= opts.heartbeatSec * 1000) {
    const run = rows.filter((r) => r.phase === 'run' || r.phase === 'stale').length;
    const flags = rows.filter((r) => r.flag).length;
    const asks = rows.filter((r) => r.event === 'ask').length;
    const stale = rows.filter((r) => r.phase === 'stale').length;
    const rec = { at: new Date(now).toISOString(), level: 'low', qid: '-', kind: 'heartbeat', msg: '在跑 ' + run + ' / 有旗 ' + flags + ' / 求决策 ' + asks + ' / 静默 ' + stale };
    lk.lastHeartbeat = now;
    append(INBOX, rec);
  }
  if (opts.write) writeJson(LOOKOUT, lk);
  return { rows, fresh };
}

function formatAlert(r) {
  const t = hms(r.at);
  return t + ' ' + (ICON[r.kind] || '·') + ' ' + r.qid + ' ' + r.kind + ': ' + r.msg + (r.flag ? '  [' + r.flag + ']' : '');
}

function printTable(rows) {
  const t = new Date().toLocaleTimeString('zh-CN', { hour12: false });
  console.log('巡检 ' + t + '  root=' + ROOT + '  跟踪 ' + rows.length + ' 题');
  console.log(['qid'.padEnd(8), 'phase'.padEnd(9), 'step'.padEnd(5), 'event'.padEnd(9), 'age'.padEnd(8), 'verdict'.padEnd(9), 'note'].join(''));
  for (const r of rows) {
    console.log([
      String(r.qid).padEnd(8), String(r.phase).padEnd(9), String(r.steps).padEnd(5),
      String(r.event || '-').padEnd(9), String(r.ageSec == null ? '-' : fmtAge(r.ageSec)).padEnd(8),
      String(r.verdict || '-').padEnd(9), r.flag ? 'flag=' + r.flag : r.msg,
    ].join(''));
  }
}

function cmdNote() {
  const qid = String(arg('qid', '')).replace(/[^\w.-]/g, '');
  const event = String(arg('event', 'progress'));
  if (!qid) { console.error('note 需要 --qid'); process.exit(2); }
  if (!EVENTS.has(event)) { console.error('event 必须是 ' + [...EVENTS].join('|')); process.exit(2); }
  const file = path.join(ROOT, 'exp', qid, STATE);
  const steps = tail(file, 100000).length;
  const flag = event === 'flag' ? String(arg('flag', '')) : '';
  if (event === 'flag' && !flag) { console.error('event=flag 必须带 --flag "<原文>"'); process.exit(2); }
  const msg = String(arg('msg', event === 'flag' ? '拿到候选 flag' : ''));
  const rec = {
    ts: nowIso(),
    actor: String(arg('actor', process.env.CTF_OWNER || 'sub')).slice(0, 40),
    event,
    step: Number(arg('step', steps + 1)) || steps + 1,
    msg: msg.slice(0, 500),
    ...(flag ? { flag } : {}),
    ...(arg('evidence', '') ? { evidence: String(arg('evidence')) } : {}),
    ...(arg('verdict', '') ? { verdict: String(arg('verdict')) } : {}),
  };
  append(file, rec);
  console.log('[note] ' + qid + ' ' + event + ' step=' + rec.step + ' -> ' + path.relative(ROOT, file));
  if (event === 'flag') {
    // 一血不等 30 秒：flag 当场进 inbox；同步去重表，防下一 tick 重复
    const lk = readJson(LOOKOUT, { alerts: {}, flags: {}, closed: {}, lastHeartbeat: 0 });
    const dup = !!lk.flags[flag];
    lk.flags[flag] = Date.now();
    writeJson(LOOKOUT, prune(lk));
    if (dup) {
      console.log('[note] flag 已在 inbox（去重，不重复写）');
    } else {
      const alert = { at: nowIso(), level: 'high', qid, kind: 'flag', msg: '候选 flag（来源 ' + (rec.evidence || 'STATE') + '）', flag };
      append(INBOX, alert);
      console.log(formatAlert(alert));
    }
  }
}

function cmdInbox() {
  const n = Number(arg('lines', '8')) || 8;
  const lines = tail(INBOX, n);
  if (has('clear')) { fs.mkdirSync(TEAM, { recursive: true }); fs.writeFileSync(INBOX, '', 'utf8'); console.log('[lookout] inbox 已清空'); return; }
  if (has('json')) { console.log(lines.join('\n')); return; }
  if (!lines.length) { console.log('(inbox 空)'); return; }
  for (const l of lines) {
    let r; try { r = JSON.parse(l); } catch { continue; }
    const t = hms(r.at || '');
    console.log(t + ' ' + (ICON[r.kind] || '·') + ' ' + r.qid + ' ' + r.kind + ': ' + r.msg + (r.flag ? '  [' + r.flag + ']' : ''));
  }
}

function cmdWatch() {
  const opts = {
    interval: Math.max(5, Number(arg('interval', '30')) || 30),
    staleSec: Math.max(30, Number(arg('stale', '180')) || 180),
    heartbeatSec: Math.max(0, Number(arg('heartbeat', '300')) || 0),
    write: true,
  };
  console.log('[lookout] watch root=' + ROOT + ' interval=' + opts.interval + 's stale=' + opts.staleSec + 's');
  const tick = () => { try { scan(opts); } catch (e) { console.error('[lookout] 扫描失败: ' + (e && e.message)); } };
  tick();
  const timer = setInterval(tick, opts.interval * 1000);
  const stop = () => { clearInterval(timer); console.log('\n[lookout] 停'); process.exit(0); };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

function help() {
  console.log('用法:');
  console.log('  node bin\\lookout.mjs watch  [--interval 30] [--stale 180] [--heartbeat 300]');
  console.log('  node bin\\lookout.mjs once   [--json] [--dry] [--stale 180]');
  console.log('  node bin\\lookout.mjs inbox  [--lines 8] [--json] [--clear]');
  console.log('  node bin\\lookout.mjs status');
  console.log('  node bin\\lookout.mjs note --qid <id> --event progress --msg "一句话" [--flag <原文>] [--evidence <路径>]');
  console.log('事件: ' + [...EVENTS].join('|') + '；数据目录: ' + path.join(ROOT, 'exp'));
}

if (cmd === 'note') cmdNote();
else if (cmd === 'inbox') cmdInbox();
else if (cmd === 'watch') cmdWatch();
else if (cmd === 'once' || cmd === 'status') {
  const opts = {
    staleSec: Math.max(30, Number(arg('stale', '180')) || 180),
    heartbeatSec: 0,
    write: cmd === 'once' && !has('dry'),
  };
  const { rows, fresh } = scan({ ...opts, silent: true });
  if (has('json')) console.log(JSON.stringify({ at: nowIso(), rows, fresh }, null, 1));
  else {
    printTable(rows);
    for (const r of fresh) console.log(formatAlert(r));
    if (cmd === 'once' && fresh.length) console.log('\n新事件已写 inbox（' + fresh.length + '）');
  }
} else if (cmd === 'help' || cmd === '--help' || cmd === '-h') help();
else { console.error('未知子命令: ' + cmd); help(); process.exit(2); }
