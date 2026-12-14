#!/usr/bin/env node
// slot.mjs —— 容器槽位租约：capacity + leases，防超限派单
//
// 用法：
//   node bin\slot.mjs init [--cap 3]
//   node bin\slot.mjs status [--json]
//   node bin\slot.mjs acquire <qid> [--ttl 1800]
//   node bin\slot.mjs release <qid>
//   node bin\slot.mjs release --all
//   node bin\slot.mjs check           # 有空位 exit 0，满 exit 1
import fs from 'node:fs';
import path from 'node:path';
import { workspaceRoot } from './_root.mjs';

const ROOT = workspaceRoot();
const DIR = path.join(ROOT, 'exp', '_team');
const FILE = path.join(DIR, 'slots.json');
const argv = process.argv.slice(2);
const cmd = argv[0] || 'help';
const arg = (k, d) => { const i = argv.indexOf('--' + k); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : d; };
const has = (k) => argv.includes('--' + k);
const now = () => Date.now();

function load() {
  try { const j = JSON.parse(fs.readFileSync(FILE, 'utf8')); return { cap: Number(j.cap) || 3, leases: Array.isArray(j.leases) ? j.leases : [] }; }
  catch { return { cap: 3, leases: [] }; }
}
function save(s) {
  fs.mkdirSync(DIR, { recursive: true });
  const tmp = FILE + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(s, null, 1), 'utf8');
  fs.renameSync(tmp, FILE);
}
function prune(s) {
  const t = now();
  s.leases = s.leases.filter((l) => !l.expiresAt || l.expiresAt > t);
  return s;
}
function fmt(ms) { return new Date(ms).toLocaleTimeString('zh-CN', { hour12: false }); }
function show(s, asJson) {
  const active = s.leases;
  const out = { cap: s.cap, active: active.length, free: Math.max(0, s.cap - active.length), leases: active.map((l) => ({ qid: l.qid, owner: l.owner, purpose: l.purpose || '', at: l.at, expiresAt: l.expiresAt })) };
  if (asJson) { console.log(JSON.stringify(out, null, 1)); return out; }
  console.log('cap=' + s.cap + '  active=' + active.length + '  free=' + out.free);
  for (const l of active) console.log('  ' + String(l.qid).padEnd(18) + String(l.owner || '-').padEnd(12) + String(l.purpose || '-').padEnd(20) + 'expires ' + (l.expiresAt ? fmt(l.expiresAt) : '-'));
  return out;
}

if (cmd === 'help' || has('help') || argv.includes('-h')) {
  console.log('用法: node bin\\slot.mjs init [--cap 3] | status [--json] | board | acquire <qid> [--ttl 1800] [--owner X] [--purpose "..."] | release <qid> | release --all | guard <qid> | check');
  process.exit(0);
}
if (cmd === 'init') {
  const cap = Math.max(1, Number(arg('cap', '3')) || 3);
  save({ cap, leases: [] });
  console.log('[slot] init cap=' + cap);
  process.exit(0);
}
if (cmd === 'status' || cmd === 'list') {
  const s = prune(load()); save(s); show(s, has('json'));
  process.exit(0);
}
if (cmd === 'check') {
  const s = prune(load()); save(s);
  const free = s.cap - s.leases.length;
  if (free > 0) { console.log('[slot] free=' + free); process.exit(0); }
  console.error('[slot] full: ' + s.leases.map((l) => l.qid).join(','));
  process.exit(1);
}
if (cmd === 'acquire') {
  const qid = String(argv[1] || '').replace(/[^\w.-]/g, '');
  if (!qid) { console.error('用法: slot acquire <qid> [--ttl 1800]'); process.exit(2); }
  const ttl = Math.max(60, Number(arg('ttl', '1800')) || 1800);
  const owner = String(arg('owner', process.env.USERNAME || process.env.USER || 'lead'));
  const s = prune(load());
  const existing = s.leases.find((l) => l.qid === qid);
  const purpose = String(arg('purpose', ''));
  if (existing) {
    existing.expiresAt = now() + ttl * 1000;
    existing.owner = owner;
    if (purpose) existing.purpose = purpose;
    save(s);
    console.log('[slot] renew ' + qid + ' ttl=' + ttl + 's');
    process.exit(0);
  }
  if (s.leases.length >= s.cap) {
    console.error('[slot] full cap=' + s.cap + ' active=' + s.leases.map((l) => l.qid).join(',') + ' —— 先 release 或等 TTL');
    process.exit(2);
  }
  s.leases.push({ qid, owner, purpose, at: new Date().toISOString(), expiresAt: now() + ttl * 1000 });
  save(s);
  console.log('[slot] acquire ' + qid + ' (' + s.leases.length + '/' + s.cap + ')');
  process.exit(0);
}
if (cmd === 'release') {
  const s = prune(load());
  if (has('all')) { s.leases = []; save(s); console.log('[slot] released all'); process.exit(0); }
  const qid = String(argv[1] || '');
  if (!qid) { console.error('用法: slot release <qid> | --all'); process.exit(2); }
  const before = s.leases.length;
  s.leases = s.leases.filter((l) => l.qid !== qid);
  save(s);
  console.log('[slot] release ' + qid + (before === s.leases.length ? ' (not found)' : ''));
  process.exit(0);
}
if (cmd === 'guard') {
  const qid = String(argv[1] || '');
  if (!qid) { console.error('用法: slot guard <qid>   # 关容器前调用：被占用则 exit 2'); process.exit(2); }
  const s = prune(load()); save(s);
  const hit = s.leases.find((l) => l.qid === qid);
  if (hit) {
    console.error('[slot] REFUSE ' + qid + ' 仍被占用 owner=' + (hit.owner || '-') + ' purpose=' + (hit.purpose || '-') + ' expires=' + (hit.expiresAt ? fmt(hit.expiresAt) : '-'));
    console.error('        确需关闭：先 node bin\\slot.mjs release ' + qid + '（或先找 owner 确认）');
    process.exit(2);
  }
  console.log('[slot] OK ' + qid + ' 无租约，可关');
  process.exit(0);
}
if (cmd === 'board') {
  const s = prune(load()); save(s);
  console.log('cap=' + s.cap + ' active=' + s.leases.length + ' free=' + Math.max(0, s.cap - s.leases.length));
  console.log('qid                 owner        purpose              expires');
  for (const l of s.leases) console.log(String(l.qid).padEnd(19) + String(l.owner || '-').padEnd(12) + String(l.purpose || '-').padEnd(20) + (l.expiresAt ? fmt(l.expiresAt) : '-'));
  process.exit(0);
}
console.log('未知命令: ' + cmd);
process.exit(2);
