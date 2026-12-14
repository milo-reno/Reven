#!/usr/bin/env node
/**
 * team.mjs — 子智能体编排最小工具（零依赖，一个文件）
 *
 *   add   <qid> --target <url> [--name 题名]     建 exp/<qid>/BRIEF.md 并入队
 *   next  [--limit 6]                            按并发闸给出待派任务（含 prompt 原文）
 *   done  <qid> [--status solved|blocked]        出队（有 RESULT.json 就一并记账）
 *   board                                        渲染 exp/_team/board.md
 *
 * 状态文件（脚本独占写）：exp/_team/queue.json、exp/_team/active.json
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { workspaceRoot } from './_root.mjs';

const ROOT = workspaceRoot();
const TEAM = path.join(ROOT, 'exp', '_team');
const HOME = process.env.DSH_HOME || path.join(os.homedir(), '.dsh');
const STATE = path.join(HOME, 'ctf-gate', 'state.json');
const QUEUE = path.join(TEAM, 'queue.json');
const ACTIVE = path.join(TEAM, 'active.json');
const LIMIT = 6;

function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}
function load(file, def) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return def; }
}
function save(file, obj) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(obj, null, 1), 'utf8');
}
function state() { return load(STATE, { challenges: {} }); }
function expDir(qid) { return path.join(ROOT, 'exp', qid); }
function resultOf(qid) {
  try { return JSON.parse(fs.readFileSync(path.join(expDir(qid), 'RESULT.json'), 'utf8').replace(/^\uFEFF/, '')); }
  catch { return null; }
}

function add(qid, target, name) {
  const r = resultOf(qid);
  if (r && r.status === 'solved') { console.log('已完成，跳过:', qid); return; }
  fs.mkdirSync(expDir(qid), { recursive: true });
  const brief = path.join(expDir(qid), 'BRIEF.md');
  if (!fs.existsSync(brief)) {
    const md = [
      '# 任务简报 · ' + (name || qid),
      '',
      '- 题号: ' + qid,
      '- 目标: ' + (target || '(填 URL 或附件路径)'),
      '- 分类: (web / pwn / crypto / misc)',
      '',
      '## 已知事实（命令 → 回显 → 结论）',
      '',
      '- ',
      '',
      '## 已证伪（最重要）',
      '',
      '- ',
      '',
      '## 边界',
      '',
      '- 只做这题；只写 exp/' + qid + '/；不碰其他目录与台账',
      '- 提交前跑 ctf_flag_submit(qid, flag, evidence_file)；submit=false 为演练',
      '- 时间盒 20 分钟；到点也要写 RESULT.json',
      '',
      '## 返回（最后一行必须是这个 JSON）',
      '',
      '{"qid":"' + qid + '","status":"solved|blocked|partial","flag":"...","evidence":"exp/' + qid + '/raw.txt","attempts":0,"next":"下一步建议"}',
      '',
    ].join('\n');
    fs.writeFileSync(brief, md, 'utf8');
    console.log('已建简报:', path.relative(ROOT, brief));
  }
  const q = load(QUEUE, { items: [] });
  const a = load(ACTIVE, { items: {} });
  if (!q.items.some(it => it.qid === qid) && !a.items[qid]) {
    q.items.push({ qid, target: target || '', name: name || qid, addedAt: Date.now() });
    save(QUEUE, q);
    console.log('已入队:', qid);
  } else { console.log('已在队列/在跑:', qid); }
}

function next(limitArg) {
  const limit = Number(limitArg || LIMIT);
  const q = load(QUEUE, { items: [] });
  const a = load(ACTIVE, { items: {} });
  const running = Object.keys(a.items).length;
  const slots = Math.max(0, limit - running);
  const picked = q.items.slice(0, slots);
  if (!picked.length) {
    console.log('没有可派任务（在跑 ' + running + '/' + limit + '，排队 ' + q.items.length + '）');
    return;
  }
  for (const it of picked) {
    a.items[it.qid] = { since: Date.now(), target: it.target };
    console.log('=== ' + it.qid + (it.name && it.name !== it.qid ? ' · ' + it.name : ''));
    console.log('prompt: 读 exp/' + it.qid + '/BRIEF.md，按它执行；只写 exp/' + it.qid + '/；最后一行回 JSON。');
  }
  q.items = q.items.filter(it => !picked.some(p => p.qid === it.qid));
  save(QUEUE, q);
  save(ACTIVE, a);
  console.log('已派 ' + picked.length + ' 个；在跑 ' + Object.keys(a.items).length + '/' + limit + '；排队 ' + q.items.length);
}

function done(qid, status) {
  const a = load(ACTIVE, { items: {} });
  const q = load(QUEUE, { items: [] });
  const r = resultOf(qid);
  delete a.items[qid];
  q.items = q.items.filter(it => it.qid !== qid);
  save(ACTIVE, a);
  save(QUEUE, q);
  if (!r && status) {
    fs.mkdirSync(expDir(qid), { recursive: true });
    fs.writeFileSync(path.join(expDir(qid), 'RESULT.json'),
      JSON.stringify({ qid, status, flag: '', evidence: '', attempts: 0, next: '无 RESULT.json，由 done 补记' }, null, 1), 'utf8');
  }
  console.log('出队:', qid, '| 结果:', (r && r.status) || status || '(无)', '| 在跑 ' + Object.keys(a.items).length);
}

function levelMark(level) {
  return level === 'red' ? '红' : level === 'yellow' ? '黄' : level === 'green' ? '绿' : '-';
}

function board() {
  const st = state();
  const ch = st.challenges || {};
  const q = load(QUEUE, { items: [] });
  const a = load(ACTIVE, { items: {} });
  const ids = new Set([...Object.keys(ch), ...Object.keys(a.items), ...q.items.map(it => it.qid)]);
  try {
    for (const d of fs.readdirSync(path.join(ROOT, 'exp'), { withFileTypes: true })) {
      if (d.isDirectory() && d.name !== '_team') ids.add(d.name);
    }
  } catch { /* 无 exp */ }
  const rows = [];
  for (const qid of [...ids].sort()) {
    const c = ch[qid] || {};
    const r = resultOf(qid);
    const phase = a.items[qid] ? '在跑' : (r ? r.status : (q.items.some(it => it.qid === qid) ? '排队' : '待派'));
    const checks = Array.isArray(c.lastChecks) ? c.lastChecks.map(x => (x.ok ? '✓' : '✗')).join('') : '-';
    rows.push([qid, phase, (c.count || 0) + '/' + (c.cap || 40), levelMark(c.level), checks, (r && r.evidence) || '', (r && r.next) || '']);
  }
  const md = ['# 团队台账', '', '> bin/team.mjs board 生成 · ' + new Date().toLocaleString('zh-CN'), '',
    '| 题号 | 状态 | 计数 | 灯 | 五检 | 证据 | 下一步 |', '|---|---|---|---|---|---|---|']
    .concat(rows.map(r => '| ' + r.join(' | ') + ' |'))
    .concat(['', '说明：在跑 ' + Object.keys(a.items).length + ' · 排队 ' + q.items.length + ' · 上限 ' + LIMIT])
    .join('\n');
  fs.mkdirSync(TEAM, { recursive: true });
  fs.writeFileSync(path.join(TEAM, 'board.md'), md, 'utf8');
  console.log(md);
}

const cmd = process.argv[2];
const qid = process.argv[3];
if (cmd === 'add' && qid) add(qid, arg('target', ''), arg('name', ''));
else if (cmd === 'next') next(arg('limit', ''));
else if (cmd === 'done' && qid) done(qid, arg('status', ''));
else if (cmd === 'board') board();
else {
  console.log('用法:');
  console.log('  node bin/team.mjs add  <qid> --target <url> [--name 题名]');
  console.log('  node bin/team.mjs next [--limit 6]');
  console.log('  node bin/team.mjs done <qid> [--status solved|blocked]');
  console.log('  node bin/team.mjs board');
  process.exit(1);
}
