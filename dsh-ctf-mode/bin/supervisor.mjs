#!/usr/bin/env node
// supervisor.mjs —— 子代理监工：按目录活跃度判断谁卡死了
//
// 由来：2026-10-17 有子代理连挂 3 次、无声无息，主控白等 40 分钟。
// 用法：
//   node bin\supervisor.mjs --root exp\工业互联网 --stale 10
//   node bin\supervisor.mjs --root . --stale 15 --watch 120     # 每 2 分钟刷新一次
//
// 判据：
//   ① 某题目录下**最后一个文件的 mtime** 距现在超过 --stale 分钟 ⇒ 判"卡死/已挂"，提示重派或接手。
//   ② 2026-11-13 加：**同一句话重复 ≥ --loop 次**（状态札记 STATE.jsonl / 尝试记录 TRIED.jsonl）⇒ 判"打转"。
//      只看 mtime 的漏洞："每分钟写一句废话"看起来健康、"闷头重试同一个方向"要等 stale 才报警。
import fs from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
const getArg = (k, d) => { const i = argv.indexOf('--' + k); return i >= 0 ? argv[i + 1] : d; };
const ROOT = path.resolve(getArg('root', '.'));
const STALE = parseInt(getArg('stale', '10'), 10);
const WATCH = parseInt(getArg('watch', '0'), 10);
const LOOP = Math.max(2, parseInt(getArg('loop', '3'), 10));

function readJsonl(file, max) {
  try {
    const lines = fs.readFileSync(file, 'utf8').split('\n').filter((x) => x.trim());
    // 去 BOM：PowerShell 的 Set-Content/Out-File 会写 UTF-8 BOM，带 BOM 的首行会 parse 失败，
    // 结果就是"明明重复了却判不出来"（本机踩过：4 行只数到 3 行）
    return lines.slice(-max)
      .map((l) => { try { return JSON.parse(l.replace(/^\uFEFF/, '')); } catch { return null; } })
      .filter(Boolean);
  } catch { return []; }
}

/** 文本重复度：同一句话/同一次尝试出现 ≥LOOP 次 ⇒ 打转。返回最严重的一条。 */
function loopSignals(dir) {
  const bag = [];
  for (const r of readJsonl(path.join(dir, 'STATE.jsonl'), 60)) {
    const t = String(r.msg || '').trim();
    if (t) bag.push({ where: 'STATE', t });
  }
  for (const r of readJsonl(path.join(dir, 'TRIED.jsonl'), 60)) {
    const t = String(r.text || r.claim || '').trim();
    if (t) bag.push({ where: 'TRIED', t });
  }
  const count = new Map();
  for (const x of bag) count.set(x.t, (count.get(x.t) || 0) + 1);
  let worst = null;
  for (const [t, n] of count) {
    if (n < LOOP) continue;
    if (!worst || n > worst.n) worst = { n, t, where: bag.find((b) => b.t === t).where };
  }
  return worst;
}

function walk(dir, out) {
  let ents;
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name === 'raw_runs' || e.name === 'node_modules' || e.name === '.git') continue;
      walk(p, out);
    } else {
      try { out.push({ p, m: fs.statSync(p).mtimeMs, s: fs.statSync(p).size }); } catch { /* ignore */ }
    }
  }
}

function report() {
  if (!fs.existsSync(ROOT)) { console.log('[!] 目录不存在: ' + ROOT); return 0; }
  const now = Date.now();
  const rows = [];
  for (const e of fs.readdirSync(ROOT, { withFileTypes: true })) {
    if (!e.isDirectory()) continue;
    const d = path.join(ROOT, e.name);
    const files = [];
    walk(d, files);
    const loop = loopSignals(d);
    if (!files.length) { rows.push({ qid: e.name, n: 0, age: null, newest: '', loop }); continue; }
    files.sort((a, b) => b.m - a.m);
    const ageMin = (now - files[0].m) / 60000;
    rows.push({ qid: e.name, n: files.length, age: ageMin, newest: path.basename(files[0].p), loop });
  }
  rows.sort((a, b) => (b.age === null ? -1 : b.age) - (a.age === null ? -1 : a.age));
  console.log('监工 ' + new Date().toLocaleTimeString() + '　根目录 ' + ROOT + '　阈值 ' + STALE + ' 分钟\n');
  console.log('  ' + 'qid'.padEnd(8) + '文件'.padEnd(6) + '静默'.padEnd(10) + '最新产物'.padEnd(28) + '判定');
  for (const r of rows) {
    const age = r.age === null ? '无产物' : r.age.toFixed(1) + ' min';
    let verdict = '正常';
    if (r.age === null) verdict = '⚠ 无任何产物 —— 要么没开工要么已挂';
    else if (r.age > STALE) verdict = '🔴 卡死/已挂 —— 读它的 STATUS.md 接手或重派';
    else if (r.loop) verdict = '🟠 打转 —— 同一句「' + r.loop.t.slice(0, 22) + '」重复 ' + r.loop.n + ' 次，换角度';
    else if (r.age > STALE * 0.6) verdict = '🟡 进展偏慢';
    console.log('  ' + String(r.qid).padEnd(8) + String(r.n).padEnd(6) + String(age).padEnd(10) + String(r.newest).slice(0, 26).padEnd(28) + verdict);
  }
  const stuck = rows.filter((r) => r.age === null || r.age > STALE).length;
  const looping = rows.filter((r) => r.loop && r.age !== null && r.age <= STALE).length;
  console.log('\n  合计 ' + rows.length + ' 个题目录，' + stuck + ' 个需要关注'
    + (looping ? '，' + looping + ' 个在打转（--loop ' + LOOP + '）' : ''));
  return 0;
}

if (WATCH > 0) {
  report();
  setInterval(report, WATCH * 1000);
} else {
  report();
}
