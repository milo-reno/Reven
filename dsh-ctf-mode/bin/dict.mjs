#!/usr/bin/env node
// dict.mjs —— 本地字典库入口（读 dicts/manifest.json）
//
// 用法：
//   node bin\dict.mjs list [category]
//   node bin\dict.mjs path <name>           # 输出绝对路径，给 -w 用
//   node bin\dict.mjs head <name> [n]       # 看前 n 行
//   node bin\dict.mjs grep <词> [--category web] [--limit 50]
//   node bin\dict.mjs stats
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const DICT = path.join(HERE, 'dicts');
const MANIFEST = path.join(DICT, 'manifest.json');
const argv = process.argv.slice(2);
const cmd = argv[0] || 'help';
const arg = (k, d) => { const i = argv.indexOf('--' + k); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : d; };
const has = (k) => argv.includes('--' + k);

function load() {
  try { return JSON.parse(fs.readFileSync(MANIFEST, 'utf8')); } catch { return null; }
}
function fmtKB(b) { return (b / 1024).toFixed(1); }
function resolve(m, name) {
  const clean = String(name || '').replace(/\\/g, '/').replace(/^\/+/, '');
  if (!clean) return null;
  const base = path.basename(clean);
  return m.files.find((f) => f.name === clean)
    || m.files.find((f) => f.name === clean + '.txt')
    || m.files.find((f) => path.basename(f.name) === base)
    || m.files.find((f) => path.basename(f.name, '.txt') === clean);
}
function help() {
  console.log('用法:');
  console.log('  node bin\\dict.mjs list [category]');
  console.log('  node bin\\dict.mjs path <name>');
  console.log('  node bin\\dict.mjs head <name> [n]');
  console.log('  node bin\\dict.mjs grep <词> [--category web] [--limit 50]');
  console.log('  node bin\\dict.mjs stats');
}

const m = load();
if (!m) { console.error('[dict] 缺 dicts/manifest.json（先跑构建或恢复字典库）'); process.exit(1); }

if (cmd === 'help' || cmd === '--help' || cmd === '-h') { help(); process.exit(0); }
if (cmd === 'stats') {
  console.log('files=' + m.files.length + '  lines=' + m.totalLines + '  size=' + (m.totalBytes / 1048576).toFixed(2) + ' MB');
  console.log('source=' + m.sourceRoot + '  generatedAt=' + m.generatedAt);
  process.exit(0);
}
if (cmd === 'list') {
  const cat = argv[1] && !argv[1].startsWith('--') ? argv[1] : '';
  const rows = m.files.filter((f) => !cat || f.category === cat || f.name.startsWith(cat + '/'));
  if (!rows.length) { console.log('(空)'); process.exit(0); }
  console.log('name'.padEnd(32) + 'lines'.padStart(8) + 'KB'.padStart(10));
  for (const f of rows) console.log(f.name.padEnd(32) + String(f.lines).padStart(8) + fmtKB(f.bytes).padStart(10));
  process.exit(0);
}
if (cmd === 'path') {
  const hit = resolve(m, argv[1]);
  if (!hit) { console.error('[dict] 没找到: ' + (argv[1] || '?')); process.exit(2); }
  console.log(path.join(DICT, hit.name));
  process.exit(0);
}
if (cmd === 'head') {
  const hit = resolve(m, argv[1]);
  if (!hit) { console.error('[dict] 没找到: ' + (argv[1] || '?')); process.exit(2); }
  const n = Math.max(1, Number(argv[2]) || 20);
  const lines = fs.readFileSync(path.join(DICT, hit.name), 'utf8').split(/\r?\n/).slice(0, n);
  console.log(lines.join('\n'));
  process.exit(0);
}
if (cmd === 'grep') {
  const term = String(argv[1] || '');
  if (!term) { console.error('用法: dict grep <词>'); process.exit(2); }
  const cat = String(arg('category', ''));
  const limit = Math.max(1, Number(arg('limit', '50')) || 50);
  const needle = term.toLowerCase();
  let shown = 0;
  for (const f of m.files) {
    if (cat && f.category !== cat && !f.name.startsWith(cat + '/')) continue;
    let text = '';
    try { text = fs.readFileSync(path.join(DICT, f.name), 'utf8'); } catch { continue; }
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      if (!lines[i].toLowerCase().includes(needle)) continue;
      console.log(f.name + ':' + (i + 1) + ': ' + lines[i].slice(0, 200));
      if (++shown >= limit) process.exit(0);
    }
  }
  if (!shown) { console.error('[dict] 没命中: ' + term); process.exit(3); }
  process.exit(0);
}
help();
