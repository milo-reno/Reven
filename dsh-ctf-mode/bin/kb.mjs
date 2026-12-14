#!/usr/bin/env node
// kb.mjs —— 知识库秒查（WP 库 + 自家手法库/死路库）
//   node bin\kb.mjs search "xxencode"          关键词检索（多个词用空格，全部命中优先）
//   node bin\kb.mjs find "<正则>"              正则检索
//   node bin\kb.mjs show <文件相对路径>        看某个文件
//
// 库位置：D:\AI\dsh\dsh-ctf-mode\kb\（ctf-wp 外部题解 / own 自家沉淀 / pi-refs 冷门场景）
//         以及同级 refs\（11 张模块卡 + 深度篇 —— 之前不在检索面内，搜 PayloadsAllTheThings 会 0 命中）
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(process.env.KB_DIR || 'D:\\AI\\dsh\\dsh-ctf-mode\\kb', '..');
const KB = path.join(ROOT, 'kb');
const DIRS = ['own', 'ctf-wp', 'pi-refs', '.'];
const EXTRA = ['refs']; // 与 kb 同级，但同样是「查了才知道有没有见过」的知识面

function walk(dir, out, depth = 0) {
  if (depth > 5 || !fs.existsSync(dir)) return;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out, depth + 1);
    else if (/\.(md|txt|json|py)$/i.test(e.name)) out.push(p);
  }
}

const files = [];
for (const d of DIRS) walk(path.join(KB, d), files, 0);
for (const d of EXTRA) walk(path.join(ROOT, d), files, 0);
const uniq = [...new Set(files)];

const cmd = process.argv[2] || 'search';
const arg = process.argv.slice(3).join(' ');

if (cmd === 'show') {
  let p = path.isAbsolute(arg) ? arg : path.join(KB, arg);
  if (!fs.existsSync(p) && !path.isAbsolute(arg)) {
    const alt = path.join(ROOT, arg); // 检索结果可能是 refs\... （与 kb 同级）
    if (fs.existsSync(alt)) p = alt;
  }
  if (!fs.existsSync(p)) { console.log('没有这个文件: ' + p); process.exit(1); }
  const t = fs.readFileSync(p, 'utf8');
  console.log(t.length > 8000 ? t.slice(0, 8000) + '\n…（截断，共 ' + t.length + ' 字节）' : t);
  process.exit(0);
}

if (cmd === 'add') {
  // node bin\kb.mjs add --type 手法|死路 --title "..." --claim "..." --evidence "..." [--path rel]
  const getArg = (k, d) => { const i = process.argv.indexOf('--' + k); return i >= 0 ? process.argv[i + 1] : d; };
  const type = getArg('type', '手法');
  const title = getArg('title', '');
  const claim = getArg('claim', '');
  const evidence = getArg('evidence', '');
  const rel = getArg('path', '');
  if (!title || !claim) {
    console.log('用法: node bin\\kb.mjs add --type 手法|死路 --title "一句话标题" --claim "结论" [--evidence <证据路径>] [--path <补充文件相对路径>]');
    process.exit(1);
  }
  const f = path.join(KB, 'own', type === '死路' ? '死路库.md' : '手法库.md');
  const stamp = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const block = '\n## ' + stamp + ' ' + (type === '死路' ? '死路' : '手法') + '：' + title +
    '\n\n- **结论**：' + claim +
    (evidence ? '\n- **证据**：`' + evidence + '`' : '') +
    (rel ? '\n- **详见**：`' + rel + '`' : '') +
    '\n';
  fs.appendFileSync(f, block, 'utf8');
  console.log('[✓] 已追加到 ' + path.relative(KB, f) + '\n' + block);
  process.exit(0);
}

if (!arg) {
  console.log('用法: node bin\\kb.mjs search "<关键词>"   |   find "<正则>"   |   show <相对路径>');
  console.log('库里共 ' + uniq.length + ' 个文件（' + KB + '）');
  process.exit(1);
}

const isRegex = cmd === 'find';
let re;
try { re = isRegex ? new RegExp(arg, 'gi') : new RegExp(arg.split(/\s+/).map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'gi'); }
catch (e) { console.log('正则/关键词非法: ' + e.message); process.exit(1); }

const results = [];
for (const f of uniq) {
  let t;
  try {
    if (fs.statSync(f).size > 3 * 1024 * 1024) continue;
    t = fs.readFileSync(f, 'utf8');
  } catch (e) { continue; }
  const hits = [];
  for (const line of t.split('\n')) {
    if (line.length > 400) continue;
    if (re.test(line)) hits.push(line.trim().slice(0, 160));
    re.lastIndex = 0;
    if (hits.length >= 4) break;
  }
  if (hits.length) {
    // 全词命中加分
    const words = arg.toLowerCase().split(/\s+/);
    const full = words.every((w) => t.toLowerCase().includes(w));
    results.push({ f, hits, score: hits.length + (full ? 5 : 0), full });
  }
}

results.sort((a, b) => b.score - a.score);
const top = results.slice(0, 12);
if (!top.length) { console.log('没有命中。试试更短的关键词，或 `find "<正则>"`。'); process.exit(0); }

console.log('命中 ' + results.length + ' 个文件，前 ' + top.length + ' 个：\n');
for (const r of top) {
  console.log((r.full ? '★ ' : '  ') + path.relative(ROOT, r.f) + '   (' + r.hits.length + ' 行)');
  for (const h of r.hits.slice(0, 3)) console.log('     · ' + h);
  console.log('');
}
console.log('看全文: node bin\\kb.mjs show "<上面那个相对路径>"');
