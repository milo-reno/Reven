#!/usr/bin/env node
// cap.mjs —— 能力注册表：canonical / legacy / adapter 一目了然
//
// 用法：
//   node bin\cap.mjs list [category]
//   node bin\cap.mjs show <name>
//   node bin\cap.mjs path <name|alias>
//   node bin\cap.mjs deprecated
//   node bin\cap.mjs check
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const FILE = path.join(ROOT, 'bin', 'capabilities.json');
const argv = process.argv.slice(2);
const cmd = argv[0] || 'help';

let data;
try { data = JSON.parse(fs.readFileSync(FILE, 'utf8')); }
catch (e) { console.error('[cap] 读不到 capabilities.json: ' + e.message); process.exit(2); }
const tools = data.tools || [];
const resolvePath = (t) => t.external ? path.resolve(String(t.path)) : path.join(ROOT, String(t.path));
const find = (name) => tools.find((t) => t.name === name || (t.aliases || []).includes(name));

function help() {
  console.log('用法:');
  console.log('  node bin\\cap.mjs list [category]');
  console.log('  node bin\\cap.mjs show <name>');
  console.log('  node bin\\cap.mjs path <name|alias>');
  console.log('  node bin\\cap.mjs deprecated');
  console.log('  node bin\\cap.mjs check');
}

if (cmd === 'help' || cmd === '--help' || argv.includes('-h')) { help(); process.exit(0); }

if (cmd === 'list') {
  const cat = argv[1] && !argv[1].startsWith('--') ? argv[1] : '';
  const rows = tools.filter((t) => !cat || t.category === cat);
  if (!rows.length) { console.log('(空)'); process.exit(0); }
  const order = { canonical: 0, adapter: 1, legacy: 2, utility: 3 };
  rows.sort((a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9) || String(a.category).localeCompare(String(b.category)) || String(a.name).localeCompare(String(b.name)));
  console.log('name'.padEnd(16) + 'category'.padEnd(10) + 'status'.padEnd(11) + 'purpose');
  for (const t of rows) console.log(String(t.name).padEnd(16) + String(t.category).padEnd(10) + String(t.status).padEnd(11) + String(t.purpose).slice(0, 50));
  process.exit(0);
}

if (cmd === 'show' || cmd === 'path') {
  const t = find(String(argv[1] || ''));
  if (!t) { console.error('[cap] 没找到: ' + (argv[1] || '?')); process.exit(2); }
  const p = resolvePath(t);
  if (cmd === 'path') { console.log(p); process.exit(0); }
  console.log('name    ' + t.name);
  console.log('category' + ' ' + t.category);
  console.log('status  ' + t.status);
  console.log('purpose ' + t.purpose);
  console.log('usage   ' + (t.usage || '-'));
  console.log('path    ' + p + (fs.existsSync(p) ? '' : '  (缺失)'));
  if (t.replacedBy) console.log('替代    ' + t.replacedBy);
  if (t.aliases) console.log('别名    ' + t.aliases.join(', '));
  process.exit(0);
}

if (cmd === 'deprecated') {
  const rows = tools.filter((t) => t.status === 'legacy' || t.status === 'adapter');
  for (const t of rows) console.log(t.name.padEnd(16) + t.status.padEnd(9) + (t.replacedBy ? '→ ' + t.replacedBy : ''));
  process.exit(0);
}

if (cmd === 'check') {
  const missing = []; const dup = new Set(); const seen = new Set();
  for (const t of tools) {
    if (seen.has(t.name)) dup.add(t.name); seen.add(t.name);
    const p = resolvePath(t);
    if (!fs.existsSync(p)) missing.push(t.name + ' -> ' + p);
  }
  if (missing.length || dup.size) {
    for (const m of missing) console.error('缺: ' + m);
    for (const d of dup) console.error('重名: ' + d);
    process.exit(1);
  }
  const c = tools.filter((t) => t.status === 'canonical').length;
  const l = tools.filter((t) => t.status === 'legacy').length;
  console.log('ok ' + tools.length + ' tools (canonical ' + c + ', legacy ' + l + ')');
  process.exit(0);
}

help();
