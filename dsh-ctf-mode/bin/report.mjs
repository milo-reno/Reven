#!/usr/bin/env node
// report.mjs —— 赛后一键出报告：扫 exp/<题号>/RESULT.json + flag-ledger.md → Markdown + 截图清单
//
// 用法：
//   node bin\report.mjs [--out report] [--title "比赛名 解题报告"] [--team "队名"] [--members "甲、乙"]
//
// RESULT.json 约定（放 exp/<题号>/RESULT.json）：
//   { "qid":"12116", "title":"DataPulse", "cat":"WEB", "flag":"DASCTF{...}",
//     "solvedBy":"本队", "time":"13:30", "points":486,
//     "summary":"一句话考点", "steps":["步骤1：...","步骤2：..."], "evidence":"exp/12116" }
//
// flag-ledger.md 表格行（可选）：| 题号 | 题名 | flag | 来源 | 时间 | 证据 |
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(process.env.CTF_ROOT || process.cwd());
const argv = process.argv.slice(2);
const arg = (k, d) => { const i = argv.indexOf('--' + k); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : d; };
const has = (k) => argv.includes('--' + k);
if (has('help') || argv.includes('-h')) {
  console.log('用法: node bin\\report.mjs [--out report] [--title T] [--team 队名] [--members 甲、乙]');
  process.exit(0);
}

const OUT = path.join(ROOT, arg('out', 'report'));
const TITLE = arg('title', '解题报告');
const TEAM = arg('team', '');
const MEMBERS = arg('members', '');
const CAT_ORDER = { WEB: 1, PWN: 2, MISC: 3, REVERSE: 4, CRYPTO: 5, AI: 6, OSINT: 7, FORENSICS: 8, MALWARE: 9 };

function readText(p) { try { return fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, ''); } catch { return ''; } }
function walk(dir, out = []) {
  let ents = [];
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name === 'RESULT.json') out.push(p);
  }
  return out;
}

const tasks = [];
for (const p of walk(path.join(ROOT, 'exp'))) {
  try {
    const j = JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, ''));
    if (!j || !j.qid) continue;
    tasks.push({ ...j, _dir: path.dirname(path.relative(ROOT, p)) });
  } catch (e) { console.error('[report] bad RESULT.json:', p, e.message); }
}

// flag-ledger 兜底
const ledger = readText(path.join(ROOT, 'flag-ledger.md'));
const ledgerFlags = {};
for (const line of ledger.split(/\r?\n/)) {
  const m = line.match(/^\|\s*(\d{4,6}|[A-Za-z0-9._-]+)\s*\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|/);
  if (m) {
    const qid = m[1].trim();
    if (/qid|题号/i.test(qid)) continue;
    if (/^-+$/.test(qid) || /^[-:]+$/.test(qid)) continue;
    ledgerFlags[qid] = { title: m[2].trim(), flag: m[3].trim(), by: m[4].trim(), time: m[5].trim(), evidence: m[6].trim() };
  }
}
for (const t of tasks) {
  const lf = ledgerFlags[String(t.qid)];
  if (lf) {
    if (!t.flag) t.flag = lf.flag;
    if (!t.solvedBy) t.solvedBy = lf.by;
    if (!t.time) t.time = lf.time;
    if (!t.evidence && lf.evidence) t.evidence = lf.evidence;
  }
}

// 只有台账、没有 RESULT.json 的题（队友解的）也补进来
const have = new Set(tasks.map((t) => String(t.qid)));
for (const [qid, lf] of Object.entries(ledgerFlags)) {
  if (have.has(String(qid))) continue;
  tasks.push({ qid, title: lf.title || '', cat: '', flag: lf.flag, solvedBy: lf.by, time: lf.time, evidence: lf.evidence, summary: '', steps: [] });
}

tasks.sort((a, b) => (CAT_ORDER[a.cat] || 99) - (CAT_ORDER[b.cat] || 99) || String(a.qid).localeCompare(String(b.qid)));

const solved = tasks.filter((t) => t.flag);
const md = [];
md.push('# ' + TITLE);
md.push('');
if (TEAM) md.push('> 队伍：' + TEAM);
if (MEMBERS) md.push('> 队员：' + MEMBERS);
md.push('> 解出：' + solved.length + ' 题' + (tasks.length !== solved.length ? ('（另有 ' + (tasks.length - solved.length) + ' 题未拿 flag）') : ''));
md.push('');
md.push('## 一、解题情况');
md.push('');
md.push('| 题号 | 题目 | 类型 | flag | 来源 |');
md.push('|---|---|---|---|---|');
for (const t of solved) md.push('| ' + t.qid + ' | ' + (t.title || '') + ' | ' + (t.cat || '') + ' | `' + t.flag + '` | ' + (t.solvedBy || '') + ' |');
md.push('');
md.push('## 二、具体 WP');
md.push('');
let lastCat = '';
for (const t of solved) {
  const cat = t.cat || 'OTHER';
  if (cat !== lastCat) { md.push('### ' + cat); md.push(''); lastCat = cat; }
  md.push('#### ' + t.qid + ' ' + (t.title || ''));
  md.push('');
  if (t.summary) { md.push('**题目分析**'); md.push(''); md.push(t.summary); md.push(''); }
  if (Array.isArray(t.steps) && t.steps.length) {
    md.push('**解题步骤**');
    md.push('');
    t.steps.forEach((s, i) => { md.push((i + 1) + '. ' + s); md.push(''); });
  }
  md.push('**获取 flag**：`' + t.flag + '`');
  md.push('');
  if (t.evidence) { md.push('> 证据：`' + t.evidence + '`'); md.push(''); }
}

const cl = [];
cl.push('# 已获得 flag 清单（截图用）');
cl.push('');
cl.push('共 ' + solved.length + ' 题。每题截一张「已解答」+ 一张提交成功。');
cl.push('');
for (const t of solved) cl.push([t.qid, t.title || '', t.cat || '', t.flag].join('\t'));

fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, 'report.md'), md.join('\n'), 'utf8');
fs.writeFileSync(path.join(OUT, 'flags.txt'), cl.join('\n'), 'utf8');
const stat = { tasks: tasks.length, solved: solved.length, byCat: {} };
for (const t of solved) stat.byCat[t.cat || 'OTHER'] = (stat.byCat[t.cat || 'OTHER'] || 0) + 1;
fs.writeFileSync(path.join(OUT, 'summary.json'), JSON.stringify(stat, null, 1), 'utf8');
console.log('[report] tasks=' + tasks.length + ' solved=' + solved.length + ' -> ' + OUT);
console.log('[report] ' + path.join(OUT, 'report.md'));
console.log('[report] ' + path.join(OUT, 'flags.txt'));