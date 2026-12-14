#!/usr/bin/env node
/**
 * bb.mjs —— 死路黑板（2026-10-16 事故后建）
 *
 * 事故：268 上了 6 轮子代理，每轮都从零开始挖同一条「反序列化 gadget」死路，
 *       因为负面结论只存在于各自上下文里。等价的坑今天还有一次：264。
 * 本工具：append-only 的 JSONL 黑板 + 一页 digest。**开工前查、证伪了写。**
 *
 * 用法：
 *   node bin/bb.mjs add --chal 268 --claim "目标是 Marshal.load" \
 *        --method "Object.new vs Array 两条对照" --result falsified \
 *        --evidence "exp/.../conv.log" [--note "都报格式错误=手写解析器"]
 *   node bin/bb.mjs add --chal 268 --claim "密钥来自 PREF_A‖PREF_B" --result confirmed --method "复算官方签名逐字符相等"
 *   node bin/bb.mjs digest --chal 268          # 打一页，直接贴进子代理任务书
 *   node bin/bb.mjs check --chal 268 --claim "试试 Marshal gadget"
 *   node bin/bb.mjs list [--chal 268] [--result falsified]
 *
 * result 取值：falsified（证伪/死路）| confirmed（证实）| dead（线路整体废弃）| note（中性事实）
 *
 * 并发语义（2026-10-18 加固）：JSONL 是 append-only 的唯一数据源 —— `add` 只追加一行，
 * 任何进程都不读改写整表，所以两条题线同时写不会丢条目。去重命中时不原地覆盖，
 * 而是追加一条带 `supersedes:<目标 id>` 的记录；`list/digest/check` 读时再按它折叠。
 * `_blackboard.md` 是派生视图：用 tmp + rename 原子替换（不会读到半页），
 * 极端并发下可能短暂落后一两条，下一次 add 自动补齐 —— 数据不会丢，丢的只是缓存。
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { workspaceRoot } from './_root.mjs';

const ROOT = workspaceRoot();
const JSONL = path.join(ROOT, 'exp', '_blackboard.jsonl');
const MD = path.join(ROOT, 'exp', '_blackboard.md');
const RESULTS = ['falsified', 'confirmed', 'dead', 'note'];

const argv = process.argv.slice(2);
const cmd = argv[0];
const opt = (n, d) => { const i = argv.indexOf('--' + n); return i >= 0 ? argv[i + 1] : d; };
const has = (n) => argv.includes('--' + n);

function loadRaw() {
  if (!fs.existsSync(JSONL)) return [];
  return fs.readFileSync(JSONL, 'utf8').split('\n').filter(Boolean).map((l) => {
    try { return JSON.parse(l); } catch { return null; } // 半行/坏行跳过（崩溃残留）
  }).filter(Boolean);
}

// 记录身份：新记录带跨进程唯一的 id；没有 id 的旧记录退回用 ts。
const rid = (r) => String(r.id || r.ts || '');

/** 折叠 supersedes 链：A→B→C 之后只剩 C（被指向的记录整条作废） */
function fold(rows) {
  const dead = new Set();
  for (const r of rows) if (r && r.supersedes) dead.add(String(r.supersedes));
  if (!dead.size) return rows;
  return rows.filter((r) => !dead.has(rid(r)));
}

/** 对外统一口径：折叠后的有效视图 */
function load() { return fold(loadRaw()); }

/** 追加一行（单次 O_APPEND 写；不读改写整表 ⇒ 并发写没有丢条目的窗口） */
function appendRow(row) {
  fs.mkdirSync(path.dirname(JSONL), { recursive: true });
  fs.appendFileSync(JSONL, JSON.stringify(row) + '\n', 'utf8');
}

/** 派生视图：tmp + rename 原子替换（读者永远看到完整的一页，不会看到写一半） */
function saveMd(rows) {
  fs.mkdirSync(path.dirname(MD), { recursive: true });
  const tmp = `${MD}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, render(rows), 'utf8');
  fs.renameSync(tmp, MD); // Windows/Posix 都是原子替换
}

const ICON = { falsified: '❌', confirmed: '✅', dead: '☠️', note: '•' };

function render(rows) {
  const byChal = {};
  for (const r of rows) (byChal[r.chal] ||= []).push(r);
  const out = ['# 死路黑板（bb.mjs 自动生成，勿手改）', ''];
  for (const chal of Object.keys(byChal).sort()) {
    out.push(`## ${chal}`);
    for (const r of byChal[chal]) {
      out.push(`- ${ICON[r.result] || '?'} **${r.claim}**`);
      out.push(`  - 判据：${r.method || '（未填）'}`);
      if (r.evidence) out.push(`  - 证据：\`${r.evidence}\``);
      if (r.note) out.push(`  - 备注：${r.note}`);
      out.push(`  - ${r.ts} · ${r.by}`);
    }
    out.push('');
  }
  return out.join('\n');
}

// 关键词重叠打分（粗糙但够用）
const STOP = new Set(['试试', '看看', '试探', '是不是', '能不能', '一下', 'the', 'a', 'is', 'to']);
function toks(s) {
  return (s || '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').split(' ')
    .filter((w) => w.length > 1 && !STOP.has(w));
}
function score(a, b) {
  const A = new Set(toks(a)), B = new Set(toks(b));
  if (!A.size || !B.size) return 0;
  let hit = 0;
  for (const w of A) if (B.has(w)) hit++;
  return hit / Math.min(A.size, B.size);
}

function cmdAdd() {
  const claim = opt('claim');
  const result = opt('result', 'note');
  if (!claim) die('用法: bb.mjs add --chal <题> --claim "<断言>" --result ' + RESULTS.join('|'));
  if (!RESULTS.includes(result)) die('result 必须是 ' + RESULTS.join('|'));
  const rows = load();
  const now = new Date();
  const row = {
    id: `${now.getTime().toString(36)}-${crypto.randomBytes(4).toString('hex')}`,
    ts: now.toLocaleString('sv-SE').slice(0, 16),
    by: opt('by', process.env.CTF_OWNER || 'main'),
    chal: String(opt('chal', '?')),
    claim,
    method: opt('method', ''),
    result,
    evidence: opt('evidence', ''),
    note: opt('note', ''),
  };
  // 去重：同一题、同结果、断言高度相似 ⇒ 追加一条取代记录（不原地覆盖，append-only）
  const i = rows.findIndex((r) => r.chal === row.chal && r.result === row.result && score(r.claim, row.claim) > 0.75);
  if (i >= 0) {
    row.supersedes = rid(rows[i]);
    appendRow(row);
    console.log('[=] 已存在同类条目，已追加取代记录（supersedes ' + row.supersedes + '）：' + row.claim);
  } else {
    appendRow(row);
    console.log(`[+] ${ICON[result]} ${row.chal} :: ${claim}`);
  }
  const all = load();
  saveMd(all);
  console.log('    黑板：' + JSONL + '   共 ' + all.length + ' 条');
}

function cmdDigest() {
  const chal = opt('chal');
  const rows = load().filter((r) => !chal || r.chal === String(chal));
  if (!rows.length) { console.log('（黑板为空' + (chal ? '：' + chal : '') + '）'); return; }
  console.log('### 死路黑板 · ' + (chal ? '题 ' + chal : '全部') + '（开工前先读，别重复挖）');
  console.log('');
  for (const r of rows) {
    console.log(`- ${ICON[r.result]} ${r.claim}  ← ${r.method || '未填判据'}${r.evidence ? '   [证据 ' + r.evidence + ']' : ''}${r.note ? '   （' + r.note + '）' : ''}`);
  }
  console.log('');
  console.log('规则：不要重走上面 ❌/☠️ 的路；若你证伪了新东西，用 `node bin/bb.mjs add ...` 写进来（写不进就等于没做）。');
}

function cmdCheck() {
  const claim = opt('claim');
  const chal = opt('chal');
  const rows = load().filter((r) => (!chal || r.chal === String(chal)) &&
    (r.result === 'falsified' || r.result === 'dead'));
  const hits = rows.map((r) => ({ r, s: score(r.claim, claim) })).filter((x) => x.s >= 0.34)
    .sort((a, b) => b.s - a.s);
  if (!hits.length) { console.log('[ok] 黑板上没有相似死路，可以试 → ' + claim); return; }
  console.log('[!] 已有相似死路，先看证据再决定：');
  for (const h of hits.slice(0, 5)) {
    console.log(`  ${ICON[h.r.result]} (相似度 ${(h.s * 100).toFixed(0)}%) ${h.r.claim}`);
    console.log(`     判据：${h.r.method}   证据：${h.r.evidence}`);
  }
  process.exitCode = 2;
}

function cmdList() {
  const chal = opt('chal'), result = opt('result');
  const rows = load().filter((r) => (!chal || r.chal === String(chal)) && (!result || r.result === result));
  for (const r of rows) console.log(`${ICON[r.result]} [${r.chal}] ${r.claim}  (${r.ts})`);
  console.log(`共 ${rows.length} 条`);
}

function die(m) { console.error('[!] ' + m); process.exit(1); }

if (cmd === 'add') cmdAdd();
else if (cmd === 'digest') cmdDigest();
else if (cmd === 'check') cmdCheck();
else if (cmd === 'list') cmdList();
else console.log('用法: bb.mjs add|digest|check|list  （详见文件头注释）');
