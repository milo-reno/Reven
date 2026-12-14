#!/usr/bin/env node
// submitgate.mjs —— 每题提交停手闸（不是封题，是强制"停一下再决定"）
//
// 由来：2026-10-17 一道"口径不明"的题打了 ~1800 次提交，而正确串其实与别队标准答案逐位一致。
//       缺的不是算力，是"停手去要定义"的动作。本闸把这个动作变成一次必须过的门。
//
// 设计（关键：不许把做到一半的题弄成做不出来）
//   - 只管"提交"，不管本地解题动作；本地怎么跑都不拦。
//   - 分档：40 → 120 → 400。到档位就停，但**写一句新假设就能立刻升档继续**。
//   - 升档不是绕过：每次 justify 都落审计（时间/档位/理由），台账可回查。
//   - 到 400 还想继续，必须 reset（=承认整条解释路线错了，重新开始），同样落审计。
//   - 熔断（429/5xx/限流字样）走 rate-gate 的既有判定，一票否决。
//
// 用法：
//   node bin\submitgate.mjs check  --chal <cid>                 # 0=可交 / 3=到档位 / 2=熔断
//   node bin\submitgate.mjs touch  --chal <cid> [--status 200] [--body-file f]   # 记一次提交
//   node bin\submitgate.mjs touch  --chal <cid> --accepted       # 记一次并封题
//   node bin\submitgate.mjs justify --chal <cid> --reason "<新假设/新解释>"       # 升档并清零本轮
//   node bin\submitgate.mjs reset  --chal <cid> --reason "<为什么整条路线重来>"
//   node bin\submitgate.mjs status --chal <cid>
//
// 审计：<ROOT>\exp\_submitgate\audit.jsonl ；档位：<ROOT>\exp\_submitgate\<cid>.json
import fs from 'node:fs';
import path from 'node:path';
import { workspaceRoot } from './_root.mjs';
import { makeGate, resetGate, readGateState, RateGateLimitError, RateGateTrippedError } from './rate-gate.mjs';

const argv = process.argv.slice(2);
const cmd = argv[0] || 'status';
const getArg = (k, d) => { const i = argv.indexOf('--' + k); return i >= 0 ? argv[i + 1] : d; };
const has = (k) => argv.includes('--' + k);

const ROOT = workspaceRoot();
const DIR = path.join(ROOT, 'exp', '_submitgate');
const CAPS = (process.env.SUBMITGATE_CAPS || '40,120,400').split(',').map(Number).filter((n) => Number.isFinite(n) && n > 0); // 档位：一轮解释的提交预算（可用 SUBMITGATE_CAPS 覆盖，自测用）
const cid = String(getArg('chal', '')).replace(/[^\w.-]/g, '');
if (!cid) { console.log('用法: node bin\\submitgate.mjs <check|touch|justify|reset|status> --chal <cid>'); process.exit(1); }

const tierFile = path.join(DIR, cid + '.json');
const auditFile = path.join(DIR, 'audit.jsonl');
const kind = 'submit-' + cid;

function readTier() {
  try { return JSON.parse(fs.readFileSync(tierFile, 'utf8')); } catch { return { chal: cid, tier: 0, closed: false, history: [] }; }
}
function writeTier(t) {
  fs.mkdirSync(DIR, { recursive: true });
  fs.writeFileSync(tierFile, JSON.stringify(t, null, 1), 'utf8');
}
function audit(rec) {
  fs.mkdirSync(DIR, { recursive: true });
  fs.appendFileSync(auditFile, JSON.stringify({ at: new Date().toISOString(), chal: cid, ...rec }) + '\n', 'utf8');
}
function capOf(t) { return CAPS[Math.min(t.tier, CAPS.length - 1)]; }
function gateFor(t) {
  return makeGate({ kind, minIntervalMs: Number(process.env.RATEGATE_MIN_INTERVAL_MS || 800), maxPerRun: capOf(t), label: 'submit-' + cid });
}
function stateOf() {
  try { const s = readGateState({ kind }); return (s && s.kinds && s.kinds[kind]) || null; } catch { return null; }
}

if (cmd === 'status') {
  const t = readTier();
  const st = stateOf();
  const used = st ? st.count : 0;
  console.log('[submitgate] chal=' + cid + '  档位=' + t.tier + '  上限=' + capOf(t) + '  已交=' + used + (t.closed ? '  【已封题】' : ''));
  if (st && st.tripped) console.log('  ⚠ 熔断: ' + st.tripped.reason);
  if (t.history && t.history.length) { console.log('  历史:'); for (const h of t.history.slice(-3)) console.log('   - ' + h.at + '  ' + h.action + '  ' + (h.reason || '')); }
  process.exit(0);
}

if (cmd === 'check') {
  const t = readTier();
  if (t.closed) { console.log('[submitgate] 该题已封题，不再提交'); process.exit(0); }
  const gate = gateFor(t);
  try {
    gate.waitSync();
    console.log('[submitgate] 可提交（档位 ' + t.tier + '，上限 ' + capOf(t) + '，已交 ' + ((stateOf() || {}).count || 0) + '）');
    process.exit(0);
  } catch (e) {
    if (e instanceof RateGateTrippedError) {
      console.log('[submitgate] 熔断：' + JSON.stringify(e.detail || {}).slice(0, 300));
      console.log('  → 立刻停。看 429/5xx/限流字样，隔 10 分钟再评估，别硬顶。');
      process.exit(2);
    }
    if (e instanceof RateGateLimitError) {
      console.log('[submitgate] 已到本轮上限（档位 ' + t.tier + ' = ' + capOf(t) + ' 次）');
      console.log('  停一下，回答一句：候选空间是「我对题面的解释的变体」还是「真正的自由度」？');
      console.log('  · 只是我的解释在变 → 停手去要定义（问出题人/公告/已解出者），不要继续枚举；');
      console.log('  · 确实是新的自由度（新 oracle/新接口/新编码层）→ justify 升档：');
      console.log('      node bin\\submitgate.mjs justify --chal ' + cid + ' --reason "<新假设一句话>"');
      process.exit(3);
    }
    console.log('[submitgate] 未预期错误: ' + (e && e.message));
    process.exit(1);
  }
}

if (cmd === 'touch') {
  const t = readTier();
  const status = Number(getArg('status', '200'));
  const bodyFile = getArg('body-file', '');
  const body = bodyFile && fs.existsSync(bodyFile) ? fs.readFileSync(bodyFile, 'utf8') : '';
  const gate = gateFor(t);
  try {
    const snap = gate.note(status, body);
    if (has('accepted')) {
      t.closed = true; t.history.push({ at: new Date().toISOString(), action: 'accepted' }); writeTier(t);
      audit({ action: 'accepted', count: snap.count });
      console.log('[submitgate] 已封题（' + cid + '），后续不再提交');
    } else {
      audit({ action: 'touch', status, count: snap.count });
      console.log('[submitgate] 已记一次：' + snap.count + '/' + capOf(t));
    }
    process.exit(0);
  } catch (e) {
    audit({ action: 'touch-blocked', status, err: String(e && e.name) });
    console.log('[submitgate] 这一次被拦：' + (e && (e.name + ': ' + (e.detail ? JSON.stringify(e.detail).slice(0, 200) : e.message))));
    console.log('  → 不要 catch 后继续发。走 justify 或停手。');
    process.exit(e instanceof RateGateLimitError ? 3 : 2);
  }
}

if (cmd === 'justify') {
  const reason = getArg('reason', '').trim();
  if (!reason) { console.log('必须给 --reason "<新假设/新解释>"（这是升档的唯一凭据）'); process.exit(1); }
  const t = readTier();
  if (t.tier >= CAPS.length - 1) {
    console.log('[submitgate] 已在最高档 ' + CAPS[CAPS.length - 1] + ' 次；再继续只能 reset（整条路线重来）');
    process.exit(3);
  }
  t.tier += 1;
  t.history.push({ at: new Date().toISOString(), action: 'justify', tier: t.tier, reason });
  writeTier(t);
  resetGate({ kind });
  audit({ action: 'justify', tier: t.tier, cap: capOf(t), reason });
  console.log('[submitgate] 升档 → ' + t.tier + '（上限 ' + capOf(t) + '），本轮计数已清零');
  console.log('  理由已入审计：' + reason);
  process.exit(0);
}

if (cmd === 'reset') {
  const reason = getArg('reason', '').trim();
  if (!reason) { console.log('必须给 --reason "<为什么整条路线重来>"'); process.exit(1); }
  const t = readTier();
  t.tier = 0; t.closed = false;
  t.history.push({ at: new Date().toISOString(), action: 'reset', reason });
  writeTier(t);
  resetGate({ kind });
  audit({ action: 'reset', reason });
  console.log('[submitgate] 已重置：档位 0（上限 ' + CAPS[0] + '），理由入审计');
  process.exit(0);
}

console.log('未知子命令: ' + cmd + '（check|touch|justify|reset|status）');
process.exit(1);
