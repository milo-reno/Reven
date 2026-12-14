#!/usr/bin/env node
// seat.mjs —— 开赛选靶：简单优先 + 一血窗口（零依赖）
//
// 用法：
//   node bin\seat.mjs [--from <json|dir>] [--top 3] [--skip 123,456] [--json] [--write] [--include-solved]
//   --skip 或 exp\_team\teammates.json 标记队友在解的题，跳过不抢槽位
//   默认读 exp\_browser\hands_on_latest.json；读不到就扫 exp\ 下各题的 BRIEF.md
//
// 输入兼容：race.mjs 题单 {questions:[...]} / CTFd 题单（数组或 {challenges|data:[...]}）
//           / 目录（每题 BRIEF.md：题号、类型、难度、描述、附件、已解）
// 排序：分值 × 一血权重 ÷ 预计耗时；A=脚速（≤8 分钟），B=血线（0 解中等题）
import fs from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
function arg(name, def) {
  const i = argv.indexOf('--' + name);
  if (i < 0) return def;
  const v = argv[i + 1];
  return v && !v.startsWith('--') ? v : true;
}
const has = (name) => argv.includes('--' + name);
const ROOT = path.resolve(process.env.CTF_ROOT || process.cwd());
const topArg = arg('top', '3');
const TOP = Math.max(1, Number(topArg === true ? 3 : topArg) || 3);
const skipArg = arg('skip', '');
const SKIP = new Set(String(skipArg === true ? '' : skipArg).split(',').map((s) => s.trim()).filter(Boolean));
function teammateRules() {
  try {
    const j = JSON.parse(fs.readFileSync(path.join(ROOT, 'exp', '_team', 'teammates.json'), 'utf8'));
    return { qids: new Set((j.qids || []).map(String)), re: j.match ? new RegExp(String(j.match), 'i') : null };
  } catch { return { qids: new Set(), re: null }; }
}

const BASE = { web: 10, pwn: 18, crypto: 14, reverse: 15, forensics: 10, misc: 6, osint: 10, ai: 20, blockchain: 20, unknown: 14 };
const LEVEL = { 1: 0.55, 2: 1.0, 3: 1.6, 4: 2.4, 5: 3.6 };
const POINTS = { web: 300, pwn: 500, crypto: 400, reverse: 400, forensics: 300, misc: 200, osint: 200, ai: 500, blockchain: 500, unknown: 300 };
const RECIPE = [
  [/\brsa\b|\becc\b|\blattice\b|格密码|\bprng\b|随机数|一次性密码本|\baes\b|\bcbc\b|\becb\b|\botp\b|\bhash\b|\bmd5\b|\bsha\d?\b/i, 'crypto:已知套路'],
  [/栈|rop|堆|\bheap\b|format string|格式化字符串|shellcode|canary|\buaf\b|\btcache\b/i, 'pwn:模板'],
  [/\bsql\b|\bssti\b|\bssrf\b|\bxss\b|\bjwt\b|\bsso\b|\bphp\b|\bflask\b|\bnode\b|upload|反序列化|伪协议|protocol|caidao|蚁剑|文件包含|命令执行|代码执行|\bping\b/i, 'web:常见洞'],
  [/\bpcap\b|流量|内存镜像|\bdisk\b|取证|volatility|wireshark|webshell/i, 'forensics:工具链'],
  [/\bqr\b|二维码|morse|摩斯|base64|图片|\bpng\b|\bjpg\b|音频|\bwav\b|隐写|stego|\bzip\b|压缩包/i, 'misc:秒杀'],
  [/\bvm\b|\bwasm\b|\bapk\b|\belf\b|\bexe\b|反编译|\bida\b|ghidra|花指令/i, 'reverse:IDA'],
];

const CAT_HINTS = [
  ['forensics', /流量|webshell|取证|内存镜像|\bpcap\b|wireshark|日志分析|磁盘/i],
  ['web', /\bweb\b|upload|\bsql\b|\brce\b|\bping\b|\bphp\b|include|\bssrf\b|\bxss\b|\bjwt\b|caidao|蚁剑|伪协议|protocol|反序列化|文件包含|命令执行|代码执行|\bcookie\b|\bhttp\b/i],
  ['reverse', /\bre\b|reverse|逆向|crackme|\bapk\b|\belf\b|\bexe\b|\bwasm\b/i],
  ['pwn', /\bpwn\b|栈|堆|\brop\b|shellcode|溢出|\buaf\b/i],
  ['crypto', /crypto|密码|\brsa\b|\baes\b|\bdes\b|\bmd5\b|\bsha\b|base64|\bhex\b|摩斯|morse|维吉尼亚|凯撒|\becc\b/i],
  ['misc', /misc|签到|stego|隐写|图片|音频|二维码|游戏|导弹|杂项/i],
];
function inferCat(name, desc) {
  const s = String(name || '') + ' ' + String(desc || '');
  for (const [c, re] of CAT_HINTS) if (re.test(s)) return c;
  return 'unknown';
}
function cleanName(s) {
  return String(s || '').replace(/\s*-\s*CTF\s*题目\s*-\s*NSSCTF\s*$/i, '').replace(/\s*-\s*NSSCTF\s*$/i, '').trim();
}

const numOrNull = (v) => {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(String(v).replace(/[^\d.]/g, ''));
  return Number.isFinite(n) ? n : null;
};

function catOf(v) {
  const s = String(v || '').toLowerCase();
  if (/blockchain|web3|合约|智能合约|链上/.test(s)) return 'blockchain';
  if (/pwn|binary|二进制|exploit/.test(s)) return 'pwn';
  if (/crypto|密码|cipher/.test(s)) return 'crypto';
  if (/reverse|逆向|re\b/.test(s)) return 'reverse';
  if (/forensic|取证|流量|memory|disk/.test(s)) return 'forensics';
  if (/osint|情报|geoloc/.test(s)) return 'osint';
  if (/\b(ai|ml)\b|人工智能|大模型|机器学习|模型/.test(s)) return 'ai';
  if (/misc|杂项|stego|隐写|游戏/.test(s)) return 'misc';
  if (/web|前端|php|java|node/.test(s)) return 'web';
  return 'unknown';
}

function levelOf(v) {
  if (typeof v === 'number') return Math.max(1, Math.min(5, Math.round(v)));
  const s = String(v ?? '').toLowerCase();
  const m = s.match(/lvl\s*([1-5])|level\s*([1-5])|难度\s*[:：]?\s*([1-5])/);
  if (m) return Number(m[1] || m[2] || m[3]);
  if (/简单|easy|baby|签到/.test(s)) return 1;
  if (/困难|hard|难/.test(s)) return 4;
  return 2;
}

function fromJson(raw) {
  let arr = null;
  if (Array.isArray(raw)) arr = raw;
  else if (Array.isArray(raw.questions)) arr = raw.questions;
  else if (Array.isArray(raw.challenges)) arr = raw.challenges;
  else if (Array.isArray(raw.data)) arr = raw.data;
  if (!arr) return [];
  return arr.map((q) => ({
    qid: String(q.question_id ?? q.id ?? q.challenge_id ?? q.cid ?? ''),
    name: cleanName(q.question_name ?? q.name ?? q.title ?? ''),
    category: q.question_type ?? q.category ?? q.type ?? '',
    level: q.question_level ?? q.level ?? q.difficulty ?? 2,
    desc: String(q.question_description ?? q.description ?? q.content ?? ''),
    annex: String(q.question_annexes_name ?? q.annex ?? q.attachment ?? ''),
    points: numOrNull(q.points ?? q.value ?? q.score),
    solves: numOrNull(q.solves ?? q.solve_count ?? (Array.isArray(q.solved_by) ? q.solved_by.length : null)),
    solved: !!(q.solved || q.is_solved),
    src: 'json',
  })).filter((x) => x.qid);
}

function briefOf(dir, qid) {
  const bp = path.join(dir, qid, 'BRIEF.md');
  if (!fs.existsSync(bp)) return null;
  let t = '';
  try { t = fs.readFileSync(bp, 'utf8'); } catch { return null; }
  const title = ((t.match(/^#\s+(.+)$/m) || [])[1] || '').trim();
  const idLine = (t.match(/题号[：:]\s*(\S+)/) || [])[1] || qid;
  let name = title || idLine;
  const m = title.match(/^(\S+)\s+(.+)$/);
  if (m && (m[1] === qid || m[1] === idLine)) name = m[2].trim();
  const typ = t.match(/类型[：:]\s*([^\n·]+)/);
  const lvl = t.match(/难度[：:]\s*([^\n·]+)/);
  let desc = ((t.match(/描述[：:]\s*([^\n]*)/) || [])[1] || '').trim();
  if (!desc) {
    const body = t.match(/##\s*题面\s*\n+([\s\S]*?)(?:\n##\s*(?:思路|EXP|总结|规矩)|$)/);
    if (body) desc = body[1].replace(/\s+/g, ' ').replace(/^题目描述\s*/, '').trim().slice(0, 300);
  }
  const annex = t.match(/附件[：:]\s*([^\n]*)/);
  const addr = t.match(/靶机[：:]\s*([^\n]*)/);
  return {
    qid: idLine,
    name: cleanName(name),
    category: typ ? typ[1].trim() : '',
    level: lvl ? lvl[1].trim() : 2,
    desc,
    annex: annex ? annex[1].trim() : '',
    addr: addr ? addr[1].trim() : '',
    points: null, solves: null,
    solved: /状态[：:]\s*已解/.test(t) || /已解[：:]\s*是/.test(t),
    src: 'brief',
  };
}

function fromDir(dir) {
  const out = [];
  let ents = [];
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of ents) {
    if (!e.isDirectory() || e.name.startsWith('_')) continue;
    const x = briefOf(dir, e.name);
    if (x) out.push(x);
  }
  // 兼容 exp/<赛事>/<题号>/BRIEF.md 这种多一层布局（可与直接子目录混排）
  const seen = new Set(out.map((x) => x.qid));
  for (const e of ents) {
    if (!e.isDirectory() || e.name.startsWith('_')) continue;
    const sub = path.join(dir, e.name);
    let kids = [];
    try { kids = fs.readdirSync(sub, { withFileTypes: true }); } catch { continue; }
    for (const k of kids) {
      if (!k.isDirectory()) continue;
      const x = briefOf(sub, k.name);
      if (x && !seen.has(x.qid)) { seen.add(x.qid); out.push(x); }
    }
  }
  return out;
}

function norm(x) {
  let category = catOf(x.category);
  if (category === 'unknown') category = inferCat(x.name, x.desc);
  const level = levelOf(x.level);
  const base = BASE[category] || BASE.unknown;
  const text = [x.name, x.desc, x.annex].join(' ');
  const signin = /签到|签到题|signin|sign[ -]?in|baby|easy|欢迎|welcome/i.test(text);
  const levelEff = signin ? 1 : level;
  const annexText = String(x.annex || '').trim();
  const addrText = String(x.addr || '').trim();
  const hasAnnex = !!(annexText && !/^(无|\(无)/.test(annexText));
  const hasAddr = !!(addrText && !/^(无|\(无)/.test(addrText));
  const kind = hasAnnex && hasAddr ? 'hybrid' : hasAnnex ? 'attachment' : hasAddr ? 'container' : 'unknown';
  const est = +(base * (LEVEL[levelEff] || 1)).toFixed(1);
  const points = x.points ?? POINTS[category] ?? 300;
  const solves = x.solves;
  // 榜单没给解题数时按「血未出」略加权；给了真实值就按真实值
  const sm = solves == null ? 1.25 : solves === 0 ? 1.6 : solves <= 3 ? 1.35 : solves <= 10 ? 0.95 : 0.6;
  let recipe = '', rm = 1.0;
  for (const [re, tag] of RECIPE) if (re.test(text)) { recipe = tag; rm = 1.15; break; }
  if (signin) recipe = recipe ? ('签到+' + recipe) : '签到';
  const score = +(points * sm * rm * (signin ? 1.6 : 1) * (kind === 'attachment' ? 1.08 : 1) / est).toFixed(1);
  const lane = signin ? 'A' : (est <= 8 ? 'A' : ((solves == null || solves === 0) && est <= 26 ? 'B' : 'C'));
  return { ...x, category, level: levelEff, est, points, solves, lane, score, recipe, kind };
}

function pad(s, n) {
  let w = 0;
  for (const ch of String(s)) w += /[\u4e00-\u9fff]/.test(ch) ? 2 : 1;
  return String(s) + ' '.repeat(Math.max(0, n - w));
}

function main() {
  const fromArg = arg('from', '');
  let src = String(fromArg === true ? '' : fromArg);
  if (!src) {
    const def = path.join(ROOT, 'exp', '_browser', 'hands_on_latest.json');
    src = fs.existsSync(def) ? def : path.join(ROOT, 'exp');
  }
  let raw = [];
  if (fs.existsSync(src) && fs.statSync(src).isDirectory()) raw = fromDir(src);
  else {
    let json = null;
    try { json = JSON.parse(fs.readFileSync(src, 'utf8').replace(/^\uFEFF/, '')); }
    catch { console.error('[seat] 读不到题单: ' + src); process.exit(2); }
    raw = fromJson(json);
  }
  let rows = raw.map(norm);
  if (!has('include-solved')) rows = rows.filter((r) => !r.solved);
  const mate = teammateRules();
  rows = rows.filter((r) => {
    const hit = SKIP.has(r.qid) || mate.qids.has(r.qid) || (mate.re && mate.re.test(r.name + ' ' + r.desc));
    if (hit) console.error('[seat] 跳过 ' + r.qid + '（队友在解）');
    return !hit;
  });
  if (!rows.length) { console.error('[seat] 没有可排的题（' + src + '）'); process.exit(2); }
  // 简单优先：先车道（A 脚速 → B 血线 → C），同车道附件优先、再按预计耗时
  const laneRank = { A: 0, B: 1, C: 2 };
  const kindRank = { attachment: 0, hybrid: 1, container: 2, unknown: 3 };
  rows.sort((a, b) => (laneRank[a.lane] - laneRank[b.lane]) || ((kindRank[a.kind] ?? 9) - (kindRank[b.kind] ?? 9)) || (a.est - b.est) || (b.score - a.score) || String(a.qid).localeCompare(String(b.qid)));
  const aLine = rows.filter((r) => r.lane === 'A').slice(0, 2);
  const bLine = rows.filter((r) => r.lane === 'B').slice(0, 1);
  const order = [...aLine, ...bLine, ...rows.filter((r) => !aLine.includes(r) && !bLine.includes(r))];

  if (has('json')) {
    console.log(JSON.stringify({ at: new Date().toISOString(), from: src, order: order.map((r) => r.qid), rows }, null, 1));
  } else {
    console.log('开赛选靶 · ' + new Date().toLocaleString('zh-CN', { hour12: false }) + ' · 来源 ' + src);
    console.log(pad('#', 4) + pad('qid', 8) + pad('类型', 12) + pad('难度', 6) + pad('解题', 6) + pad('预计', 8) + pad('分值', 7) + pad('车道', 6) + pad('载体', 6) + '命中');
    rows.slice(0, Math.max(TOP, 8)).forEach((r, i) => {
      console.log(pad(i + 1, 4) + pad(r.qid, 8) + pad(r.category, 12) + pad('lvl' + r.level, 6) +
        pad(r.solves == null ? '?' : r.solves, 6) + pad(r.est + 'm', 8) + pad(r.points, 7) + pad(r.lane, 6) +
        pad(r.kind === 'attachment' ? '附件' : r.kind === 'hybrid' ? '混合' : r.kind === 'container' ? '容器' : '-', 6) + r.recipe);
    });
    console.log('\n建议顺序（附件先拉满，容器按槽位上满；队友在解的用 --skip 跳过）:');
    order.slice(0, TOP).forEach((r, i) => {
      console.log('  ' + (i + 1) + ') ' + r.qid + '  ' + r.est + 'm  ' + r.lane + '  ' + (r.kind === 'attachment' ? '附件' : r.kind === 'hybrid' ? '混合' : r.kind === 'container' ? '容器' : '-') + '  ' + (r.name || ''));
      console.log('     triage: node bin\\ctf-run.mjs bin\\triage.py exp\\' + r.qid);
      console.log('     kb    : node bin\\kb.mjs search "' + (r.name || r.category || r.qid).replace(/"/g, '') + '"');
      console.log('     bb    : node bin\\bb.mjs digest --chal ' + r.qid);
    });
  }

  if (has('write')) {
    const out = path.join(ROOT, 'exp', '_team', 'seat.json');
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, JSON.stringify({ at: new Date().toISOString(), from: src, order: order.map((r) => r.qid), rows }, null, 1), 'utf8');
    console.error('[seat] 已写 ' + out);
  }
}

if (has('help') || has('--help') || argv.includes('-h')) {
  console.log('用法: node bin\\seat.mjs [--from <json|dir>] [--top 3] [--json] [--write] [--include-solved]');
  console.log('  默认读 exp\\_browser\\hands_on_latest.json；没有就扫 exp\\ 下的 BRIEF.md');
  process.exit(0);
}
main();
