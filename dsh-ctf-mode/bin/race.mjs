#!/usr/bin/env node
// race.mjs —— 工业互联网大赛开赛一键工具
//   node bin\race.mjs doctor        环境自检（token / 平台 / 题数 / 目录 / 工具）
//   node bin\race.mjs pull          拉题单 → 对比已解 → 下载"每题只下一次"附件 → 生成每题 brief
//   node bin\race.mjs status        题目数 / 已解 / 待交 / 距截止
//   node bin\race.mjs submit-api    提示怎么抓提交接口（配合 bin\netlog.js）
import fs from 'node:fs';
import path from 'node:path';
import https from 'node:https';
import { fileURLToPath } from 'node:url';

// ROOT = 当前工作区（产物落 exp/，跟 bb.mjs / ctf-run.mjs 同一口径）；模式目录只放工具
const ROOT = path.resolve(process.env.CTF_ROOT || process.cwd());
// 可复用工具住在「模式目录的 bin」里（随模式保留），不在会被清空的工作区 scripts/ 下
const BIN = path.dirname(fileURLToPath(import.meta.url));
const BASE = 'https://60.205.235.22:50000';
const TOKEN_FILE = path.join(ROOT, 'exp', '_browser', '.token');
const FLAGS = path.join(ROOT, 'exp', '_browser', 'flags');
const WPS = path.join(ROOT, 'exp', '_browser', 'wps');
const QDIR = path.join(ROOT, 'exp', '工业互联网');
const QJSON = path.join(ROOT, 'exp', '_browser', 'hands_on_latest.json');

function token() {
  try { return fs.readFileSync(TOKEN_FILE, 'utf8').trim(); } catch { return ''; }
}

function httpReq(url, opts = {}) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const req = https.request({
      hostname: u.hostname, port: u.port || 443, path: u.pathname + u.search,
      method: opts.method || 'GET',
      headers: { Authorization: 'Bearer ' + (opts.token ?? token()), ...(opts.headers || {}) },
      rejectUnauthorized: false, timeout: 25000,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on('error', (e) => resolve({ status: 0, headers: {}, body: Buffer.from(String(e.message)) }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, headers: {}, body: Buffer.from('timeout') }); });
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

async function getQuestions() {
  const r = await httpReq(BASE + '/v1/competition/get_questions?purpose=hands_on');
  if (r.status !== 200) return { status: r.status, questions: [], raw: r.body.toString('utf8').slice(0, 200) };
  let j;
  try { j = JSON.parse(r.body.toString('utf8')); } catch { return { status: -1, questions: [], raw: 'parse error' }; }
  return { status: 200, questions: j.questions || [], settings: j.contest_settings, contest: j.contest_status };
}

function knownFlags() {
  if (!fs.existsSync(FLAGS)) return new Set();
  return new Set(fs.readdirSync(FLAGS).filter((f) => f.endsWith('.txt')).map((f) => f.replace('.txt', '')));
}

async function cmdDoctor() {
  const out = [];
  const tk = token();
  out.push(['token', tk ? `✓ ${tk.length} 字节` : '✗ 缺 exp/_browser/.token']);
  const r = await httpReq(BASE + '/');
  out.push(['平台首页', `${r.status} ${r.status === 200 ? '✓' : '✗'}`]);
  const q = await getQuestions();
  out.push(['题单接口', q.status === 200 ? `✓ ${q.questions.length} 题` : `✗ ${q.status} ${q.raw || ''}`]);
  out.push(['flags 目录', `${knownFlags().size} 个 flag`]);
  out.push(['wps 目录', fs.existsSync(WPS) ? `${fs.readdirSync(WPS).filter((f) => f.endsWith('.md')).length} 篇` : '✗ 缺']);
  out.push(['题目录', QDIR]);
  out.push(['网络日志工具', fs.existsSync(path.join(ROOT, 'bin', 'netlog.js')) ? '✓ bin/netlog.js' : '✗']);
  out.push(['docx 打包器', fs.existsSync(path.join(BIN, 'wp-package.py')) ? '✓ bin/wp-package.py' : `✗ 缺 ${path.join(BIN, 'wp-package.py')}`]);
  out.push(['PDF 生成器', fs.existsSync(path.join(BIN, 'wp-pdf.py')) ? '✓ bin/wp-pdf.py' : `✗ 缺 ${path.join(BIN, 'wp-pdf.py')}`]);
  const w = out.reduce((m, [k]) => Math.max(m, k.length), 0);
  for (const [k, v] of out) console.log('  ' + k.padEnd(w) + ' : ' + v);
  return q.status === 200;
}

async function cmdPull() {
  const q = await getQuestions();
  if (q.status !== 200) { console.log(`[!] 题单拉取失败：${q.status} ${q.raw || ''}`); return 1; }
  fs.writeFileSync(QJSON, JSON.stringify(q, null, 1), 'utf8');
  const known = knownFlags();
  fs.mkdirSync(QDIR, { recursive: true });
  let fresh = 0, dl = 0;
  for (const item of q.questions) {
    const qid = item.question_id;
    const dir = path.join(QDIR, String(qid));
    fs.mkdirSync(dir, { recursive: true });
    const solved = known.has(String(qid));
    // brief
    const brief = [
      `# ${qid} ${item.question_name}`, '',
      `- 类型：${item.question_type} · 难度：lvl${item.question_level}`,
      `- 描述：${item.question_description || '(无)'}`,
      `- 附件：${item.question_annexes_name || '(无)'}（平台路径 ${item.question_annexes_path || '-'}）`,
      `- 已解：${solved ? '是（flag 在 exp/_browser/flags/' + qid + '.txt）' : '否'}`,
      '', '## 解密/分析记录', '', '（子代理在此追加）', '',
    ].join('\n');
    const bp = path.join(dir, 'BRIEF.md');
    if (!fs.existsSync(bp)) fs.writeFileSync(bp, brief, 'utf8');
    if (solved) continue;
    fresh++;
    // 附件：每题只下一次，已存在就跳过
    if (item.question_annexes_path) {
      const name = item.question_annexes_name || `${qid}.zip`;
      const dst = path.join(dir, name);
      if (fs.existsSync(dst) && fs.statSync(dst).size > 0) { console.log(`  [=] ${qid} 附件已在：${name}`); continue; }
      const r = await httpReq(BASE + item.question_annexes_path);
      let buf = r.body, hops = 0;
      while ((r.status === 302 || r.status === 301) && r.headers.location && hops++ < 3) {
        const r2 = await httpReq(r.headers.location);
        if (r2.status === 200) { buf = r2.body; break; }
        break;
      }
      if (buf.length > 0) {
        fs.writeFileSync(dst, buf);
        dl++;
        console.log(`  [↓] ${qid} ${name} ${(buf.length / 1024).toFixed(1)} KB`);
      } else {
        console.log(`  [!] ${qid} 附件下载为空（路径 ${item.question_annexes_path}）`);
      }
    }
  }
  console.log(`\n[✓] 新题 ${fresh} 道（未解）｜本次下载 ${dl} 个附件（每题只下次）｜题单存 ${QJSON}`);
  if (fresh > 0) console.log('    下一步：按 exp\\工业互联网\\<qid>\\BRIEF.md 派子代理（一题一个，≤8 并发）');
  return 0;
}

async function cmdStatus() {
  const q = await getQuestions();
  if (q.status !== 200) { console.log(`[!] 平台不可达：${q.status}`); return 1; }
  const known = knownFlags();
  const solvedIds = q.questions.filter((x) => known.has(String(x.question_id))).map((x) => x.question_id);
  const pending = q.questions.filter((x) => !known.has(String(x.question_id))).map((x) => x.question_id);
  const c = q.contest || {};
  console.log(`  题数 ${q.questions.length}｜已解 ${solvedIds.length}｜未解 ${pending.length}`);
  if (pending.length) console.log(`  未解：${pending.join(' ')}`);
  console.log(`  状态 ${c.hands_on_status || '?'}｜剩余 ${Math.floor((c.hands_on_time_remaining || 0) / 60)} 分钟｜交卷 ${c.hands_on_is_submitted}`);
  if (c.hands_on_time_remaining) {
    const left = c.hands_on_time_remaining;
    if (left < 900) console.log(`  ⚠ 距结束 ${Math.floor(left / 60)} 分钟 —— 准备 16:10 前的 WP 邮件！`);
  }
  return 0;
}

const cmd = process.argv[2] || 'doctor';
const fns = { doctor: cmdDoctor, pull: cmdPull, status: cmdStatus };
if (cmd === 'submit-api') {
  console.log(`
抓提交接口（三步）：
 1) node bin\\ctfeval.mjs eval --port 9336 --target <杨磊磊的id> --file bin\\netlog.js
 2) 在浏览器 UI 里手动提交一个 flag
 3) node bin\\ctfeval.mjs eval --port 9336 --target <杨磊磊的id> --file bin\\netlog_dump.js
    把输出里的 interesting 段贴回来（含 method / url / req / resp），我据此写批量提交。
`);
  process.exit(0);
}
if (!fns[cmd]) { console.log('用法: node bin\\race.mjs doctor|pull|status|submit-api'); process.exit(1); }
fns[cmd]().then((ok) => process.exit(ok === false ? 1 : 0)).catch((e) => { console.error(e); process.exit(1); });
