#!/usr/bin/env node
// ctfgrep.mjs —— 附件秒扫：开跑前先把「像 flag 的串」捞出来
//
// 由来（借 NUSGreyhats/ctf-agent-workstation 的 ctfgrep 预检）：很多题的 flag 就躺在附件里
// （注释、尾附数据、base64 段、二进制字符串表），先把候选摊在桌上，比让子代理从类型分析开始更快。
// 这一步**只报候选，不判定**：报出来的东西必须过 flagcheck_runner 才算数。
//
// 用法：
//   node bin\ctfgrep.mjs <文件或目录> [--max 50] [--json] [--no-b64] [--min 6]
//     --max     每个文件最多报多少条（默认 20）
//     --json    机器可读
//     --no-b64  不试 base64 解一层
//     --min     通用 `xxx{...}` 花括号串的最小长度（默认 6；flag{...} 走前缀规则不受限）
//
// 输出：候选串 + 文件 + 字节偏移 + 上下文 + 层级（raw / base64）
// 退出码：0 跑完（无论有没有命中）；2 参数问题
import fs from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
if (!argv.length || argv[0] === '-h' || argv[0] === '--help') {
  console.log(`用法: node bin\\ctfgrep.mjs <文件或目录> [--max N] [--json] [--no-b64] [--min N]

  扫什么：flag{...} / 各赛事前缀{...} / 通用 xxx{...} / base64 里藏的同款
  不做什么：不判定真假、不解压压缩包（压缩包先解出来再扫）
  下一步：候选一律过 flagcheck_runner.py 再报`);
  process.exit(argv.length ? 0 : 2);
}
const opt = (n, d) => { const i = argv.indexOf('--' + n); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : d; };
const MAX = Number(opt('max', 20)) || 20;
const MIN_BRACE = Number(opt('min', 6)) || 6;
const JSON_OUT = argv.includes('--json');
const TRY_B64 = !argv.includes('--no-b64');
const target = argv[0];

// 常见赛事前缀（不区分大小写）；flag{...} 单列
const PREFIX_RE = /\b(?:flag|ctf|htb|thm|picoctf|nssctf|susctf|dasctf|suctf|ctfshow|buuctf|n1ctf|r3ctf|d3ctf|lilac|sekai|vsctf|idek|grey|uiuctf|corctf|angstromctf|tjctf|nahamcon)\{[^{}\r\n]{1,160}\}/gi;
const BRACE_RE = new RegExp('\\b[A-Za-z0-9_]{2,24}\\{[A-Za-z0-9_!@#$%^&*()\\-+=:;,.?/|~`]{' + MIN_BRACE + ',160}\\}', 'g');
const B64_RE = /[A-Za-z0-9+/]{20,}={0,2}/g;

const files = [];
function walk(p) {
  const st = fs.statSync(p);
  if (st.isDirectory()) {
    for (const e of fs.readdirSync(p, { withFileTypes: true })) {
      if (e.name === '.git' || e.name === 'node_modules') continue;
      walk(path.join(p, e.name));
    }
  } else if (st.isFile()) files.push(p);
}
try { walk(target); } catch (e) { console.error('[!] 读不了 ' + target + '：' + e.message); process.exit(2); }

const hits = [];
const seen = new Set();

function context(buf, start, end) {
  const a = Math.max(0, start - 40), b = Math.min(buf.length, end + 40);
  return buf.slice(a, b).toString('utf8').replace(/[\u0000-\u001f]+/g, ' ').replace(/\s+/g, ' ').trim();
}

function scan(text, buf, file, layer) {
  let n = 0;
  const push = (m) => {
    if (n >= MAX) return;
    const cand = m[0];
    if (seen.has(file + '\u0000' + cand)) return;
    seen.add(file + '\u0000' + cand);
    n += 1;
    // 偏移：latin1 扫描时下标与字节一一对应；base64 层没有文件偏移，记 -1
    const off = layer === 'raw' ? m.index : -1;
    hits.push({ file, layer, offset: off, candidate: cand, context: layer === 'raw' ? context(buf, m.index, m.index + cand.length) : '(base64 解出)' });
  };
  for (const m of text.matchAll(PREFIX_RE)) push(m);
  for (const m of text.matchAll(BRACE_RE)) push(m);
}

for (const file of files) {
  let buf;
  try { buf = fs.readFileSync(file); } catch { continue; }
  if (buf.length > 200 * 1024 * 1024) continue; // 超大文件跳过（自己先切）
  // latin1：字节 == 字符，偏移可直接当字节偏移
  const text = buf.toString('latin1');
  scan(text, buf, file, 'raw');
  if (TRY_B64) {
    for (const m of text.matchAll(B64_RE)) {
      let dec;
      try { dec = Buffer.from(m[0], 'base64').toString('utf8'); } catch { continue; }
      if (!dec || !/[\x20-\x7e]{8,}/.test(dec)) continue;
      scan(dec, buf, file, 'base64');
    }
  }
}

const out = { scanned: files.length, hits: hits.length, results: hits };
if (JSON_OUT) {
  console.log(JSON.stringify(out, null, 1));
} else {
  console.log(`扫了 ${out.scanned} 个文件，候选 ${out.hits} 条${out.hits ? '' : '（一条都没有 → 说明 flag 不在明文附件里，去别处找）'}`);
  for (const h of hits) {
    const where = h.offset >= 0 ? `@${h.offset}` : '(b64)';
    console.log(`\n[${h.layer}] ${h.file} ${where}\n  ${h.candidate}`);
    console.log(`  上下文: ${h.context.slice(0, 160)}`);
  }
  if (out.hits) console.log('\n下一步：node bin\\ctf-run.mjs bin\\flagcheck_runner.py "<候选>" --blob <证据文件>');
}
process.exit(0);
