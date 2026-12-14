#!/usr/bin/env node
/**
 * ctf-run —— CTF 脚本统一入口（2026-10-16 复盘后建）；Node 版，避开 Windows 执行策略。
 *
 * 治的就是那场反复烧时间的四件事：
 *   1. 内联 python 引号地狱        → 只接受脚本文件（没有 -c 这条路）
 *   2. Windows 中文乱码            → 强制 UTF-8（PYTHONIOENCODING / PYTHONUTF8）
 *   3. 代理变量污染 fetch/requests → 自动清 7 个代理变量
 *   4. 原始回显只留在终端          → 自动落日志 + 追加全局运行索引 + 打印耗时
 *
 * 附带：跑之前先做 5 秒体检（bin/pylint_ctf.py），致命错直接拒绝执行。
 *
 * 用法：
 *   node bin/ctf-run.mjs <脚本.py> [脚本参数...] [--py venv|bundle|system] [--no-lint] [--force]
 *   node bin/ctf-run.mjs solve.py --py bundle --no-lint
 *   node bin/ctf-run.mjs solve.py arg1 arg2 --py system --force
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { workspaceRoot } from './_root.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = workspaceRoot();
const PY = {
  venv: 'D:\\AI\\dsh\\ctf-venv\\Scripts\\python.exe',
  bundle: 'C:\\Users\\12464\\.dsh\\dsh-runtimes\\dsh-primary-runtime\\dependencies\\python\\python.exe',
  system: 'python',
};

// ---------- 解析参数 ----------
const raw = process.argv.slice(2);
if (!raw.length || raw[0] === '-h' || raw[0] === '--help') {
  console.log('用法: node bin/ctf-run.mjs <脚本.py> [脚本参数...] [--py venv|bundle|system] [--no-lint] [--force]');
  process.exit(0);
}
let pyKind = 'venv', noLint = false, force = false;
const pass = [];
for (let i = 0; i < raw.length; i++) {
  const a = raw[i];
  if (a === '--py') { pyKind = raw[++i] || 'venv'; continue; }
  if (a === '--no-lint') { noLint = true; continue; }
  if (a === '--force') { force = true; continue; }
  pass.push(a);
}
const scriptArg = pass.shift();
const py = PY[pyKind] || PY.venv;
if (!fs.existsSync(scriptArg) && pyKind !== 'system') {
  console.error('[!] lint ERROR, refused to run (use --force to override)');
  process.exit(1);
}
const full = path.resolve(scriptArg);

// ---------- 影子化模块告警（2026-11-13 加） ----------
// 工作区根目录放过一个 `glob.py`（playwright 脚本），结果 cwd 在 D:\ctf 时任何 `import glob` 的脚本
// 都会导入它并崩掉（实测：ModuleNotFoundError: playwright）。Python 把 cwd/脚本目录放在 sys.path 前面，
// 这类同名文件对 CTF 工作区是纯地雷，跑之前先喊一声。
const SHADOW_NAMES = new Set(['glob', 'json', 'string', 'types', 'socket', 'select', 'random', 'io', 'time',
  'platform', 'logging', 'queue', 'copy', 're', 'os', 'sys', 'email', 'http', 'html', 'xml', 'csv', 'code',
  'numbers', 'operator', 'statistics', 'typing', 'uuid', 'hashlib', 'hmac', 'base64', 'struct', 'array', 'math',
  'decimal', 'fractions', 'calendar', 'datetime', 'pathlib', 'shutil', 'subprocess', 'threading', 'signal',
  'traceback', 'warnings', 'unittest', 'pdb', 'profile', 'cProfile']);
for (const d of new Set([process.cwd(), path.dirname(full)])) {
  let ents = [];
  try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { continue; }
  for (const e of ents) {
    if (!e.isFile() || !e.name.toLowerCase().endsWith('.py')) continue;
    const stem = e.name.slice(0, -3);
    if (!SHADOW_NAMES.has(stem)) continue;
    const p = path.join(d, e.name);
    if (p === full) continue;
    console.error(`[warn] 影子化模块: ${p} 与 stdlib 的 "${stem}" 同名 —— cwd/脚本目录在 sys.path 前面，`
      + `任何 import ${stem} 都会导到它。建议改名（如 ${stem}_xxx.py）或挪出工作区根。`);
  }
}

// ---------- 环境 ----------
const LIBS = [path.join(ROOT, 'exp', '_lib'), path.join(ROOT, 'exp'), ROOT, path.join(ROOT, 'lib'),
              path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'lib')].join(path.delimiter);
const env = {
  ...process.env,
  PYTHONIOENCODING: 'utf-8',
  PYTHONUTF8: '1',
  PYTHONPATH: LIBS + path.delimiter + (process.env.PYTHONPATH || ''),
};
for (const k of ['HTTPS_PROXY', 'HTTP_PROXY', 'https_proxy', 'http_proxy',
                 'NODE_USE_ENV_PROXY', 'NO_PROXY', 'no_proxy']) delete env[k];

// ---------- 体检 ----------
if (!noLint) {
  // lint 脚本跟本文件同目录 —— 不能用 ROOT（那是工作区，换 cwd 就找不到，2026-11-13 实测踩到）
const lint = spawnSync(py, [path.join(HERE, 'pylint_ctf.py'), full], { encoding: 'utf8', env });
  const out = (lint.stdout || '') + (lint.stderr || '');
  process.stdout.write(out);
  if (lint.status !== 0 && !force) {
    console.error('[!] lint ERROR, refused to run (use --force to override)');
    process.exit(1);
  }
}

// ---------- 日志路径 ----------
const dir = path.join(path.dirname(full), 'raw_runs');
fs.mkdirSync(dir, { recursive: true });
const d = new Date();
const p2 = (n) => String(n).padStart(2, '0');
const stamp = String(d.getFullYear()) + p2(d.getMonth() + 1) + p2(d.getDate()) +
  '_' + p2(d.getHours()) + p2(d.getMinutes()) + p2(d.getSeconds());
const log = path.join(dir, `${stamp}_${path.basename(full, '.py')}.log`);
const idx = path.join(ROOT, 'exp', '_runs_index.tsv');

console.log(`[run] ${full}  (${pyKind}: ${py})`);
const t0 = Date.now();

// ---------- 执行（stdout/stderr 落日志 + 同时回显） ----------
let stdout = '', stderr = '', status = 0, usedFallback = false;
const r1 = spawnSync(py, [full, ...pass], { encoding: 'buffer', env, maxBuffer: 256 * 1024 * 1024 });
if (r1.error && /EPERM|EINVAL/.test(String(r1.error.code || r1.error.message))) {
  // 受限沙箱下管道不可用 → 退回「输出直接写文件再读」。
  // 注意：**不许用 `> file 2>&1`**（PS 5.1 写 UTF-16LE，会让证据乱码 —— 见 ctf-kit 编码纪律）。
  // 这里用 Node 自己开 fd，stdio 直连文件：不经过 shell、无管道、编码由写入方自己保证 UTF-8。
  usedFallback = true;
  const fd = fs.openSync(log, 'w');
  const r2 = spawnSync(py, [full, ...pass], { env, stdio: ['ignore', fd, fd] });
  try { fs.closeSync(fd); } catch { /* ignore */ }
  const raw = fs.existsSync(log) ? fs.readFileSync(log, 'utf8') : '';
  // 子进程 stdout/stderr 混在同一份文件里；若原样回显，stderr 会走 Node 的 stderr 通道被重复打印一次。
  // 这里把文件内容作为统一输出回显（按子进程退出码判定成败），日志保留完整原文。
  stdout = raw;
  status = r2.status ?? 1;
} else {
  stdout = (r1.stdout || Buffer.alloc(0)).toString('utf8');
  stderr = (r1.stderr || Buffer.alloc(0)).toString('utf8');
  status = r1.status ?? 1;
}
process.stdout.write(stdout);
if (stderr) process.stderr.write(stderr);
if (!usedFallback) fs.writeFileSync(log, stdout + (stderr ? '\n--- stderr ---\n' + stderr : ''), 'utf8');

const secs = ((Date.now() - t0) / 1000).toFixed(1);
// 证据账本：命令 + 输出哈希 + 尾部，flag gate 可回查
try {
  const evDir = path.join(ROOT, 'exp', '_team');
  fs.mkdirSync(evDir, { recursive: true });
  const payload = stdout + (stderr ? '\n--- stderr ---\n' + stderr : '');
  const rec = {
    at: new Date().toISOString(), script: full, args: pass, cwd: process.cwd(),
    exit: status, seconds: Number(secs), sha256: crypto.createHash('sha256').update(payload).digest('hex'),
    tail: payload.slice(-600), log,
  };
  fs.appendFileSync(path.join(evDir, 'evidence.jsonl'), JSON.stringify(rec) + '\n', 'utf8');
} catch (e) {
  console.error('[warn] evidence 没写（不影响本次结果）: ' + (e.code || e.message));
}
// 索引是「记账」，绝不能因为它把已经跑完的一趟活记成失败（2026-10-18：全新目录下 exp\ 不存在，
// 脚本已执行完、日志已落盘，却在这里 ENOENT 崩掉、退出码变 1 ⇒ 会诱使重跑，撞下载限流）。
try {
  fs.mkdirSync(path.dirname(idx), { recursive: true });
  if (!fs.existsSync(idx)) fs.writeFileSync(idx, 'time\tscript\texit\tseconds\tlog\n', 'utf8');
  fs.appendFileSync(idx, `${stamp}\t${full}\texit=${status}\t${secs}s\t${log}\n`, 'utf8');
} catch (e) {
  console.error(`[warn] 运行索引没写成（不影响本次结果）: ${e.code || e.message}  ${idx}`);
}
console.log(`[done] exit=${status}  用时 ${secs}s  日志 ${log}`);

// ---------- 机读心跳（2026-11-13 加） ----------
// 由来：实测 25 分钟的一趟活，STATE.jsonl 只有收口前补的 1 条（规则要求每 5 分钟一条）。
// lookout / supervisor（含「打转」判据）全靠这个文件吃饭，靠自觉写就是 1/5 条 ⇒ 监控等于看空文件。
// 这里每跑完一个脚本就自动补一条：脚本路径里的 exp\<qid>\ 决定归到哪一题；判断不出来就跳过。
try {
  // 从**脚本路径本身**反推工作区与题号：…\<ws>\exp\<qid>\… —— 不依赖 cwd，
  // 因为经常从模式目录调用、脚本却在另一个工作区里（实测第一次就是这么漏掉的）。
  const m = /^(.*)[\\/]exp[\\/]([^\\/]+)[\\/]/.exec(full);
  const wsRoot = m ? m[1] : ROOT;
  const qid = m && !m[2].startsWith('_') ? m[2] : null;
  if (qid) {
    const stateDir = path.join(wsRoot, 'exp', qid);
    fs.mkdirSync(stateDir, { recursive: true });
    // msg 里带脚本短哈希：改过脚本再跑算「不同的尝试」，原样重跑才会被判成重复
    let sha = '';
    try { sha = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex').slice(0, 8); } catch { /* ignore */ }
    const beat = {
      ts: new Date().toISOString(), actor: 'sub', event: 'progress', step: 0,
      msg: `run ${path.basename(full)}#${sha} exit=${status} ${secs}s`,
      script: full, exit: status, seconds: Number(secs), log,
    };
    fs.appendFileSync(path.join(stateDir, 'STATE.jsonl'), JSON.stringify(beat) + '\n', 'utf8');
  }
} catch (e) {
  console.error(`[warn] 心跳没写成（不影响本次结果）: ${e.code || e.message}`);
}

process.exit(status);


