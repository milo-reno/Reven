#!/usr/bin/env node
// preflight.mjs —— 开赛前 10 分钟体检：环境 / 浏览器 / WSL / 字典 / 平台登录
//
// 用法：
//   node bin\preflight.mjs [--url <平台URL>] [--json] [--skip-browser] [--skip-wsl]
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(process.env.CTF_ROOT || process.cwd());
const HERE = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const argv = process.argv.slice(2);
const arg = (k, d) => { const i = argv.indexOf('--' + k); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : d; };
const has = (k) => argv.includes('--' + k);
const rows = [];
function add(level, name, detail) { rows.push({ level, name, detail }); }
function exists(p) { try { return fs.existsSync(p); } catch { return false; } }

if (has('help') || argv.includes('-h')) {
  console.log('用法: node bin\\preflight.mjs [--url <平台URL>] [--json] [--skip-browser] [--skip-wsl] [--smoke]');
  console.log('  --smoke: 真跑一遍关键命令（node/python/7z/gdb/pwntools/qemu）并记录耗时');
  process.exit(0);
}

// 1) node
add('ok', 'node', process.version);

// 2) 模式目录
const bin = path.join(HERE, 'bin');
const need = ['selftest.mjs', 'ctf-run.mjs', 'seat.mjs', 'lookout.mjs', 'case.mjs', 'dict.mjs', 'decode.mjs', 'wsl.mjs'];
const missing = need.filter((f) => !exists(path.join(bin, f)));
add(missing.length ? 'fail' : 'ok', 'mode-bin', missing.length ? ('缺: ' + missing.join(',')) : (need.length + ' 个核心脚本'));

// 3) workspace
try { fs.mkdirSync(path.join(ROOT, 'exp'), { recursive: true }); fs.accessSync(path.join(ROOT, 'exp'), fs.constants.W_OK); add('ok', 'workspace', ROOT); }
catch (e) { add('fail', 'workspace', ROOT + ' 不可写: ' + e.message); }

// 4) python venv
const venv = 'D:\\AI\\dsh\\ctf-venv\\Scripts\\python.exe';
add(exists(venv) ? 'ok' : 'fail', 'python-venv', venv);

// 5) dict
try {
  const m = JSON.parse(fs.readFileSync(path.join(HERE, 'dicts', 'manifest.json'), 'utf8'));
  add('ok', 'dict', m.files.length + ' files / ' + (m.totalBytes / 1048576).toFixed(1) + ' MB');
} catch { add('fail', 'dict', 'dicts/manifest.json 读不到'); }

// 6) Chrome CDP
async function checkBrowser() {
  if (has('skip-browser')) { add('skip', 'chrome-cdp', '--skip-browser'); return; }
  try {
    const r = await fetch('http://127.0.0.1:9222/json/version', { signal: AbortSignal.timeout(2000) });
    const j = await r.json();
    add('ok', 'chrome-cdp', '9222 ' + String(j.Browser || '').slice(0, 40));
  } catch (e) {
    add('fail', 'chrome-cdp', '9222 连不上 —— 先起 Chrome（cdpctl/ctf.mjs 会自动拉）');
  }
}

// 7) WSL pwn
function checkWsl() {
  if (has('skip-wsl')) { add('skip', 'wsl-pwn', '--skip-wsl'); return; }
  const r = spawnSync('wsl.exe', ['-e', 'bash', '-lc', 'command -v gdb; command -v ROPgadget; command -v checksec; python3 -c "import pwn" 2>/dev/null && echo pwn-ok'], { encoding: 'utf8', timeout: 20000 });
  const out = ((r.stdout || '') + (r.stderr || '')).trim();
  if (r.status === 0 && /gdb/.test(out) && /pwn-ok/.test(out)) add('ok', 'wsl-pwn', out.split(/\r?\n/).filter(Boolean).slice(0, 4).join(' | '));
  else add('fail', 'wsl-pwn', '缺 gdb/ROPgadget/pwntools: ' + out.slice(0, 200));
}

// 8) platform
function checkPlatform(url) {
  if (!url) { add('skip', 'platform', '未给 --url'); return; }
  const ctf = 'D:\\AI\\dsh\\ctf.mjs';
  if (!exists(ctf)) { add('fail', 'platform', '缺 ' + ctf); return; }
  const r = spawnSync('node', [ctf, 'probe', url], { encoding: 'utf8', timeout: 120000, maxBuffer: 16 * 1024 * 1024 });
  const out = (r.stdout || '').trim();
  if (!out) { add('fail', 'platform', 'probe 无输出: ' + (r.stderr || '').slice(0, 200)); return; }
  let j = null; try { j = JSON.parse(out); } catch { add('fail', 'platform', 'probe 输出非 JSON: ' + out.slice(0, 160)); return; }
  const title = String(j.page && j.page.title || '');
  if (/登录|login|sign in/i.test(title)) { add('fail', 'platform', '未登录: ' + title); return; }
  const links = (j.page && j.page.links || []).length;
  const flag = (j.suggestedAdapter && j.suggestedAdapter.flag || []).length;
  const submit = (j.suggestedAdapter && j.suggestedAdapter.submit || []).length;
  add(links > 0 ? 'ok' : 'warn', 'platform', title + '  links=' + links + '  flag=' + flag + '  submit=' + submit);
}

// 9) 冒烟：真跑一遍关键命令（--smoke 才开，默认跳过）
function probeCmd(name, bin, args, timeout = 8000) {
  const t0 = Date.now();
  const r = spawnSync(bin, args, { encoding: 'utf8', timeout, windowsHide: true });
  const ms = Date.now() - t0;
  if (r.error) { add('fail', 'smoke-' + name, r.error.message.slice(0, 60) + ' (' + ms + 'ms)'); return; }
  const out = ((r.stdout || '') + (r.stderr || '')).trim().split(/\r?\n/)[0] || '';
  add(r.status === 0 ? 'ok' : 'warn', 'smoke-' + name, (out || ('exit ' + r.status)).slice(0, 56) + ' (' + ms + 'ms)');
}
function probeWsl(name, sh, timeout = 25000) {
  const t0 = Date.now();
  const r = spawnSync('wsl.exe', ['-e', 'bash', '-lc', sh], { encoding: 'utf8', timeout, windowsHide: true });
  const ms = Date.now() - t0;
  if (r.error) { add('fail', 'smoke-' + name, r.error.message.slice(0, 60) + ' (' + ms + 'ms)'); return; }
  const out = ((r.stdout || '') + (r.stderr || '')).trim().split(/\r?\n/)[0] || '';
  add(r.status === 0 ? 'ok' : 'warn', 'smoke-' + name, (out || ('exit ' + r.status)).slice(0, 56) + ' (' + ms + 'ms)');
}
function smoke() {
  probeCmd('node', process.execPath, ['-e', 'process.stdout.write(process.version)']);
  probeCmd('python-venv', venv, ['-c', 'import pwn, numpy; print("pwn+numpy ok")'], 20000);
  const sevenZip = ['C:\\Program Files\\7-Zip\\7z.exe', 'C:\\Program Files (x86)\\7-Zip\\7z.exe'].find(exists);
  if (sevenZip) probeCmd('7z', sevenZip, ['i']);
  else probeWsl('7z', '7z i 2>/dev/null | head -1; command -v 7z >/dev/null && echo ok');
  probeWsl('wsl-bash', 'echo ok && gdb --version | head -1');
  probeWsl('wsl-pwntools', 'python3 -c "import pwn; print(1)"');
  probeWsl('wsl-qemu', 'command -v qemu-system-x86_64 && qemu-system-x86_64 --version | head -1', 15000);
}

(async () => {
  await checkBrowser();
  checkWsl();
  if (has('smoke')) smoke();
  checkPlatform(String(arg('url', '')));
  const fails = rows.filter((r) => r.level === 'fail').length;
  const warns = rows.filter((r) => r.level === 'warn').length;
  if (has('json')) {
    console.log(JSON.stringify({ at: new Date().toISOString(), ok: fails === 0, fails, warns, rows }, null, 1));
  } else {
    for (const r of rows) console.log('[' + r.level.toUpperCase() + '] ' + r.name.padEnd(12) + ' ' + r.detail);
    console.log('\n' + (fails ? 'FAIL ' + fails : 'PASS') + '  warn=' + warns + '  total=' + rows.length);
  }
  process.exit(fails ? 1 : 0);
})();
