#!/usr/bin/env node
/**
 * ida.mjs —— IDA Pro 统一入口（本机 IDA 8.3 Portable 封装）
 *
 * 为什么要封装：
 *   · 机器上有两份 IDA（`D:\AI\dsh\aigongju\...` 与 `D:\AI\codex\shentou2\...`），要认一份
 *   · 32/64 位要选对 idat（idat.exe / idat64.exe），选错会白跑
 *   · 批量模式必须 `-A`（无人值守）+ `-L` 日志，否则卡在对话框上
 *   · 每次跑完要把「产出在哪、反编译成功率多少」直接告诉调用方
 *   · 用独立 IDAUSR，**不污染你在 GUI 里的个人设置**
 *
 * 用法：
 *   node bin/ida.mjs decompile <二进制> [--out DIR] [--32] [--keep-db]
 *   node bin/ida.mjs run <任意 IDAPython 脚本> <二进制> [--out DIR]
 *   node bin/ida.mjs gui <二进制>                     # 打开图形界面（用你自己的配置）
 *   node bin/ida.mjs info                             # 打印识别到的安装与版本
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const STATIC_ROOTS = [
  'D:\\ctf\\reverse\\IDA-pro9.3',           // 本机实际位置（2026-11-13 确认：9.3 + HEXX64 + 许可证到 2033）
  'D:\\AI\\dsh\\aigongju\\IDA_Pro_v8.3_Portable',
  'D:\\AI\\codex\\shentou2\\aigongju\\IDA_Pro_v8.3_Portable',
];
// 换机后 IDA 常被挪到别处 ⇒ 现场再找一遍
// 2026-11-13：原来看父目录**一层**，`D:\ctf\reverse\IDA-pro9.3` 在两层下面 ⇒ 漏掉过本机已装的 IDA。
// 现在一层 + 二层都看（仍然有界：每层只比目录名和 4 个可执行名，不做全盘递归）。
const SEARCH_PARENTS = [
  'D:\\AI', 'D:\\AI\\dsh', 'D:\\tools', 'D:\\SOFTWARE', 'D:\\',
  'D:\\ctf', 'D:\\ctf\\reverse', 'D:\\reverse',
  'C:\\Program Files', 'C:\\Program Files (x86)',
];
// 9.x 只有 ida.exe/idat.exe；8.x 是 ida64.exe/idat64.exe。两种都算"装了 IDA"。
const EXE_MARKERS = ['idat64.exe', 'idat.exe', 'ida64.exe', 'ida.exe'];
function looksLikeIda(dir) {
  return EXE_MARKERS.some((n) => fs.existsSync(path.join(dir, n)));
}
function discoverIda() {
  const found = [];
  const seen = new Set();
  const add = (dir) => { if (!seen.has(dir)) { seen.add(dir); found.push(dir); } };
  for (const parent of SEARCH_PARENTS) {
    if (!fs.existsSync(parent)) continue;
    let entries = [];
    try { entries = fs.readdirSync(parent, { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      if (!e.isDirectory()) continue;
      const dir = path.join(parent, e.name);
      if (/ida|ghidra/i.test(e.name) || looksLikeIda(dir)) { add(dir); continue; }
      // 再下探一层（只对名字像容器目录的，避免扫全盘）
      if (!/reverse|tools|app|soft|aigongju|ida/i.test(e.name)) continue;
      let kids = [];
      try { kids = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
      for (const k of kids) {
        if (!k.isDirectory()) continue;
        const sub = path.join(dir, k.name);
        if (/ida|ghidra/i.test(k.name) || looksLikeIda(sub)) add(sub);
      }
    }
  }
  return found;
}
const ROOTS = [process.env.IDA_ROOT, ...STATIC_ROOTS, ...discoverIda()].filter(Boolean);
const HERE = path.dirname(path.dirname(fileURLToPath(import.meta.url)));   // 会正确解码路径里的 %20
const DECOMP_SCRIPT = path.join(HERE, 'bin', 'ida-decompile.py');
// IDA 9 的官方 headless 入口是 idalib（idapro 模块），不依赖 idat.exe —— 本机这份 9.3 根本没有 idat64.exe，
// 而 idat.exe 在这里 exit 2 且无输出，所以优先走 idalib。
const LIB_SCRIPT = path.join(HERE, 'bin', 'ida-lib.py');
const VENV_PY = process.env.CTF_PY || 'D:\\\\AI\\\\dsh\\\\ctf-venv\\\\Scripts\\\\python.exe';
let _libCache = null;
function idalibReady() {
  if (_libCache !== null) return _libCache;
  try {
    if (!fs.existsSync(VENV_PY)) return (_libCache = false);
    const r = spawnSync(VENV_PY, ['-c', 'import idapro, idaapi'], { encoding: 'utf8', timeout: 60000 });
    _libCache = r.status === 0;
  } catch { _libCache = false; }
  return _libCache;
}

function findIda() {
  for (const r of ROOTS) if (looksLikeIda(r)) return r;
  return null;
}

const argv = process.argv.slice(2);
const cmd = argv[0];
const opt = (n, d) => { const i = argv.indexOf('--' + n); return i >= 0 ? argv[i + 1] : d; };
const has = (n) => argv.includes('--' + n);

const IDA = findIda();
if (!IDA) {
  console.error('[!] 没找到 IDA（找过: ' + ROOTS.join(' | ') + '）');
  console.error('    装了 IDA 就设环境变量 IDA_ROOT=<IDA 目录> 再跑，或把目录放进上面的列表。');
  console.error('    没 IDA 也能干活，按能力从强到弱：');
  console.error('      node bin\\wsl.mjs tool r2 -A -q -c "aaa; afl; pdf @ main" <file>     # 反汇编+反编译(WSL r2)');
  console.error('      node bin\\wsl.mjs tool jadx -d <out> <apk>                          # APK 反编译');
  console.error('      node bin\\wsl.mjs tool objdump -d -M intel <file>                    # 只看汇编');
  console.error('      D:\\AI\\dsh\\ctf-venv\\Scripts\\python.exe -c "import capstone, unicorn"  # 脚本化反汇编/模拟执行');
  process.exit(1);
}

function info() {
  const key = path.join(IDA, 'ida.key');
  console.log('IDA 安装   : ' + IDA);
  console.log('ida.key    : ' + (fs.existsSync(key) ? '存在（' + fs.statSync(key).size + ' B）' : '缺失'));
  const probes = ['ida64.exe', 'idat64.exe', 'ida.exe', 'idat.exe',
                  'ida.key', 'idapro.hexlic',                       // 8.x 用 ida.key，9.x 用 hexlic
                  'plugins\\hexx64.dll', 'plugins\\idapython3_64.dll', 'plugins\\idapython3.dll',
                  'python311\\python.exe', 'plugins\\findcrypt3.py'];
  for (const p of probes) console.log('  ' + (fs.existsSync(path.join(IDA, p)) ? '✓' : '✗') + ' ' + p);
  console.log('  ' + (idalibReady() ? '✓' : '✗') + ' idalib（idalib/python/idapro，venv=' + VENV_PY + '）');
  for (const exe of ['idat64.exe', 'idat.exe']) {
    const p = path.join(IDA, exe);
    if (!fs.existsSync(p)) continue;
    const r = spawnSync(p, ['-h'], { encoding: 'utf8', timeout: 20000, cwd: IDA });
    const ver = ((r.stdout || '') + (r.stderr || '')).match(/IDA(?: Professional)?[^\n]*?(\d+\.\d+[^\n]*)/i);
    console.log(exe.padEnd(11) + ': ' + (ver ? ver[0].trim().slice(0, 70) : '（未取到版本串）'));
  }
}

function runIda(target, scriptPath, extraArgs, useGui) {
  const is64 = !has('32');
  // 9.x 只有 ida.exe / idat.exe；8.x 才有 64 位命名的两份。按存在情况挑，不按平台猜。
  const want = useGui ? (is64 ? ['ida64.exe', 'ida.exe'] : ['ida.exe'])
                      : (is64 ? ['idat64.exe', 'idat.exe'] : ['idat.exe']);
  const exeName = want.find((n) => fs.existsSync(path.join(IDA, n))) || want[0];
  const exe = path.join(IDA, exeName);
  const outDir = path.resolve(opt('out', path.resolve(target) + '.ida'));   // ★ 必须绝对路径：cwd 是 IDA 目录
  // ★ 同样的坑：-L 的路径也不能含空格 ⇒ 日志统一放 IDA 目录下（无空格），跑完再报告位置
  const logDir = path.join(IDA, 'user-ctf', 'logs');
  fs.mkdirSync(logDir, { recursive: true });
  const log = path.join(logDir, path.basename(target).replace(/[^\w.-]/g, '_') + '.log');

  const env = { ...process.env, IDA_OUT: outDir, IDAUSR: path.join(IDA, 'user-ctf') };
  fs.mkdirSync(env.IDAUSR, { recursive: true });

  // ★ 关键坑：IDA 的 -S 参数会被它自己按空白切分，而本工作区路径含空格（"deepseek harness"）
  //   ⇒ 把脚本拷到无空格目录再传给它。
  let scriptForIda = null;
  if (scriptPath) {
    const safeDir = path.join(IDA, 'user-ctf', 'scripts');
    fs.mkdirSync(safeDir, { recursive: true });
    scriptForIda = path.join(safeDir, path.basename(scriptPath));
    fs.copyFileSync(scriptPath, scriptForIda);
  }

  const args = [];
  if (!useGui) {
    args.push('-A');                                  // 无人值守：不弹任何对话框
    if (scriptForIda) args.push('-S' + scriptForIda); // 无 shell ⇒ 不加引号；且路径必须无空格
    else args.push('-B');                             // 没有脚本时才用 -B 批处理（-B 会挤掉 -S）
  }
  args.push('-L' + log);
  args.push(target);

  console.log(`[ida] ${path.basename(exe)} ${useGui ? '(GUI)' : '(batch)'} ← ${target}`);
  console.log(`[ida] 脚本 ${scriptPath || '(无)'}`);
  console.log(`[ida] 产出 ${outDir}   日志 ${log}`);
  const t0 = Date.now();
  let r;
  if (useGui) {
    r = spawnSync(exe, args, { cwd: IDA, env, stdio: 'inherit' });
  } else {
    // ★ IDA 是 Qt 程序：从 Node 的管道 stdio 启动会立刻退出（实测 exit 0 却什么都不做）
    //   ⇒ 写一个 .bat 让 cmd 去启动（有控制台），输出重定向到文件。
    const cap = path.join(path.dirname(log), path.basename(log, '.log') + '.out.txt');
    const bat = path.join(path.dirname(log), path.basename(log, '.log') + '.bat');
    const lines = [
      '@echo off',
      'cd /d "' + IDA + '"',
      'set "IDA_OUT=' + outDir + '"',
      'set "IDAUSR=' + env.IDAUSR + '"',
      '"' + exe + '" ' + args.map((a) => (/\s/.test(a) ? '"' + a + '"' : a)).join(' ') +
        ' > "' + cap + '" 2>&1',
      'exit /b %ERRORLEVEL%',
    ];
    fs.writeFileSync(bat, lines.join('\r\n'), 'utf8');
    r = spawnSync('cmd.exe', ['/c', bat], { cwd: IDA, env, encoding: 'utf8', timeout: 3600000 });
    if (fs.existsSync(cap)) {
      const body = fs.readFileSync(cap, 'utf8').trim();
      if (body) console.log(body.split('\n').slice(-12).join('\n'));
    }
    if (r.error) console.error('[!] ' + r.error.message);
    if (r.status !== 0) console.error('[i] 批处理: ' + bat);
  }
  const secs = ((Date.now() - t0) / 1000).toFixed(1);
  console.log(`[ida] exit=${r.status}  用时 ${secs}s`);

  // 汇总
  const sum = path.join(outDir, 'summary.txt');
  if (fs.existsSync(sum)) {
    console.log('---- summary ----');
    console.log(fs.readFileSync(sum, 'utf8').trim());
    console.log('---- 产物 ----');
    for (const f of fs.readdirSync(outDir)) {
      const p = path.join(outDir, f);
      console.log(`  ${f.padEnd(18)} ${(fs.statSync(p).size / 1024).toFixed(1)} KB`);
    }
  } else if (!useGui) {
    console.log('[!] 没有 summary.txt —— 看日志里的报错：' + log);
  }
  process.exit(r.status ?? 1);
}

/** 走 idalib：用 venv 的 python 跑 ida-lib.py；给了 script 就先开库再 exec 它（等价于旧的 -S）。 */
function runLib(target, scriptPath) {
  const outDir = path.resolve(opt('out', path.resolve(target) + '.ida'));
  const env = { ...process.env, IDA_OUT: outDir };
  let args;
  if (scriptPath) {
    const boot = [
      'import idapro, sys',
      'idapro.open_database(r"' + target + '", run_auto_analysis=True)',
      // .lstrip('\ufeff')：PowerShell 的 Set-Content/Out-File 会写 UTF-8 BOM，
      // 直接 compile 会报 "invalid non-printable character U+FEFF"（脚本由 agent 写时很常见）
      'src = open(r"' + scriptPath + '", encoding="utf-8").read().lstrip("\ufeff")',
      'exec(compile(src, r"' + scriptPath + '", "exec"), {"__name__": "__main__"})',
    ].join('; ');
    args = ['-c', boot];
  } else {
    args = [LIB_SCRIPT, target];
  }
  const t0 = Date.now();
  const r = spawnSync(VENV_PY, args, { cwd: path.dirname(LIB_SCRIPT), env, encoding: 'utf8', timeout: 3600000 });
  const out = ((r.stdout || '') + (r.stderr || '')).trim();
  if (out) console.log(out.split('\n').slice(-8).join('\n'));
  const secs = ((Date.now() - t0) / 1000).toFixed(1);
  console.log(`[ida-lib] exit=${r.status}  用时 ${secs}s`);
  const sum = path.join(outDir, 'summary.txt');
  if (fs.existsSync(sum)) {
    console.log('---- summary ----');
    console.log(fs.readFileSync(sum, 'utf8').trim());
    console.log('---- 产物 ----');
    for (const f of fs.readdirSync(outDir)) {
      console.log('  ' + f.padEnd(18) + ' ' + (fs.statSync(path.join(outDir, f)).size / 1024).toFixed(1) + ' KB');
    }
  }
  process.exit(r.status ?? 1);
}

if (cmd === 'info') info();
else if (cmd === 'decompile') {
  const t = argv[1];
  if (!t || !fs.existsSync(t)) { console.error('[!] 用法: ida.mjs decompile <二进制> [--out DIR] [--32]'); process.exit(1); }
  if (idalibReady()) { runLib(path.resolve(t), null); }
  else runIda(path.resolve(t), DECOMP_SCRIPT, [], false);
} else if (cmd === 'run') {
  const [script, t] = [argv[1], argv[2]];
  if (!script || !t) { console.error('[!] 用法: ida.mjs run <脚本.py> <二进制>'); process.exit(1); }
  if (idalibReady()) { runLib(path.resolve(t), path.resolve(script)); }
  else runIda(path.resolve(t), path.resolve(script), [], false);
} else if (cmd === 'gui') {
  const t = argv[1];
  if (!t) { console.error('[!] 用法: ida.mjs gui <二进制>'); process.exit(1); }
  runIda(path.resolve(t), null, [], true);
} else {
  console.log('用法: ida.mjs info | decompile <bin> | run <script.py> <bin> | gui <bin>');
}
