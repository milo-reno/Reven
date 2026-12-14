#!/usr/bin/env node
// selftest.mjs —— 一条命令跑完所有工具自检（改完工具必跑，今天两次把 ctf-run.mjs 写坏全靠人肉发现）
//
// 用法：node bin\selftest.mjs [--quick|--full] [--strict]
//   --quick  只跑语法/编码与关键工具，不跑需要网络的项（浏览器、平台）
//   --full   额外跑 rate-gate / archive-evidence 的深度自测（离线，数十秒）
//   --strict 把「环境软检查」（浏览器守护 / 平台可达）也当硬失败（开赛前用这个）
//   默认 = 全部冒烟项；环境项未就绪只标 ⚠ 不算失败，免得门禁常在红、被无视
//
// 每项给出 ✓/⚠/✗，最后汇总；退出码 0 = 无硬失败
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const QUICK = process.argv.includes('--quick');
const FULL = process.argv.includes('--full');
const STRICT = process.argv.includes('--strict');
// 用 fileURLToPath：URL.pathname 在 Linux 上丢掉盘符语义（/opt/... 被吃掉前缀），Windows 上靠盘符侥幸能跑
const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '..');
const PY = process.env.CTF_PY || 'D:\\AI\\dsh\\ctf-venv\\Scripts\\python.exe';

const results = [];
function run(name, cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', timeout: opts.timeout || 120000, cwd: ROOT });
  const out = ((r.stdout || '') + (r.stderr || '')).trim();
  const ok = opts.expect ? opts.expect(out, r.status) : r.status === 0;
  results.push({ name, ok, soft: !!opts.soft, brief: out.split('\n').slice(-2).join(' | ').slice(0, 160) });
  const mark = ok ? '  ✓ ' : (opts.soft && !STRICT ? '  ⚠ ' : '  ✗ ');
  console.log(mark + name + (ok ? '' : '   ← ' + out.split('\n').slice(-1)[0]));
}

console.log('== 1. 语法与编码 ==');
for (const f of fs.readdirSync(path.join(ROOT, 'bin')).filter((x) => x.endsWith('.mjs'))) {
  run('node --check bin/' + f, 'node', ['--check', path.join(ROOT, 'bin', f)]);
}
run('编码体检 bin/', 'node', [path.join(ROOT, 'bin', 'lintenc.mjs'), path.join(ROOT, 'bin')],
    { expect: (o, s) => s === 0 || /0 个有问题/.test(o) });

console.log('== 2. 核心工具 ==');
run('race.mjs 帮助', 'node', [path.join(ROOT, 'bin', 'race.mjs')], { expect: (o) => /题单接口|题数|token/.test(o) });
run('kb.mjs 帮助', 'node', [path.join(ROOT, 'bin', 'kb.mjs')], { expect: (o) => /n 个文件|用法/.test(o) });
run('supervisor 帮助', 'node', [path.join(ROOT, 'bin', 'supervisor.mjs'), '--root', '.'], { expect: (o) => /监工/.test(o) });
run('lookout 帮助', 'node', [path.join(ROOT, 'bin', 'lookout.mjs')], { expect: (o) => /lookout/.test(o) });
run('seat 帮助', 'node', [path.join(ROOT, 'bin', 'seat.mjs'), '--help'], { expect: (o) => /seat|选靶/.test(o) });
run('lab 帮助', 'node', [path.join(ROOT, 'bin', 'lab.mjs')], { expect: (o) => /lab/.test(o) });
run('exp 帮助', 'node', [path.join(ROOT, 'bin', 'exp.mjs'), '--help'], { expect: (o) => /exp/.test(o) });
run('decode 帮助', 'node', [path.join(ROOT, 'bin', 'decode.mjs'), '--help'], { expect: (o) => /decode/.test(o) });
run('decode 自测', 'node', [path.join(ROOT, 'bin', 'decode.mjs'), '5a6d78685a3374585a57786a6232316c5833527658324e6f5957356e5932686c626d64695a544639'], { expect: (o) => /flag\{Welcome_to_changchengbe1\}/.test(o) });
run('dict 帮助', 'node', [path.join(ROOT, 'bin', 'dict.mjs'), '--help'], { expect: (o) => /dict/.test(o) });
run('dict 路径', 'node', [path.join(ROOT, 'bin', 'dict.mjs'), 'path', 'passwords/top-weak'], { expect: (o) => /dicts.*top-weak/.test(o) });
// cap / wsl 是 Windows 宿主侧能力（liveview.mjs、WSL 里的 gdb），Linux 容器里降级为 ⚠
run('cap 自检', 'node', [path.join(ROOT, 'bin', 'cap.mjs'), 'check'], { expect: (o) => /ok \d+ tools/.test(o), soft: process.platform !== 'win32' });
run('case 帮助', 'node', [path.join(ROOT, 'bin', 'case.mjs'), '--help'], { expect: (o) => /case/.test(o) });
run('preflight 帮助', 'node', [path.join(ROOT, 'bin', 'preflight.mjs'), '--help'], { expect: (o) => /preflight/.test(o) });
run('slot 帮助', 'node', [path.join(ROOT, 'bin', 'slot.mjs'), '--help'], { expect: (o) => /slot/.test(o) });
run('submit 帮助', 'node', [path.join(ROOT, 'bin', 'submit.mjs')], { expect: (o) => /用法/.test(o) });
run('wsl 封装', 'node', [path.join(ROOT, 'bin', 'wsl.mjs'), 'which', 'file', 'gdb', 'ROPgadget'], { expect: (o) => /\/usr\/bin\/gdb/.test(o), soft: process.platform !== 'win32' });
run('browser 守护帮助', 'node', [path.join(ROOT, 'bin', 'browser.mjs')], { expect: (o) => /serve/.test(o) });

console.log('== 3. Python 工具 ==');
// 证据 blob 现造现用（以前指向不存在的 README.md，导致这道门常年 exit=1 = 等于没门）
const tmpBlob = path.join(os.tmpdir(), `selftest-flagcheck-${process.pid}.txt`);
fs.writeFileSync(tmpBlob, 'evidence line: flag{x} ok\n', 'utf8');
run('flagcheck_runner', PY, [path.join(ROOT, 'bin', 'flagcheck_runner.py'), 'flag{x}', '--blob', tmpBlob],
    { expect: (o) => /flag : flag\{x\}/.test(o) });
run('RSA 库自检', PY, [path.join(ROOT, 'lib', 'rsa_attacks.py')], { expect: (o) => /8\/8 通过/.test(o) });
run('pcap 库 import', PY, ['-c', 'import sys; sys.path.insert(0, r"' + path.join(ROOT, 'lib') + '"); import pcap_lite; print("ok")'],
    { expect: (o) => /ok/.test(o) });
run('triage 帮助', PY, [path.join(ROOT, 'bin', 'triage.py')], { expect: (o) => /附件分诊|用法/.test(o) });

if (!QUICK) {
  console.log('== 4. 网络/浏览器（--quick 可跳过；未就绪只算 ⚠，--strict 才算 ✗）==');
  run('浏览器守护 ping', 'node', ['-e',
    `fetch('http://127.0.0.1:9777/ping').then(r=>r.json()).then(j=>{console.log(j.ok?'ok':'no');process.exit(j.ok?0:1)}).catch(()=>{console.log('未启动');process.exit(1)})`],
    { expect: (o) => /ok/.test(o), soft: true });
  run('平台可达', 'node', ['-e',
    `fetch('https://60.205.235.22:50000/',{dispatcher:undefined}).then(()=>{console.log('ok')}).catch(()=>{console.log('不可达')})`],
    { expect: (o) => /ok/.test(o), timeout: 25000, soft: true });
}

if (FULL) {
  console.log('== 5. 深度自测（--full：离线）==');
  run('rate-gate 自测', 'node', [path.join(ROOT, 'bin', 'rate-gate.mjs'), 'selftest'], { timeout: 300000 });
  run('archive-evidence 自测', 'node', [path.join(ROOT, 'bin', 'archive-evidence.mjs'), '--selftest'], { timeout: 300000 });
}

try { fs.rmSync(tmpBlob, { force: true }); } catch { /* ignore */ }

const fail = results.filter((r) => !r.ok && (!r.soft || STRICT));
const soft = results.filter((r) => !r.ok && r.soft);
const pass = results.length - fail.length - soft.length;
console.log('\n' + pass + '/' + results.length + ' 通过'
  + (fail.length ? '  ← ' + fail.length + ' 项硬失败，先修再用' : ' ✓')
  + (soft.length ? '   （环境软检查未就绪：' + soft.map((r) => r.name).join('、') + '）' : ''));
process.exit(fail.length ? 1 : 0);
