#!/usr/bin/env node
// wsl.mjs —— Windows 缺的 CLI 工具走 WSL（file / binwalk / exiftool / zsteg / steghide / r2 / nc …）
//
// 由来：2026-10-17 的 376 题（PNG 尾部附加 zip）在 Windows 上 `file`/`binwalk`/`exiftool` 全没有，
// 子代理只好自己现找 WSL 路径。这里做一层薄封装：Windows 路径自动转 /mnt/<盘>/…
//
// 用法：
//   node bin\wsl.mjs run "file x.zip"                          # 直接跑一条命令（路径里的盘符会自动转换）
//   node bin\wsl.mjs tool file "D:\x\a.zip"                    # 跑某个工具（自动转路径）
//   node bin\wsl.mjs tool binwalk "D:\x\a.png"
//   node bin\wsl.mjs which file binwalk exiftool zsteg         # 看 WSL 里装了哪些
//   node bin\wsl.mjs python "脚本内容"                          # 在 WSL 里跑 python（Linux 侧工具链更全）
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';

const argv = process.argv.slice(2);
const cmd = argv[0];

function winToWsl(p) {
  const m = /^([A-Za-z]):[\\/](.*)$/.exec(p);
  if (!m) return p.replace(/\\/g, '/');
  return '/mnt/' + m[1].toLowerCase() + '/' + m[2].replace(/\\/g, '/');
}

function runWsl(script, timeout = 120000) {
  const r = spawnSync('wsl', ['-e', 'bash', '-lc', script], { encoding: 'utf8', timeout, maxBuffer: 64 * 1024 * 1024 });
  const out = (r.stdout || '') + (r.stderr || '');
  return { code: r.status, out };
}

if (cmd === 'run') {
  const script = argv.slice(1).join(' ').replace(/[A-Za-z]:\\[^\s"']+/g, (p) => winToWsl(p));
  const { code, out } = runWsl(script);
  process.stdout.write(out);
  process.exit(code || 0);
}

if (cmd === 'tool') {
  const tool = argv[1];
  const args = argv.slice(2).map((a) => (fs.existsSync(a) || /^[A-Za-z]:[\\/]/.test(a) ? winToWsl(a) : a));
  if (!tool) { console.log('用法: node bin\\wsl.mjs tool <工具名> <参数...>'); process.exit(1); }
  const { code, out } = runWsl([tool].concat(args).map((s) => (/[\s"]/.test(s) ? JSON.stringify(s) : s)).join(' '));
  process.stdout.write(out);
  process.exit(code || 0);
}

if (cmd === 'which') {
  const tools = argv.slice(1);
  const { out } = runWsl('for t in ' + tools.join(' ') + '; do printf "%-14s " "$t"; command -v "$t" || echo "(缺)"; done');
  process.stdout.write(out);
  process.exit(0);
}

if (cmd === 'python') {
  const code = argv.slice(1).join(' ');
  const tmp = '/tmp/_wsl_' + Date.now() + '.py';
  const r = spawnSync('wsl', ['-e', 'bash', '-lc', 'cat > ' + tmp + ' <<\'PYEOF\'\n' + code + '\nPYEOF\npython3 ' + tmp], { encoding: 'utf8', timeout: 180000 });
  process.stdout.write((r.stdout || '') + (r.stderr || ''));
  process.exit(r.status || 0);
}

console.log(`用法:
  node bin\\wsl.mjs which file binwalk exiftool zsteg steghide     # 看 WSL 里有什么
  node bin\\wsl.mjs tool binwalk "D:\\path\\a.png"                  # 自动转 /mnt/d/...
  node bin\\wsl.mjs run "file D:\\path\\a.zip"                     # 整条命令（盘符自动转换）
  node bin\\wsl.mjs python "<python 代码>"                        # 在 WSL 里跑

提示：PE/Windows 目标用 Windows 原生工具；Linux ELF（gdb+gef / pwntools / one_gadget / qemu / checksec）走 WSL，别在 Windows 上调 ELF。`);
process.exit(cmd ? 1 : 0);
