#!/usr/bin/env node
// lintenc.mjs —— 编码/乱码体检（今天我用 PowerShell 管道改文件，两次把 UTF-8 写坏、把 ctf-run.mjs 弄挂）
//
// 检查项：
//   1) BOM（.mjs/.js/.py 带 BOM 会让 Node 直接 SyntaxError）
//   2) 非法 UTF-8 字节
//   3) 典型乱码特征（\uFFFD、连续 "锟斤拷"、"鈥"、"閿"、"娴ｆ" 这类 GBK/UTF-8 互搓产物）
//   4) 行尾混用（CRLF + LF 同时存在）
//
// 用法：node bin\lintenc.mjs [目录或文件...]（默认扫 bin/ lib/ scripts/）
// 退出码：0 全干净；1 有问题（列出文件与位置）
import fs from 'node:fs';
import path from 'node:path';

const args = process.argv.slice(2);
const targets = args.length ? args : ['bin', 'lib', 'scripts'];
const MOJIBAKE = /锟斤拷|鈥|閿|娴ｆ|銆|鈶|鍜宔xec|涓枃|鐢ㄦ椂|鏃ュ織/;   // 常见互搓产物特征

function walk(p, out) {
  let st;
  try { st = fs.statSync(p); } catch { return; }
  if (st.isDirectory()) {
    for (const e of fs.readdirSync(p)) { if (e === '_selftest' || e === 'node_modules') continue; walk(path.join(p, e), out); }
  } else if (/\.(mjs|js|py|md|txt|json|ya?ml)$/i.test(p)) {
    out.push(p);
  }
}

const files = [];
for (const t of targets) walk(t, files);

let bad = 0;
for (const f of files) {
  const buf = fs.readFileSync(f);
  const issues = [];
  // 本文件自身含检测用的乱码样本；_selftest 是测试夹具 —— 都跳过
  const skipMojibake = /lintenc\.mjs$|[\\/]_selftest[\\/]/.test(f);
  if (buf[0] === 0xEF && buf[1] === 0xBB && buf[2] === 0xBF) issues.push('带 BOM（UTF-8 BOM）');
  let text;
  try { text = buf.toString('utf8'); }
  catch (e) { issues.push('非法 UTF-8 字节'); text = buf.toString('latin1'); }
  if (text.includes('\uFFFD')) issues.push('含替换字符 U+FFFD（原本已损坏）');
  const m = skipMojibake ? null : MOJIBAKE.exec(text);
  if (m) {
    const idx = text.indexOf(m[0]);
    const line = text.slice(0, idx).split('\n').length;
    issues.push('乱码特征 "' + m[0] + '" @ 行 ' + line);
  }
  if (skipMojibake) { if (issues.length) { bad += 1; console.log('✗ ' + f); issues.forEach((i) => console.log('    · ' + i)); } continue; }
  const crlf = (text.match(/\r\n/g) || []).length;
  const lf = (text.match(/(?<!\r)\n/g) || []).length;
  if (crlf > 0 && lf > 0) issues.push('CRLF/LF 混用（' + crlf + ' 行 CRLF，' + lf + ' 行 LF）');
  if (issues.length) {
    bad += 1;
    console.log('✗ ' + f);
    for (const i of issues) console.log('    · ' + i);
  }
}

console.log('\n扫了 ' + files.length + ' 个文件，' + bad + ' 个有问题' + (bad ? '（先修再跑，尤其是 .mjs/.js）' : ' ✓'));
process.exit(bad ? 1 : 0);
