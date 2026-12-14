// Scan a (possibly binary) file for UTF-8 needle occurrences and print offsets + context.
// Usage: node scan-utf8.mjs <file> <needle> [contextBytes]
import fs from 'node:fs';

const [, , file, needle, ctxArg] = process.argv;
if (!file || !needle) {
  console.error('usage: node scan-utf8.mjs <file> <needle> [contextBytes]');
  process.exit(2);
}
const ctx = Number(ctxArg ?? 80);
const pat = Buffer.from(needle, 'utf8');
const fd = fs.openSync(file, 'r');
const CHUNK = 8 * 1024 * 1024;
const overlap = pat.length - 1 + ctx * 2;
const buf = Buffer.allocUnsafe(CHUNK + overlap);
let base = 0;
let carry = 0;
let hits = 0;
for (;;) {
  const n = fs.readSync(fd, buf, carry, CHUNK, base + carry);
  if (n <= 0) break;
  const len = carry + n;
  const hay = buf.subarray(0, len);
  let from = 0;
  for (;;) {
    const i = hay.indexOf(pat, from);
    if (i < 0) break;
    const abs = base + i;
    const s = Math.max(0, i - ctx);
    const e = Math.min(len, i + pat.length + ctx);
    const around = hay.subarray(s, e).toString('utf8').replace(/\r?\n/g, '\\n');
    console.log(`offset=${abs} :: ${around}`);
    hits++;
    from = i + 1;
    if (hits > 60) break;
  }
  if (hits > 60) break;
  // keep tail as carry for boundary matches
  const keep = Math.min(overlap, len);
  buf.copy(buf, 0, len - keep, len);
  base += len - keep;
  carry = keep;
  if (n < CHUNK) break;
}
fs.closeSync(fd);
console.log(`hits=${hits}`);
