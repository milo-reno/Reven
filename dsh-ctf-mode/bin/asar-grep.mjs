// Grep inside an Electron .asar archive (no extraction, no node_modules deps).
// Usage: node asar-grep.mjs <archive.asar> <regex> [pathSubstringFilter] [maxHits]
//
// Reads the asar header, walks every file, decodes UTF-8 and matches the regex
// per line. Large binary files are skipped by size unless --all is passed.
import fs from 'node:fs';

const [, , archive, pattern, pathFilter, maxHitsArg] = process.argv;
if (!archive || !pattern) {
  console.error('usage: node asar-grep.mjs <archive.asar> <regex> [pathSubstringFilter] [maxHits]');
  process.exit(2);
}
const re = new RegExp(pattern);
const pathNeedle = pathFilter && pathFilter !== '-' ? pathFilter : '';
const maxHits = Number(maxHitsArg ?? 40);
const MAX_FILE = 24 * 1024 * 1024;

const fd = fs.openSync(archive, 'r');
const head = Buffer.alloc(16);
fs.readSync(fd, head, 0, 16, 0);
const jsonSize = head.readUInt32LE(12);
const jsonBuf = Buffer.alloc(jsonSize);
fs.readSync(fd, jsonBuf, 0, jsonSize, 16);
const tree = JSON.parse(jsonBuf.toString('utf8'));
const dataStart = 8 + head.readUInt32LE(4);

const files = [];
(function walk(node, prefix) {
  for (const [name, entry] of Object.entries(node.files ?? {})) {
    const p = prefix ? `${prefix}/${name}` : name;
    if (entry.files) walk(entry, p);
    else files.push({ path: p, size: entry.size ?? 0, offset: Number(entry.offset ?? -1) });
  }
})(tree, '');

let hits = 0;
let scanned = 0;
for (const f of files) {
  if (pathNeedle && !f.path.includes(pathNeedle)) continue;
  if (f.size > MAX_FILE || f.offset < 0) continue;
  const buf = Buffer.alloc(f.size);
  fs.readSync(fd, buf, 0, f.size, dataStart + f.offset);
  if (buf.includes(0)) continue; // binary
  scanned++;
  const text = buf.toString('utf8');
  if (!re.test(text)) continue;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    re.lastIndex = 0;
    if (!re.test(lines[i])) continue;
    console.log(`${f.path}:${i + 1}: ${lines[i].trim().slice(0, 200)}`);
    if (++hits >= maxHits) {
      console.log(`... hit cap ${maxHits} reached`);
      fs.closeSync(fd);
      process.exit(0);
    }
  }
}
fs.closeSync(fd);
console.log(`hits=${hits} scannedFiles=${scanned} totalFiles=${files.length}`);
