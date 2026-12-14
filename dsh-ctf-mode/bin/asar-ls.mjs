// List entries inside an Electron .asar archive, filtered by a regex.
// Usage: node asar-ls.mjs <archive.asar> [filterRegex]
import fs from 'node:fs';

const [, , archive, filterArg] = process.argv;
if (!archive) {
  console.error('usage: node asar-ls.mjs <archive.asar> [filterRegex]');
  process.exit(2);
}
const filter = filterArg ? new RegExp(filterArg, 'i') : null;

const fd = fs.openSync(archive, 'r');
const head = Buffer.alloc(16);
fs.readSync(fd, head, 0, 16, 0);
const headerSize = head.readUInt32LE(4);
const jsonSize = head.readUInt32LE(12);
const jsonBuf = Buffer.alloc(jsonSize);
fs.readSync(fd, jsonBuf, 0, jsonSize, 16);
fs.closeSync(fd);

const tree = JSON.parse(jsonBuf.toString('utf8'));
const out = [];
let fileCount = 0;
let totalBytes = 0;

function walk(node, prefix) {
  if (!node || !node.files) return;
  for (const [name, entry] of Object.entries(node.files)) {
    const p = prefix ? `${prefix}/${name}` : name;
    if (entry.files) {
      walk(entry, p);
    } else {
      fileCount++;
      totalBytes += entry.size || 0;
      if (!filter || filter.test(p)) out.push([p, entry.size || 0, entry.offset]);
    }
  }
}
walk(tree, '');

if (!filterArg) {
  console.log(`files=${fileCount} bytes=${totalBytes}`);
}
for (const [p, size] of out) console.log(`${String(size).padStart(9)}  ${p}`);
if (filterArg) console.log(`matched=${out.length}`);
