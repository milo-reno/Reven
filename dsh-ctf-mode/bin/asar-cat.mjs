// Extract one file from an Electron .asar archive to stdout (or a path).
// Usage: node asar-cat.mjs <archive.asar> <inner/path> [outFile]
import fs from 'node:fs';

const [, , archive, inner, outFile] = process.argv;
if (!archive || !inner) {
  console.error('usage: node asar-cat.mjs <archive.asar> <inner/path> [outFile]');
  process.exit(2);
}

const fd = fs.openSync(archive, 'r');
const head = Buffer.alloc(16);
fs.readSync(fd, head, 0, 16, 0);
const jsonSize = head.readUInt32LE(12);
const jsonBuf = Buffer.alloc(jsonSize);
fs.readSync(fd, jsonBuf, 0, jsonSize, 16);
const tree = JSON.parse(jsonBuf.toString('utf8'));
// Data starts after the 8-byte size prefix + headerSize (padded to 4).
const dataStart = 8 + head.readUInt32LE(4);

let node = tree;
for (const part of inner.replace(/\\/g, '/').split('/').filter(Boolean)) {
  node = node?.files?.[part];
  if (!node) {
    console.error(`not found: ${inner}`);
    process.exit(1);
  }
}
if (node.files || node.offset === undefined || node.offset === null) {
  console.error(`not a file: ${inner}`);
  process.exit(1);
}

const buf = Buffer.alloc(node.size);
fs.readSync(fd, buf, 0, node.size, dataStart + Number(node.offset));
fs.closeSync(fd);

if (outFile) {
  fs.writeFileSync(outFile, buf);
  console.log(`wrote ${node.size} bytes -> ${outFile}`);
} else {
  process.stdout.write(buf);
}
