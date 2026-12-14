// Decode a dsh session log that consists of MULTIPLE concatenated zstd frames.
// Node's zstdDecompressSync / createZstdDecompress stop at the first frame, so we
// split on the zstd magic number and decode each frame independently.
// Usage: node zstd-frames.mjs <file.zstd> [outFile]
import fs from 'node:fs';
import zlib from 'node:zlib';

const [, , file, outFile] = process.argv;
if (!file) {
  console.error('usage: node zstd-frames.mjs <file.zstd> [outFile]');
  process.exit(2);
}

const buf = fs.readFileSync(file);
const MAGIC = Buffer.from([0x28, 0xb5, 0x2f, 0xfd]);
const starts = [];
for (let i = 0; (i = buf.indexOf(MAGIC, i)) !== -1; i++) starts.push(i);
if (starts.length === 0) {
  console.error('no zstd frame magic found');
  process.exit(1);
}

const parts = [];
let ok = 0;
let bad = 0;
for (let i = 0; i < starts.length; i++) {
  const from = starts[i];
  const to = i + 1 < starts.length ? starts[i + 1] : buf.length;
  try {
    const out = zlib.zstdDecompressSync(buf.subarray(from, to));
    parts.push(out);
    ok++;
  } catch (error) {
    bad++;
    if (bad <= 3) console.error(`frame@${from} failed (len=${to - from}): ${error.message}`);
  }
}

const out = Buffer.concat(parts);
console.log(`frames=${starts.length} ok=${ok} failed=${bad} decompressed=${out.length} sourceBytes=${buf.length}`);
if (outFile) {
  fs.writeFileSync(outFile, out);
  console.log(`wrote -> ${outFile}`);
} else {
  process.stdout.write(out.subarray(0, 1200).toString('utf8'));
}
