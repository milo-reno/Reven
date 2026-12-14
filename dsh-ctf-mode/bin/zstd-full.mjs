// Decompress one dsh session log fully.
//
// WARNING — the naive implementations are traps:
//   * zlib.zstdDecompressSync(buf)        -> first frame only
//   * zlib.createZstdDecompress() stream  -> ALSO first frame only
// A real session log here is hundreds of concatenated frames: measured on
// session-146fa337, a 796,197-byte log decodes to 207 bytes through either API,
// while the frame splitter yields 2,461,936 bytes (509 frames). Any audit built
// on the naive path silently sees only the session header.
//
// Usage: node zstd-full.mjs <session.v4.jsonl.zstd> [outFile]
import fs from 'node:fs';
import { readSessionText } from './lib/session-log.mjs';

const [, , file, outFile] = process.argv;
if (!file) {
  console.error('usage: node zstd-full.mjs <session.v4.jsonl.zstd> [outFile]');
  process.exit(2);
}

const { text, frames, failed, sourceBytes } = readSessionText(file);

if (outFile) {
  fs.writeFileSync(outFile, text);
  console.log(`frames=${frames} failedFrames=${failed} source=${sourceBytes}B -> ${text.length}B written to ${outFile}`);
} else {
  console.log(`frames=${frames} failedFrames=${failed} source=${sourceBytes}B decompressed=${text.length}B`);
  process.stdout.write(text.slice(0, 2000));
}
