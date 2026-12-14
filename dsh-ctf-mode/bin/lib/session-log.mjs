// Shared reader for dsh session logs (`session.v4.jsonl.zstd`).
//
// IMPORTANT: these logs are written as MANY concatenated zstd frames (one per
// append batch). `zlib.zstdDecompressSync` and `zlib.createZstdDecompress` stop
// at the end of the FIRST frame and silently return only the session header
// (~200 bytes of a multi-MB log). We therefore split on the zstd magic number
// and decode every frame, then concatenate.
import fs from 'node:fs';
import zlib from 'node:zlib';

const MAGIC = Buffer.from([0x28, 0xb5, 0x2f, 0xfd]);

/**
 * Decode one session log into its full newline-delimited JSON text.
 * @param file - path to session.v4.jsonl.zstd
 * @returns decoded text plus frame statistics
 */
export function readSessionText(file) {
  const buf = fs.readFileSync(file);
  const starts = [];
  for (let i = 0; (i = buf.indexOf(MAGIC, i)) !== -1; i++) starts.push(i);
  if (starts.length === 0) throw new Error(`no zstd frame magic in ${file}`);

  const parts = [];
  let failed = 0;
  for (let i = 0; i < starts.length; i++) {
    const from = starts[i];
    const to = i + 1 < starts.length ? starts[i + 1] : buf.length;
    try {
      parts.push(zlib.zstdDecompressSync(buf.subarray(from, to)));
    } catch {
      failed++;
    }
  }
  return {
    text: Buffer.concat(parts).toString('utf8'),
    frames: starts.length,
    failed,
    sourceBytes: buf.length,
  };
}

/**
 * Enumerate every session log under a sessions root, newest first.
 * @param root - sessions directory
 * @returns absolute paths
 */
export function listSessionLogs(root) {
  const out = [];
  for (const dir of fs.readdirSync(root)) {
    const full = `${root}\\${dir}`;
    let stat;
    try {
      stat = fs.statSync(full);
    } catch {
      continue;
    }
    if (!stat.isDirectory()) continue;
    for (const sub of fs.readdirSync(full)) {
      const f = `${full}\\${sub}\\session.v4.jsonl.zstd`;
      if (fs.existsSync(f)) out.push(f);
    }
  }
  out.sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
  return out;
}
