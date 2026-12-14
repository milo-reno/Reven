// Count marker strings across EVERY dsh session log, with full multi-frame decode.
// Usage: node scan-session-markers.mjs [sessionsRoot] [needle ...]
import path from 'node:path';
import { readSessionText, listSessionLogs } from './lib/session-log.mjs';

const root = process.argv[2] ?? path.join(process.env.USERPROFILE ?? '', '.dsh', 'sessions');
const needles = process.argv.slice(3);
if (needles.length === 0) needles.push('time-context', 'Browser time zone', 'Time sampled');

const files = listSessionLogs(root);
const totals = Object.fromEntries(needles.map((n) => [n, 0]));
const examples = [];
let withAny = 0;
let chars = 0;
let failedFrames = 0;

for (const f of files) {
  let text;
  try {
    const r = readSessionText(f);
    text = r.text;
    failedFrames += r.failed;
  } catch (error) {
    console.error(`decode failed: ${f}: ${error.message}`);
    continue;
  }
  chars += text.length;
  let any = false;
  for (const n of needles) {
    const c = text.split(n).length - 1;
    totals[n] += c;
    if (c > 0) {
      any = true;
      if (examples.length < 12) {
        const i = text.indexOf(n);
        examples.push({ f, n, around: text.slice(Math.max(0, i - 90), i + 90).replace(/\s+/g, ' ') });
      }
    }
  }
  if (any) withAny++;
}

console.log(`files=${files.length} withAnyMarker=${withAny} decompressedChars=${chars} failedFrames=${failedFrames}`);
for (const [k, v] of Object.entries(totals)) console.log(`  ${JSON.stringify(k)}: ${v}`);
for (const e of examples) console.log(`\n[${e.n}] ${e.f}\n  ...${e.around}...`);
