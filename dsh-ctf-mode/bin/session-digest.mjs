// Summarize one dsh session log: event type histogram, preset-related events, and
// the neighbourhood of each time-context injection.
// Usage: node session-digest.mjs <session.v4.jsonl.zstd> [needleRegex]
import { readSessionText } from './lib/session-log.mjs';

const [, , file, needleArg] = process.argv;
if (!file) {
  console.error('usage: node session-digest.mjs <session.v4.jsonl.zstd> [needleRegex]');
  process.exit(2);
}
const needle = needleArg ? new RegExp(needleArg, 'g') : /Time sampled while preparing turn \d+/g;

const { text, frames, failed } = readSessionText(file);
const lines = text.split('\n').filter(Boolean);
console.log(`frames=${frames} failedFrames=${failed} lines=${lines.length} chars=${text.length}`);

const types = new Map();
for (const line of lines) {
  let ev;
  try {
    ev = JSON.parse(line);
  } catch {
    continue;
  }
  types.set(ev.type, (types.get(ev.type) ?? 0) + 1);
}
console.log('\nevent types:');
for (const [k, v] of [...types].sort((a, b) => b[1] - a[1])) console.log(`  ${String(v).padStart(5)}  ${k}`);

console.log('\npreset-ish lines:');
for (const line of lines) {
  if (/"agentPreset"|agent\/preset|preset":"/.test(line)) {
    console.log(`  ${line.slice(0, 220)}`);
  }
}

for (const m of text.matchAll(needle)) {
  const i = m.index;
  const before = text.lastIndexOf('{"type"', i);
  const after = text.indexOf('{"type"', i);
  console.log(`\n[needle@${i}] ${m[0]}`);
  console.log(`  preceding record head: ${text.slice(before, before + 180)}`);
  console.log(`  following record head: ${text.slice(after, after + 180)}`);
}
