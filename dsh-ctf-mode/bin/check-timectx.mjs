// Authoritative audit: does `time-context` actually inject clock readings, per
// session, by STRUCTURE (not by text search)?
//
// Why structure matters: a text search for "Time sampled while preparing" also
// matches (a) the plugin's source code when an agent transcript quotes it and
// (b) an audit report that prints samples. Counting real injections means parsing
// each log line and requiring an event of type `user/message` whose
// `data.source.kind === 'time-context'` — a shape only the plugin produces.
//
// Multi-frame caveat: session logs are many concatenated zstd frames; Node's
// zstdDecompressSync stops after the first frame (~200 bytes of a multi-MB log),
// so always decode through bin/lib/session-log.mjs.
//
// Usage: node check-timectx.mjs [sessionsRoot] [limit]
import path from 'node:path';
import { readSessionText, listSessionLogs } from './lib/session-log.mjs';

const root = process.argv[2] ?? path.join(process.env.USERPROFILE ?? '', '.dsh', 'sessions');
const limit = Number(process.argv[3] ?? 500);

const rows = [];
for (const f of listSessionLogs(root).slice(0, limit)) {
  let text;
  try {
    text = readSessionText(f).text;
  } catch (error) {
    console.error(`decode failed: ${f}: ${error.message}`);
    continue;
  }

  let headerPreset = '?';
  let switchedTo = '';
  let injections = 0;
  let firstInjection = '';
  let zone = '';

  for (const line of text.split('\n')) {
    if (!line.startsWith('{')) continue;
    let ev;
    try {
      ev = JSON.parse(line);
    } catch {
      continue;
    }
    if (ev.type === 'session') headerPreset = ev.agentPreset ?? '?';
    else if (ev.type === 'agent-preset/selected') switchedTo = ev.data?.agentPreset ?? switchedTo;
    else if (ev.type === 'user/message' && ev.data?.source?.kind === 'time-context') {
      injections++;
      if (!firstInjection) {
        firstInjection = (ev.data.source.sections?.[0]?.text ?? ev.data.content?.[0]?.text ?? '').split('\n')[0];
        zone = /Browser time zone for this request: ([^.\n]+)\./.exec(
          ev.data.source.sections?.[0]?.text ?? '',
        )?.[1] ?? '';
      }
    }
  }

  rows.push({
    session: path.basename(path.dirname(f)).replace(/^session-/, '').slice(0, 24),
    headerPreset,
    switchedTo,
    injections,
    zone,
    firstInjection,
  });
}

for (const r of rows) {
  if (r.injections === 0 && r.headerPreset === 'ctf') continue; // keep output short
  console.log(
    `${r.session.padEnd(26)} | preset=${r.headerPreset.padEnd(9)} | switchedTo=${(r.switchedTo || '-').padEnd(9)} | injections=${String(r.injections).padStart(4)} | ${r.zone}`,
  );
}

const byPreset = new Map();
for (const r of rows) {
  const key = r.headerPreset;
  const e = byPreset.get(key) ?? { sessions: 0, withInjections: 0, injections: 0, switchedAway: 0 };
  e.sessions++;
  e.injections += r.injections;
  if (r.injections > 0) e.withInjections++;
  if (r.switchedTo && r.switchedTo !== key) e.switchedAway++;
  byPreset.set(key, e);
}
console.log('\nper header preset (structural parse of user/message source.kind=time-context):');
for (const [preset, e] of [...byPreset].sort((a, b) => b[1].sessions - a[1].sessions)) {
  console.log(
    `  ${preset.padEnd(10)} sessions=${String(e.sessions).padStart(4)} withInjections=${String(e.withInjections).padStart(3)} totalInjections=${String(e.injections).padStart(5)} switchedToOtherPreset=${e.switchedAway}`,
  );
}
const sample = rows.find((r) => r.injections > 0);
if (sample) console.log(`\nsample: ${sample.session}\n  ${sample.firstInjection}`);
