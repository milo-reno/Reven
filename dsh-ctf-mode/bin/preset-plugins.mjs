// Print the top-level sub-plugin ids declared by an agent-preset patch file.
// Usage: node preset-plugins.mjs <preset.patch.yml> ...
import fs from 'node:fs';

for (const file of process.argv.slice(2)) {
  const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
  const ids = [];
  let pluginsIndent = null; // indent of the `plugins:` key
  let baseIndent = null; // indent of the first `- id:` under plugins
  for (const raw of lines) {
    const line = raw.replace(/\t/g, '  ');
    const indent = line.match(/^\s*/)[0].length;
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (pluginsIndent === null) {
      if (/^plugins:\s*$/.test(trimmed)) pluginsIndent = indent;
      continue;
    }
    if (indent <= pluginsIndent) break; // left the plugins block

    const m = trimmed.match(/^-\s*id:\s*(\S+)/);
    if (m) {
      if (baseIndent === null) baseIndent = indent;
      if (indent === baseIndent) ids.push(m[1]);
    }
  }
  console.log(`\n=== ${file}`);
  console.log(`topLevelPlugins=${ids.length}`);
  console.log(ids.join('\n'));
}
