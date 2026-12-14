#!/usr/bin/env node
// submit.mjs —— 通用 flag 提交器（先抓请求，再批量重放）
//
// 由来：2026-10-17 枚举 20+ 个提交端点全 404，最后只能让用户手工交 14 次。
// 正确做法：让浏览器抓一次真实提交，把「方法/URL/body 模板」存成 spec，之后批量重放。
//
// 三步用法：
//   1) 抓： curl "http://127.0.0.1:9777/netlog?tab=<标签页>"   → UI 里手动交一次
//          curl "http://127.0.0.1:9777/netdump?tab=<标签页>"   → 找到那条提交请求
//   2) 存： node bin\submit.mjs save --name <平台名> --file <netdump输出.json> --index <序号>
//          自动识别 {url, method, body 模板}，把 flag 位置标成 {{FLAG}}、题号位置标成 {{QID}}
//   3) 交： node bin\submit.mjs run --name <平台名> --qid 379 --flag "flag{...}"
//          node bin\submit.mjs run --name <平台名> --file flags.tsv      （每行 题号<TAB>flag 批量）
//
// 落盘：exp\_submit\<平台名>.json
import fs from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
const cmd = argv[0];
const getArg = (k, d) => { const i = argv.indexOf('--' + k); return i >= 0 ? argv[i + 1] : d; };
const DIR = path.resolve(process.env.SUBMIT_DIR || 'exp/_submit');

function loadSpec(name) {
  const p = path.join(DIR, name + '.json');
  if (!fs.existsSync(p)) throw new Error('没有 spec: ' + p);
  return { p, spec: JSON.parse(fs.readFileSync(p, 'utf8')) };
}

if (cmd === 'save') {
  const name = getArg('name');
  const file = getArg('file');
  const idx = parseInt(getArg('index', '-1'), 10);
  if (!name || !file) { console.log('用法: submit.mjs save --name <平台名> --file <netdump.json> --index <序号>'); process.exit(1); }
  const dump = JSON.parse(fs.readFileSync(file, 'utf8'));
  const list = (dump.interesting && dump.interesting.length) ? dump.interesting : dump.last10 || [];
  if (!list.length) { console.log('[!] dump 里没有请求记录'); process.exit(1); }
  const pick = idx >= 0 ? list[idx] : list.find((x) => /flag|answer|submit|question/i.test((x.req || '') + (x.u || '')));
  if (!pick) { console.log('[!] 找不到像提交的请求；用 --index 指定序号'); list.forEach((x, i) => console.log(i, x.m, x.u, (x.req || '').slice(0, 120))); process.exit(1); }
  const spec = {
    平台: name,
    方法: pick.m || 'POST',
    URL: pick.u,
    原始状态: pick.status,
    请求体模板: (pick.req || '').replace(/"answer"\s*:\s*"[^"]*"/g, '"answer":"{{FLAG}}"')
                                  .replace(/"flag"\s*:\s*"[^"]*"/g, '"flag":"{{FLAG}}"')
                                  .replace(/"question_id"\s*:\s*\d+/g, '"question_id":{{QID}}'),
    响应样例: (pick.resp || '').slice(0, 400),
    备注: 'flag 位置用 {{FLAG}}，题号用 {{QID}}；若模板里没出现，请手改',
  };
  fs.mkdirSync(DIR, { recursive: true });
  fs.writeFileSync(path.join(DIR, name + '.json'), JSON.stringify(spec, null, 1), 'utf8');
  console.log('[✓] 已存 spec: ' + path.join(DIR, name + '.json'));
  console.log(JSON.stringify(spec, null, 1));
  process.exit(0);
}

if (cmd === 'show') {
  const { p, spec } = loadSpec(getArg('name'));
  console.log(p + '\n' + JSON.stringify(spec, null, 1));
  process.exit(0);
}

if (cmd === 'run') {
  const name = getArg('name');
  const { spec } = loadSpec(name);
  if (!/{{FLAG}}/.test(spec.请求体模板)) {
    console.log('[!] spec 模板里没有 {{FLAG}}，先手工改 ' + path.join(DIR, name + '.json')); process.exit(1);
  }
  const jobs = [];
  const one = getArg('qid');
  const flag1 = getArg('flag');
  const file = getArg('file');
  if (one && flag1) jobs.push({ qid: one, flag: flag1 });
  if (file) {
    for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
      const m = line.match(/^\s*(\d+)\s*[\t, ]\s*(\S+)\s*$/);
      if (m) jobs.push({ qid: m[1], flag: m[2] });
    }
  }
  if (!jobs.length) { console.log('用法: run --name <平台> (--qid 379 --flag "flag{..}") 或 (--file flags.tsv)'); process.exit(1); }
  console.log('[i] 将以 ' + spec.方法 + ' 提交到 ' + spec.URL + '，共 ' + jobs.length + ' 条');
  for (const j of jobs) {
    const body = spec.请求体模板.replace(/{{FLAG}}/g, j.flag).replace(/{{QID}}/g, String(j.qid));
    console.log('\n--- qid=' + j.qid + ' ---');
    console.log('body: ' + body.slice(0, 300));
    console.log('（主控：把这条交给 ctfeval/浏览器守护执行；本工具只负责生成请求，不代发，避免误伤平台）');
  }
  process.exit(0);
}

console.log(`用法:
  node bin\\submit.mjs save --name <平台名> --file <netdump.json> [--index N]
  node bin\\submit.mjs show --name <平台名>
  node bin\\submit.mjs run  --name <平台名> (--qid 379 --flag "flag{..}" | --file flags.tsv)

抓请求的两步（浏览器守护）：
  curl "http://127.0.0.1:9777/netlog?tab=<标签页>"
  （在 UI 里手动提交一次）
  curl "http://127.0.0.1:9777/netdump?tab=<标签页>" > exp\\_submit\\dump.json`);
