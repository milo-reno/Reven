// 用法: node cdp_eval.mjs <cdp_base_url> "<js 表达式>"
// 在受控浏览器当前 page 上执行 JS，stdout 输出结果 JSON。
const base = process.argv[2] || 'http://127.0.0.1:9335';
const expr = process.argv[3] || 'document.title';
const list = await (await fetch(base + '/json/list')).json();
const page = (list || []).find(t => t.type === 'page' && t.webSocketDebuggerUrl);
if (!page) { console.error('no page target'); process.exit(1); }
const ws = new WebSocket(page.webSocketDebuggerUrl);
const out = await new Promise((res, rej) => {
  const t = setTimeout(() => { try { ws.close(); } catch {} rej(new Error('CDP evaluate timeout（页面可能被冻结，重启受控浏览器）')); }, 10000);
  ws.onopen = () => ws.send(JSON.stringify({
    id: 1, method: 'Runtime.evaluate',
    params: { expression: expr, returnByValue: true, awaitPromise: true },
  }));
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id === 1) { clearTimeout(t); try { ws.close(); } catch {}
      m.error ? rej(new Error(m.error.message)) : res(m.result?.result?.value); }
  };
  ws.onerror = () => { clearTimeout(t); rej(new Error('ws error')); };
});
process.stdout.write(typeof out === 'string' ? out : JSON.stringify(out));
process.exit(0);
