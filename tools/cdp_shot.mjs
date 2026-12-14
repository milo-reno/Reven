// 用法: node cdp_shot.mjs <cdp_base_url>
// 截受控浏览器当前 page 画面，stdout 输出 base64 PNG。
const base = process.argv[2] || 'http://127.0.0.1:9335';
const list = await (await fetch(base + '/json/list')).json();
const page = (list || []).find(t => t.type === 'page' && t.webSocketDebuggerUrl);
if (!page) { console.error('no page target'); process.exit(1); }
const ws = new WebSocket(page.webSocketDebuggerUrl);
const shot = await new Promise((res, rej) => {
  const t = setTimeout(() => { try { ws.close(); } catch {} rej(new Error('timeout（页面可能被冻结，重启受控浏览器）')); }, 8000);
  ws.onopen = () => ws.send(JSON.stringify({ id: 1, method: 'Page.captureScreenshot', params: { format: 'png' } }));
  ws.onmessage = (ev) => { const m = JSON.parse(ev.data); if (m.id === 1) { clearTimeout(t); try { ws.close(); } catch {} res(m.result.data); } };
  ws.onerror = () => { clearTimeout(t); rej(new Error('ws error')); };
});
process.stdout.write(shot);
process.exit(0);
