// netlog.js —— 注入页面，劫持 XHR / fetch，把每个请求（含响应）记到 window.__NETLOG
// 用法：node bin\ctfeval.mjs eval --port 9336 --target <id> --file bin\netlog.js
// 之后在 UI 里手动点一次「提交」，再跑：
//   node bin\ctfeval.mjs eval --port 9336 --target <id> --file bin\netlog_dump.js
// 就能拿到真实提交接口 + payload 形状
(() => {
  if (window.__NETLOG) return 'already-installed';
  window.__NETLOG = [];
  window.__NETLOG_MAX = 400;

  const push = (o) => {
    try {
      window.__NETLOG.push(o);
      if (window.__NETLOG.length > window.__NETLOG_MAX) window.__NETLOG.shift();
    } catch (e) { /* ignore */ }
  };

  const clip = (x, n = 3000) => {
    if (x == null) return '';
    try {
      const s = typeof x === 'string' ? x : JSON.stringify(x);
      return s.length > n ? s.slice(0, n) + '…' : s;
    } catch (e) { return '[unserializable]'; }
  };

  // ---- XHR ----
  const XO = XMLHttpRequest.prototype.open;
  const XS = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (m, u) {
    this.__nl_m = m; this.__nl_u = u;
    return XO.apply(this, arguments);
  };
  XMLHttpRequest.prototype.send = function (body) {
    const self = this;
    this.addEventListener('loadend', function () {
      push({ t: Date.now(), kind: 'xhr', m: self.__nl_m, u: String(self.__nl_u),
             req: clip(body), status: self.status, resp: clip(self.responseText) });
    });
    return XS.apply(this, arguments);
  };

  // ---- fetch ----
  const OF = window.fetch;
  if (OF) {
    window.fetch = function (input, init) {
      const u = typeof input === 'string' ? input : (input && input.url);
      const m = (init && init.method) || (input && input.method) || 'GET';
      const b = init && init.body;
      const t0 = Date.now();
      const p = OF.apply(this, arguments);
      p.then((r) => {
        try {
          const c = r.clone();
          c.text().then((txt) => push({ t: t0, kind: 'fetch', m, u: String(u), req: clip(b), status: r.status, resp: clip(txt) }));
        } catch (e) { /* ignore */ }
      }).catch(() => push({ t: t0, kind: 'fetch', m, u: String(u), req: clip(b), status: -1, resp: 'NETWORK_ERROR' }));
      return p;
    };
  }

  return 'installed';
})()
