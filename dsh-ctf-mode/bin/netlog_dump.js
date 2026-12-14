// netlog_dump.js —— 把 window.__NETLOG 里最近的请求打出来（重点看非 GET、带 flag/question 字样的）
(() => {
  const L = window.__NETLOG || [];
  const interesting = L.filter((x) => /question|answer|flag|submit|challenge|contest/i.test(x.u) ||
                                        /question|answer|flag|submit/i.test(x.req || ''));
  return JSON.stringify({
    total: L.length,
    interesting: interesting.slice(-40),
    last10: L.slice(-10),
  }, null, 1);
})()
