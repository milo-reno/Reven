# 269 KoishiRhythm —— Writeup（Web / Easy，397 分）

## 一句话

**判定、封印、显形全在前端**：五片密文以 `<script type="application/json" data-eye="S1..S5">`
内嵌在首页 HTML 里，「五枚封印全开」只是 `KOI_RECORD.assembleRecord()` 的一个前置判断
（`sealStates.every(s => s.opened === true)`）—— 把状态喂成 5×`opened:true` 直接调它即出记录，
一个音符都不用打。

## 1. 侦察：判定位置定性

拿到容器隧道后 `GET /` 只有 **90 KB 的单个 HTML**（CSS/JS 全内联），`fetch(` 全站仅 1 处。
逐项统计（`out/index.html`）：

| 模式 | 命中 |
|---|---|
| `fetch(` | 1（仅 `loadBgm()` 拉静态音频 `assets/bed-bb64b95e89a1.bin`） |
| `XMLHttpRequest` / `new WebSocket` / `sendBeacon` / `axios` / `/api/` | **0** |

→ **没有任何成绩上报/显形接口**。判定只能是前端。资源引用只有 favicon/logo/`MUSIC-NOTICE.md`。

## 2. 读源码：找到「显形」的真正入口

页面末尾的内联 IIFE 里有 `KOI_RECORD` 模块（自实现 SHA-256），关键两函数：

```js
function assembleRecord(sealStates, masterKey, fragments) {
  if (fragments.length !== 5 || sealStates.length !== 5) return null;
  if (!sealStates.every((s, i) => s.id === SEALS[i].id && s.opened === true)) return null;   // ★ 唯一门禁
  let out = '';
  for (let i = 0; i < 5; i++) {
    const p = decryptFragment(fragments[i].cipher, fragments[i].key || masterKey, SEALS[i].id, fragments[i].codec);
    if (p === null) return null;
    out += p;
  }
  return out;
}
function decryptFragment(cipher, masterKey, sealId, codecName) {
  const bytes = CODECS[codecName].dec(cipher);
  const key = keystream(masterKey + '::' + sealId, Math.max(0x20, bytes.length));
  return new TextDecoder('utf-8', { fatal: true }).decode(transform(bytes, key, codecName, true));
}
```

- `keystream(keyStr, n)` = 逐 32 字节块 `SHA256(keyStr ‖ uint32be(blockIndex))` 拼接（自实现 SHA-256，标准常量表）。
- `transform` = 与 keystream 异或（对称，故 `dec` 与加密同一函数）。
- 数据来源（页面原文）：
  ```js
  const KOI_RECORD_CFG = { fragments: KOI_RECORD.SEALS.map(seal =>
      JSON.parse(document.querySelector('[data-eye="' + seal.id + '"]').textContent)) };
  ```
  即五片密文就**明文躺在 HTML 的 `<script type="application/json" data-eye="Sx">` 里**，各自带 `key` 与 `codec`。
- 结算路径 `showResult()` → `KOI_RECORD.evalSeals(sealStats(played))` → `assembleRecord(seals, '', KOI_RECORD_CFG.fragments)` → `writeSignature(record)`。
  注意 `masterKey` 实参是空串 `''`，每片用自己的 `key`。

## 3. 解

`data-eye` 五片（从 HTML 原样抽出，见 `out/fragments.json`）：

| 封印 | codec | cipher | 解密片段 |
|---|---|---|---|
| S1 第三の目・閉 | b64 | `EtV5VyU=` | `susct` |
| S2 無意識の帳 | rev64 | `/WYFziM=` | `f{RhY` |
| S3 薔薇の茨 | hex | `38118ee760` | `THM27` |
| S4 哈德曼の鏡 | tok | `un1m.-To=` | `4090e` |
| S5 イドの解放 | dots | `9:0bme.0u8t.0unp.0c83.0xz4` | `c8165b8d}` |

拼起来 = **`susctf{RhYTHM274090ec8165b8d}`**

复跑：`node solve.mjs`（脚本把 `out/koi_record.js` —— 即从 HTML 正则抽出的 `KOI_RECORD` 模块原文 —— 直接 `require` 回来调用，
所以 5 种自定义 codec 与 keystream 都是**页面自己的实现**，不是我重写的）。

反向对照（证明封印真是判据）：把任一枚 `opened` 置 false → `assembleRecord` 返回 `null`。

## 4. 证据

- `out/solve.txt` —— 离线复跑原始输出（逐片明文 + evalSeals + assembleRecord + null 对照）
- `out/page_reveal_result.txt` —— 真实页面上下文（CDP 9340，`http://127.0.0.1:18089/`）执行同一模块并写回页面 DOM：
  `{"seals":["S1=true",...,"S5=true"],"record":"susctf{RhYTHM274090ec8165b8d}","domText":"susctf{RhYTHM274090ec8165b8d}"}`
- `out/page_reveal.png` —— 页面渲染出「薔薇の記録」的截图
- `out/index.html`、`out/fragments.json`、`out/koi_record.js` —— 站点与模块原文（离线可复算）

## 5. 踩坑记录

- `KOI_RECORD` 在整个页面脚本的 IIFE 里，**不是 `window` 全局** → 页面上下文直接 `eval("KOI_RECORD...")` 报
  `ReferenceError: KOI_RECORD is not defined`。绕法：把 `const KOI_RECORD=((()=>{...})());` 这段**原文抽出来**，
  改 `const` 为 `window.__KOI` 再注回页面（或直接在 Node 里跑）——不要试图重写它。
- `cdp2.mjs` 里 `ws.close()` 的关闭握手不返回会让 node 进程挂住（表现为"命令跑完却卡住"）→ 显式 `process.exit(0)`。
- 隧道 ~1.4 s/请求：本题**只需要 `GET /` 一个请求**（全内联单文件），所以隧道延迟完全不是瓶颈。
