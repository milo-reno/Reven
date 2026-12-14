"""已知题指纹库：同题重部署的秒级命中通道。

思路参考 WoolongPechs/sidera 的 oneshot/known.py（无 LICENSE，独立重写）。
CTF 出题方常把旧赛题换容器重部署：解出第一次后把首页指纹（title/Server/正文 token）
和打法 note 存库，再遇到同型题 recon 一抓就命中，省掉盲扫时间。

与 bundle 的 bb.mjs（死路黑板）互补：一个记死路，一个记活路。
"""
from __future__ import annotations

import difflib
import json
import re
from pathlib import Path

# 通用标题不构成指纹（login/index/blog 满天飞），命中也只记弱分
_GENERIC_TITLES = {
    "login", "home", "index", "test", "blog", "welcome", "admin", "homepage",
    "untitled", "dashboard", "main", "hello", "ctf", "web", "upload", "search",
    "404 not found", "challenge",
}
_STOP = set("""the a an and or of to in for on with is are be by at as it this that from
you your we our not no yes can will would should if else then when what which who how
html http https www com index page site web app application server request response
here click login logout register sign home main body head title content data user users
name password submit button input form table div span class style script css font text
all one two new old get set put post delete true false null none out about more other""".split())

_MINI_GENERIC = {"flag", "submit", "name", "password", "username"}  # 泛词不进 token


def page_sig(title: str, server: str, html: str) -> dict:
    """从页面提取指纹：标题 + Server 头 + 区别性 token。"""
    tokens: list[str] = []
    seen: set[str] = set()

    def push(w: str, minlen: int) -> None:
        w = w.lower()
        if len(w) >= minlen and w not in seen and w not in _STOP and w not in _MINI_GENERIC:
            seen.add(w)
            tokens.append(w)

    for m in re.finditer(r"<h[12][^>]*>(.*?)</h[12]>", html or "", re.I | re.S):
        for w in re.findall(r"[A-Za-z][A-Za-z0-9_']{3,19}", m.group(1)):
            push(w, 4)
    text = re.sub(r"<[^>]+>", " ", html or "")
    for w in re.findall(r"[A-Za-z][A-Za-z0-9_']{4,19}", text):
        push(w, 5)
    return {
        "title": re.sub(r"\s+", " ", (title or "").strip()).lower()[:80],
        "server": (server or "").strip().lower()[:60],
        "tokens": tokens[:40],
    }


def match_sig(sig: dict, db: list[dict]) -> tuple[dict, int, str] | None:
    """打分：标题强信号 + Server + token 重叠；≥4 分命中。"""
    best = None
    t = sig.get("title", "")
    srv = sig.get("server", "")
    toks = set(sig.get("tokens", []))
    generic = t in _GENERIC_TITLES
    for e in db:
        esig = e.get("sig") or {}
        score, why = 0, []
        et = esig.get("title", "")
        if t and et and len(et) >= 5 and not generic:
            if t == et:
                score += 4
                why.append("标题一致")
            else:
                r = difflib.SequenceMatcher(None, t, et).ratio()
                if r >= 0.75:
                    score += 3
                    why.append(f"标题相似{r:.0%}")
                elif (et in t or t in et) and min(len(t), len(et)) >= 6:
                    score += 3
                    why.append("标题包含")
        if srv and esig.get("server") and srv == esig["server"]:
            score += 1
            why.append("Server一致")
        ov = toks & set(esig.get("tokens", []))
        if score > 0:
            if len(ov) >= 3:
                score += 2
                why.append(f"token重叠{len(ov)}")
        elif len(ov) >= 8:  # 整站同构本身就是指纹
            score += 4
            why.append(f"整站token重叠{len(ov)}")
        if score >= 4 and (best is None or score > best[1]):
            best = (e, score, "+".join(why))
    return best


class KnownDB:
    """指纹库：<workspace>/_known_db.json。"""

    def __init__(self, path: Path):
        self.path = path
        self._cache: list[dict] | None = None

    def load(self) -> list[dict]:
        if self._cache is None:
            try:
                self._cache = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                self._cache = []
        return self._cache

    def add(self, name: str, sig: dict, note: str, url: str = "") -> None:
        db = self.load()
        for e in db:
            if e.get("name") == name:
                e.update({"sig": sig, "note": note, "url": url})
                break
        else:
            db.append({"name": name, "sig": sig, "note": note, "url": url})
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(db, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(self.path)
        self._cache = db

    def check(self, sig: dict) -> str | None:
        db = self.load()
        if not db:
            return None
        hit = match_sig(sig, db)
        if not hit:
            return None
        entry, score, why = hit
        note = (entry.get("note") or "").strip().replace("\n", " ")[:400]
        return f"已知题指纹命中：与 {entry.get('name', '?')} 同型（{why}, score={score}）—— {note}"


# ---------- 页面指纹抓取（受控浏览器，经 cdp_eval） ----------
_SIG_JS = (
    "JSON.stringify({title:document.title,"
    "server:'',"
    "html:(document.body?document.body.innerHTML.slice(0,60000):'')})"
)


def fetch_sig_via_browser(browser, url: str) -> dict | None:
    """在受控浏览器打开 url 并抓指纹（title + 正文 token）。失败返回 None。"""
    import subprocess
    try:
        browser.open_url(url)
        import time
        time.sleep(3)
        script = Path(__file__).resolve().parent.parent / "tools" / "cdp_eval.mjs"
        p = subprocess.run(["node", str(script), browser.base, _SIG_JS],
                           capture_output=True, text=True, timeout=20,
                           encoding="utf-8", errors="replace")
        data = json.loads(p.stdout.strip() or "{}")
        return page_sig(data.get("title", ""), data.get("server", ""), data.get("html", ""))
    except Exception:
        return None
