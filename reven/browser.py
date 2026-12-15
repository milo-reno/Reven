"""浏览器管理：ctf.mjs 是 CDP 浏览器驱动，前置条件 = 受控 Chromium（调试端口）在线 + 平台登录态。

本模块负责：探测/拉起受控浏览器（Edge 兜底，Chrome 缺失时）、doctor 自检。
9222 被无关 App 占用是实测坑（com.sunrun.shell WebView），所以 reven 默认用 9335 并以
CTF_CDP 环境变量传给 ctf.mjs（ctf.mjs 已支持该覆盖）。
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.request
from pathlib import Path

from .config import Config

CHROME_CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    str(Path(os.environ.get("LOCALAPPDATA", "")) / "Google/Chrome/Application/chrome.exe"),
]
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
PROFILE = Path.home() / ".dsh" / "mcp-chrome"
COOKIE_FILE = Path.home() / ".dsh" / "ctf-cookies.json"


def cdp_probe(url: str, timeout: float = 2.0) -> dict | None:
    """CDP /json/version 探测；不在线返回 None。"""
    try:
        with urllib.request.urlopen(url + "/json/version", timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None


def find_browser() -> str | None:
    env = os.environ.get("CTF_BROWSER_PATH")
    if env and Path(env).exists():
        return env
    for p in CHROME_CANDIDATES:
        if Path(p).exists():
            return p
    if Path(EDGE).exists():
        return EDGE
    return None


class BrowserManager:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.port = cfg.cdp_port
        self.base = f"http://127.0.0.1:{self.port}"
        self._proc: subprocess.Popen | None = None

    def alive(self) -> bool:
        return cdp_probe(self.base) is not None

    def open_url(self, url: str | None = None) -> dict:
        """在受控浏览器里开一个新 tab（可选导航到 url），供用户登录平台。"""
        info = cdp_probe(self.base)
        if not info:
            self.ensure()
        # Chromium CDP：PUT /json/new?<url> 开新 tab
        target = url or "about:blank"
        try:
            req = urllib.request.Request(self.base + "/json/new?" + target, method="PUT")
            with urllib.request.urlopen(req, timeout=5) as r:
                tab = json.loads(r.read().decode("utf-8", "replace"))
            return {"cdp": self.base, "tab": tab.get("id", "?"), "url": target}
        except Exception:
            # 老版本 CDP 用 GET /json/new
            with urllib.request.urlopen(self.base + "/json/new?" + target, timeout=5) as r:
                tab = json.loads(r.read().decode("utf-8", "replace"))
            return {"cdp": self.base, "tab": tab.get("id", "?"), "url": target}

    def ensure(self, wait_s: float = 25.0) -> dict:
        """保证受控浏览器在线。返回 {cdp, started, browser}。"""
        info = cdp_probe(self.base)
        if info:
            return {"cdp": self.base, "started": False, "browser": info.get("Browser", "?")}
        exe = find_browser()
        if not exe:
            raise RuntimeError("找不到 Chrome/Edge；设 CTF_BROWSER_PATH 指向浏览器 exe")
        PROFILE.mkdir(parents=True, exist_ok=True)
        argv = [
            exe,
            f"--remote-debugging-port={self.port}",
            f"--user-data-dir={PROFILE}",
            "--no-first-run", "--no-default-browser-check",
            # 禁后台节流/标签睡眠（Edge 后台冻结会让 CDP evaluate 卡死——实测坑）
            "--disable-features=CalculateNativeWinOcclusion,msSleepingTabs,msEdgeSleepingTabs,SleepingTabs,IntensiveWakeUpThrottling",
            "--disable-renderer-backgrounding",
            "--disable-background-timer-throttling",
            "--disable-backgrounding-occluded-windows",
            "--disable-ipc-flooding-protection",
            "--window-size=1380,900",
            "about:blank",
        ]
        self._proc = subprocess.Popen(
            argv,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP,
            close_fds=True,
        )
        t0 = time.time()
        while time.time() - t0 < wait_s:
            if cdp_probe(self.base):
                return {"cdp": self.base, "started": True, "browser": f"{Path(exe).name} (profile {PROFILE.name})"}
            time.sleep(0.5)
        raise RuntimeError(f"浏览器起不来（{exe} @ {self.base}）")

    # ---------- 自检 ----------
    def doctor(self) -> dict:
        """环境四检：浏览器 / 页面 target / 登录 cookie 备份 / ctf.mjs。"""
        checks: dict = {}
        info = cdp_probe(self.base)
        checks["browser"] = {"ok": bool(info), "detail": info.get("Browser") if info else f"{self.base} 不在线"}
        pages = []
        if info:
            try:
                with urllib.request.urlopen(self.base + "/json/list", timeout=2) as r:
                    pages = [t.get("title", "") for t in json.loads(r.read().decode()) if t.get("type") == "page"]
            except Exception:
                pass
        checks["pages"] = {"ok": bool(pages), "detail": ", ".join(pages[:5]) or "无 page target"}
        ck = None
        try:
            ck = json.loads(COOKIE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
        n = len(ck.get("cookies", [])) if ck else 0
        checks["cookie_backup"] = {"ok": n > 0, "detail": f"{n} 条 @ {ck.get('at', '?')}" if ck else f"无 {COOKIE_FILE}"}
        checks["ctf_mjs"] = {"ok": self.cfg.ctf_mjs.exists(), "detail": str(self.cfg.ctf_mjs)}
        checks["mode_bin"] = {"ok": (self.cfg.mode_root / "bin").exists(), "detail": str(self.cfg.mode_root / "bin")}
        return checks

    def check_login(self, url: str) -> dict:
        """备份 cookie 并返回登录判定（幂等）。ctf.mjs login 输出 {url, cookies, ok}。"""
        argv = ["node", str(self.cfg.ctf_mjs), "login"]
        p = subprocess.run(argv, capture_output=True, text=True, timeout=60,
                           encoding="utf-8", errors="replace",
                           env={**os.environ, "CTF_CDP": self.base})
        out = p.stdout.strip()
        data: dict = {}
        try:
            # 取最后一个 JSON 对象
            decoder = json.JSONDecoder()
            i = out.rfind("}")
            while i != -1:
                try:
                    start = out.rfind("{", 0, i + 1)
                    data = decoder.raw_decode(out[start:i + 1])[0] if start != -1 else {}
                    break
                except json.JSONDecodeError:
                    i = out.rfind("}", 0, i)
        except Exception:
            pass
        return {
            "ok": bool(data.get("ok")),
            "cookies": data.get("cookies", 0),
            "url": data.get("url", url),
            "raw": out[-300:] if not data else "",
        }

    def shot_b64(self) -> str:
        """受控浏览器当前画面截图（base64 png），tools/cdp_shot.mjs 实现。"""
        script = Path(__file__).resolve().parent.parent / "tools" / "cdp_shot.mjs"
        p = subprocess.run(["node", str(script), self.base], capture_output=True, text=True,
                           timeout=15, encoding="utf-8", errors="replace")
        out = p.stdout.strip()
        if not out or p.returncode != 0:
            raise RuntimeError(f"截图失败: {p.stderr.strip()[:200]}")
        return out

    def login_probe(self, url: str, deep: bool = True) -> dict:
        """通用登录预检。

        ctf.mjs 的 loginState 只认 nssctf.cn 域 cookie，对其他平台恒报未登录，
        所以用「页面是否被重定向到 login/signin」判定。部分平台（如 NSSCTF）
        列表页游客可看、题目详情页才要登录——deep=True 会抽第一个链接做二跳检查。
        """
        self.open_url(url)
        time.sleep(4)
        script = Path(__file__).resolve().parent.parent / "tools" / "cdp_eval.mjs"

        def ev(expr: str) -> str:
            p = subprocess.run(
                ["node", str(script), self.base, expr],
                capture_output=True, text=True, timeout=20,
                encoding="utf-8", errors="replace",
            )
            return p.stdout.strip()

        def page_info() -> dict:
            try:
                return json.loads(ev("JSON.stringify({url:location.href,title:document.title})") or "{}")
            except json.JSONDecodeError:
                return {}

        info = page_info()
        bad = self._on_login(info)
        deep_url = ""
        if not bad and deep:
            # 抽「同源 + 含数字 id」的链接（题目 URL 惯例 /problem/689、/challenges/123），
            # 避开 /about/vip 这类游客可访问的导航页
            first = ev(
                "(function(){var as=[].slice.call(document.querySelectorAll('a[href]'));"
                "var h=as.map(function(a){return a.getAttribute('href')||''})"
                ".find(function(h){return /\\d{2,}/.test(h)});"
                "return h?new URL(h,location.origin).href:''})()"
            )
            if first and first.startswith("http") and "javascript:" not in first:
                deep_url = first
                ev(f"location.href={json.dumps(first)}")
                time.sleep(4)
                info2 = page_info()
                if self._on_login(info2):
                    return {"url": info2.get("url", ""), "title": info2.get("title", ""),
                            "on_login_page": True, "logged_in_hint": False,
                            "deep_check": deep_url, "list_url": url}
        return {"url": info.get("url", url), "title": info.get("title", ""),
                "on_login_page": bad, "logged_in_hint": not bad, "deep_check": deep_url}

    @staticmethod
    def _on_login(info: dict) -> bool:
        import re
        u = str(info.get("url", ""))
        t = str(info.get("title", ""))
        return bool(re.search(r"login|signin|sign-in|auth", u, re.I)) or bool(re.search(r"登录|登入|请先登录", t))

    def login_hint(self) -> str:
        return (
            f"登录流程：① 确保受控浏览器在线（已自动拉起，端口 {self.port}）"
            f" ② 在弹出的浏览器里打开目标平台并登录"
            f" ③ 跑 `node {self.cfg.ctf_mjs} login` 备份 cookie（ctf.mjs 拉题时会自动恢复）"
            " ④ 回控制台重新开始。"
        )
