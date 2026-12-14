# -*- coding: utf-8 -*-
"""recon: 零 payload 轻量侦查(v2 agent 层的 R0)。

不对目标注入任何攻击载荷: 只爬取/读公开面, 秒级出结构化攻击面地图,
供主控 agent(Pi)分析场景、排序假设、决定 attack 哪个模块哪个点。

请求量级(全部走 Ctx/Http, 受 req_budget 硬约束):
  基线 1 + 爬取 ≤8 页 + JS 资产 ≤6 + RECON_PATHS 27 + 正文点名归档 ≤5
  ≈ 47 发; 归档解包/打分/表单提取全部纯本地。

与 read 模块的关系: read 的 _probe_paths 是 ~298 发的路径矩阵深挖,
recon 只打精选 27 发 + 正文点名优先(实战里源码泄露的主要入口);
要穷尽面时 agent 再调 read 全量兜底。
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse

from .config import Config
from .ctx import Ctx
from .htmlparse import (COMMENT_RE, HREF_RE, TOKEN_RE,
                        discover_params_all, parse_forms)

JS_URL_RE = re.compile(r"\.js(?:[?#]|$)", re.I)
from .wordlists import RECON_PATHS

MAX_PAGES = 8          # 爬取页数上限(首页之外再爬 7 页)
MAX_JS = 6             # JS 资产抓取上限
MAX_NAMED_ARCHIVES = 5  # 正文点名归档探测上限
ARCHIVE_NAME_RE = re.compile(
    r"(?<![\w./])([\w.-]{2,40}\.(?:zip|tar\.gz|tgz|rar|7z|tar))(?![\w])", re.I)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


@dataclass
class ReconReport:
    """一次侦查的攻击面地图(全部可 to_dict/to_json 序列化)。"""
    target: str
    ok: bool = False
    duration: float = 0.0
    requests: int = 0                      # 实发请求数
    error: str = ""
    pages: List[Dict] = field(default_factory=list)          # {url,status,bytes,title}
    endpoints: List[str] = field(default_factory=list)       # 同源链接去重
    hints: List[str] = field(default_factory=list)           # 注释/robots 点名的路径词
    forms: List[Dict] = field(default_factory=list)          # {action,method,enctype,fields,file_field,page}
    params: List[Dict] = field(default_factory=list)         # {param,url}
    js_assets: List[Dict] = field(default_factory=list)      # {url,status,bytes,hits}
    files_found: List[Dict] = field(default_factory=list)    # RECON_PATHS/点名 命中 {url,status,bytes}
    archives: List[Dict] = field(default_factory=list)       # {url,status,bytes,entries,unpacked}
    sources_found: List[Dict] = field(default_factory=list)  # {name,chars} 入库源码
    auth: Dict = field(default_factory=dict)                 # {login_form,register_form,disclosed_creds}
    tech: Dict = field(default_factory=dict)                 # {server,powered_by,markers}
    scores: Dict[str, int] = field(default_factory=dict)     # 模块兴趣分(profile_target)
    flags: List[Dict] = field(default_factory=list)          # {flag,where}
    cookie: str = ""

    def to_dict(self) -> Dict:
        return {
            "version": "2.0.0", "kind": "recon",
            "target": self.target, "ok": self.ok,
            "duration": round(self.duration, 3), "requests": self.requests,
            "error": self.error,
            "pages": self.pages, "endpoints": self.endpoints,
            "hints": self.hints, "forms": self.forms, "params": self.params,
            "js_assets": self.js_assets, "files_found": self.files_found,
            "archives": self.archives, "sources_found": self.sources_found,
            "auth": self.auth, "tech": self.tech, "scores": self.scores,
            "flags": self.flags, "cookie": self.cookie,
        }

    def to_json(self) -> str:
        import json
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)

    def write_dump(self, dir_path: str, sources: Optional[Dict[str, str]] = None) -> str:
        """落盘协议: <dir>/recon.json + <dir>/sources/<名字>(源码全文)。

        sources 一般传 ctx.sources(run_recon 收集的语料); 缺省只落 recon.json。
        """
        import io
        import os
        os.makedirs(dir_path, exist_ok=True)
        with io.open(os.path.join(dir_path, "recon.json"), "w",
                     encoding="utf-8") as fp:
            fp.write(self.to_json())
        if sources:
            src_dir = os.path.join(dir_path, "sources")
            os.makedirs(src_dir, exist_ok=True)
            for name, text in sources.items():
                safe = re.sub(r"[^\w.\-/]", "_", name).lstrip("/") or "src"
                path = os.path.join(src_dir, safe)
                parent = os.path.dirname(path)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with io.open(path, "w", encoding="utf-8") as fp:
                    fp.write(text)
        return dir_path


def _same_origin(base: str, url: str) -> bool:
    a, b = urlparse(base), urlparse(url)
    return (a.scheme, a.netloc) == (b.scheme, b.netloc)


def _norm_page_urls(base: str, html: str) -> List[str]:
    out, seen = [], set()
    for m in HREF_RE.finditer(html or ""):
        u = urljoin(base, m.group(1))
        if _same_origin(base, u) and u not in seen:
            seen.add(u)
            out.append(u)
    return out


def _title(html: str) -> str:
    m = TITLE_RE.search(html or "")
    return re.sub(r"\s+", " ", m.group(1)).strip()[:80] if m else ""


def run_recon(ctx: Ctx) -> ReconReport:
    """对 ctx.cfg.url 执行轻量侦查(复用传入 Ctx 的 Http/预算/事件)。"""
    from .engine import profile_target      # 延迟导入避免环
    from .sourceutils import unpack_archive

    t0 = time.time()
    rep = ReconReport(target=ctx.cfg.url)
    home = ctx.cached(ctx.cfg.url)
    if home is None:
        rep.error = "目标不可达"
        rep.duration = time.time() - t0
        _finish(ctx, rep)
        return rep
    rep.ok = True
    home_html = home.text or ""
    ctx.feed(home_html, "首页")               # flag 识别(直读面命中即记录)
    rep.pages.append({"url": ctx.cfg.url, "status": home.status_code,
                      "bytes": len(home.content or b""), "title": _title(home_html)})
    # 已知题指纹: 同题重部署(旧赛题换容器)直接命中打法, 省掉盲扫
    try:
        from .known import check_known
        kh = check_known(ctx, _title(home_html),
                         home.headers.get("Server") or "", home_html)
        if kh:
            rep.hints.insert(0, kh)
    except Exception:
        pass   # 指纹库是增益不是依赖, 任何异常不拖累侦查主流程

    # ── 1. 爬取(BFS ≤ MAX_PAGES, 同源 html 页; .js 资产单独收集) ──
    js_urls: List[str] = []
    visited, queue = {ctx.cfg.url}, _norm_page_urls(ctx.cfg.url, home_html)
    page_htmls = [(ctx.cfg.url, home_html)]
    while queue and len(visited) < 1 + MAX_PAGES:
        u = queue.pop(0)
        if u in visited or not _same_origin(ctx.cfg.url, u):
            continue
        low = u.lower().split("?")[0]
        if JS_URL_RE.search(u):
            if u not in js_urls and len(js_urls) < MAX_JS:
                js_urls.append(u)
            continue
        if re.search(r"\.(css|png|jpe?g|gif|ico|svg|woff2?|ttf|eot|mp4|mp3)"
                     r"(?:[?#]|$)", low):
            continue
        visited.add(u)
        r = ctx.cached(u)
        if r is None or r.status_code != 200 or not r.text:
            continue
        html = r.text
        page_htmls.append((u, html))
        rep.pages.append({"url": u, "status": r.status_code,
                          "bytes": len(r.content or b""), "title": _title(html)})
        ctx.feed(html, u)
        for link in _norm_page_urls(u, html):
            if JS_URL_RE.search(link):
                if link not in js_urls and len(js_urls) < MAX_JS:
                    js_urls.append(link)
            elif link not in queue:
                queue.append(link)

    # ── 2. 端点/提示词(注释 token + robots Disallow) ──
    for url_page, html in page_htmls:
        for cm in COMMENT_RE.finditer(html):
            for tk in TOKEN_RE.finditer(cm.group(1)):
                p = "/" + tk.group(0).lstrip("/")
                if p not in rep.hints:
                    rep.hints.append(p)
        for param, sample in discover_params_all(html, url_page):
            if {"param": param, "url": sample} not in rep.params:
                rep.params.append({"param": param, "url": sample})
        for f in parse_forms(html, url_page):
            rep.forms.append({
                "action": f.action, "method": f.method, "enctype": f.enctype,
                "fields": dict(f.fields), "file_field": f.file_field,
                "page": url_page})
    rr = ctx.cached(urljoin(ctx.cfg.url, "/robots.txt"))
    if rr is not None and rr.status_code == 200 and rr.text:
        ctx.feed(rr.text, "robots.txt")
        for m in re.finditer(r"Disallow:\s*(\S+)", rr.text, re.I):
            p = m.group(1)
            if p not in rep.hints and p != "/":
                rep.hints.append(p)

    # ── 3. JS 资产抓取(flag 常硬编码在前端, 2048 类题的教训) ──
    for ju in js_urls:
        r = ctx.get(ju)
        if r is None or r.status_code != 200 or not r.text:
            rep.js_assets.append({"url": ju, "status":
                                  getattr(r, "status_code", 0), "bytes": 0,
                                  "hits": []})
            continue
        ctx.feed(r.text, ju)                  # JS 里的 flag 照常识别
        hits = []
        for tk in TOKEN_RE.finditer(r.text):
            if tk.group(0) not in hits:
                hits.append(tk.group(0))
        rep.js_assets.append({"url": ju, "status": r.status_code,
                              "bytes": len(r.content or b""), "hits": hits[:12]})

    # ── 4. 路径面: 正文点名归档优先 + RECON_PATHS 精选 ──
    probe_urls: List[str] = []
    for m in ARCHIVE_NAME_RE.finditer(home_html):
        p = "/" + m.group(1).lstrip("/")
        u = urljoin(ctx.cfg.url, p)
        if u not in probe_urls and len(probe_urls) < MAX_NAMED_ARCHIVES + len(RECON_PATHS):
            probe_urls.append(u)
    for p in RECON_PATHS:
        u = urljoin(ctx.cfg.url, p)
        if u not in probe_urls:
            probe_urls.append(u)
    for u, r in ctx.http.parallel_get(probe_urls):
        if r is None or r.status_code != 200 or not r.content:
            continue
        entry = {"url": u, "status": r.status_code,
                 "bytes": len(r.content or b"")}
        if re.search(r"\.(?:zip|tar\.gz|tgz|rar|7z|tar)(?:[?#]|$)", u, re.I):
            entry["entries"] = 0
            entry["unpacked"] = False
            try:                              # 纯本地解包, 失败不影响侦查
                items = unpack_archive(u, r.content)
                entry["entries"] = len(items)
                entry["unpacked"] = True
                for name, blob in items:
                    ctx.add_source(name, blob.decode("utf-8", "replace"))
                ctx.feed(r.text or "", u)
            except Exception:
                pass
            rep.archives.append(entry)
        else:
            rep.files_found.append(entry)
            ctx.feed(r.text or "", u)          # flag.txt/robots/源码备份类

    # ── 5. 认证墙 + 6. 技术指纹 ──
    from .modules.auth import CREDS_HINT_RE
    login_hit = next((f for f in rep.forms
                      if any(k for k in f["fields"]
                             if k.lower() in ("password", "passwd", "pwd"))
                      or "password" in (f["action"] + f["page"]).lower()), None)
    reg_hit = next((f for f in rep.forms
                    if re.search(r"regis|注册|signup", f["action"] + f["page"], re.I)), None)
    creds = [f"{m.group(1)}:{m.group(2)}"
             for m in CREDS_HINT_RE.finditer(home_html)][:6]
    rep.auth = {"login_form": bool(login_hit), "register_form": bool(reg_hit),
                "disclosed_creds": creds}
    srv = getattr(home, "headers", None)
    def _h(name):
        try:
            return (srv or {}).get(name, "") or ""
        except Exception:
            return ""
    powered_by = _h("X-Powered-By")
    markers = []
    blob = home_html
    if re.search(r"<\?php", blob) or re.match(r"PHP/", powered_by, re.I):
        markers.append("php")
    if re.search(r"jinja2|werkzeug|flask", blob, re.I):
        markers.append("jinja/flask")
    if re.search(r"thinkphp", blob, re.I):
        markers.append("thinkphp")
    if re.search(r"whitelabel error page", blob, re.I):
        markers.append("spring")
    if re.search(r"express|node\.js", blob, re.I):
        markers.append("node/express")
    rep.tech = {"server": _h("Server"),
                "powered_by": powered_by, "markers": markers}

    # ── 7. 模块兴趣分(复用引擎特征表, 纯本地) ──
    rep.scores = profile_target(ctx)
    rep.duration = time.time() - t0
    _finish(ctx, rep)
    return rep


def _finish(ctx: Ctx, rep: ReconReport) -> None:
    rep.flags = [{"flag": f, "where": w} for f, w in ctx.flags]
    rep.cookie = "; ".join(f"{k}={v}" for k, v in _merged_cookies(ctx).items())
    rep.requests = ctx.http.spent()
    rep.sources_found = [{"name": n, "chars": len(t)}
                         for n, t in ctx.sources.items()]


def _merged_cookies(ctx: Ctx) -> Dict[str, str]:
    """cfg.cookie(含外部带入) + 当前会话 jar 合并快照。"""
    out = dict(ctx.cfg.cookie_dict)
    try:
        out.update(ctx.http.jar())
    except Exception:
        pass
    return out


def recon(url: str,
          cookie: str = "",
          headers: Optional[dict] = None,
          proxy: str = "",
          timeout: float = 10.0,
          threads: int = 6,
          flag_strict: str = "normal",
          flag_heads: Optional[List[str]] = None,
          req_budget: int = 80,
          dump: str = "",
          sink=None) -> ReconReport:
    """编程入口: 秒级侦查, 返回 ReconReport。dump 非空时同时落盘。"""
    cfg = Config(
        url=url if url.startswith("http") else "http://" + url,
        modules=[], cookie=cookie, headers=dict(headers or {}),
        proxy=proxy, timeout=timeout, threads=threads,
        flag_strict=flag_strict, flag_heads=list(flag_heads or []),
        req_budget=req_budget,
        verbose=False, log_silent=sink is None, log_sink=sink,
    )
    ctx = Ctx(cfg)
    rep = run_recon(ctx)
    if dump:
        rep.write_dump(dump, sources=ctx.sources)
    return rep
