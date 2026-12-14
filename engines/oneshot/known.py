# -*- coding: utf-8 -*-
"""已知题指纹库: 同题重部署的秒级命中通道。

CTF 出题方常把旧赛题重部署(换容器换 flag 不换页面)。第一次解出时把
首页签名+打法存进指纹库, 再遇到同型题 recon 首页一抓就能直接命中——
省掉 30 分钟级盲扫, agent 直接按 note 里的打法走。

数据: data/known.json, 条目 {name, sig:{title,server,tokens}, note}
读取优先级: $ONESHOT_KNOWN_DB > 源码包路径(跨 run 共享, 回写目标) > 包内副本
"""

from __future__ import annotations

import difflib
import json
import os
import re
from typing import Dict, List, Optional, Tuple

# 通用标题: 单独出现不构成指纹(blog/login 之类满天飞), 命中也只记弱分
GENERIC_TITLES = {
    "login", "home", "index", "test", "blog", "welcome", "admin",
    "homepage", "untitled", "dashboard", "main", "hello", "ctf",
    "web", "upload", "search", "404 not found", "justctf", "challenge",
}

_STOP = set("""the a an and or of to in for on with is are be by at as it this that from
you your we our not no yes can will would should if else then when what which who how
html http https www com index page site web app application server request response
here click login logout register sign home main body head title content data user users
name password submit button input form table div span class style script css font text
all one two new old get set put post delete true false null none out about more other
""".split())


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").strip()).lower()


def page_sig(title: str, server: str, html: str) -> Dict:
    """从首页提取指纹: 标题 + Server 头 + 正文区别性 token。"""
    tokens: List[str] = []
    seen = set()
    # 可见文本粗取: 去标签后的词 + h1/h2/strong 短语(短语往往就是应用名)
    text = re.sub(r"<[^>]+>", " ", html or "")
    for m in re.finditer(r"<h[12][^>]*>(.*?)</h[12]>", html or "", re.I | re.S):
        for w in re.findall(r"[A-Za-z][A-Za-z0-9_']{3,19}", m.group(1)):
            w = w.lower()
            if w not in seen and w not in _STOP:
                seen.add(w)
                tokens.append(w)
    for w in re.findall(r"[A-Za-z][A-Za-z0-9_']{4,19}", text):
        w = w.lower()
        if w not in seen and w not in _STOP:
            seen.add(w)
            tokens.append(w)
    return {
        "title": _norm(title)[:80],
        "server": _norm(server)[:60],
        "tokens": tokens[:40],
    }


# 指纹库路径: 源码包(回写目标, 跨 run 共享) > 包内副本(模板拷贝时冻结的快照)
_PACKAGE_DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "known.json")
_SOURCE_DB = "/home/13TWL/ctf-agent/Agent/OneShot/oneshot/data/known.json"


def db_paths() -> List[str]:
    paths = []
    env = os.environ.get("ONESHOT_KNOWN_DB")
    if env:
        paths.append(env)
    if _SOURCE_DB != _PACKAGE_DB:
        paths.append(_SOURCE_DB)
    paths.append(_PACKAGE_DB)
    return paths


def load_db() -> List[Dict]:
    best: List[Dict] = []
    for p in db_paths():
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list) and data:
                best = data
                break
        except (OSError, ValueError):
            continue
    return best


def write_db(entries: List[Dict]) -> Optional[str]:
    """回写: 优先源码包路径(下次派发的模板拷贝自带), 不可写退回包内路径。"""
    for p in [os.environ.get("ONESHOT_KNOWN_DB") or _SOURCE_DB, _PACKAGE_DB]:
        if not p:
            continue
        try:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            tmp = p + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(entries, f, ensure_ascii=False, indent=1)
            os.replace(tmp, p)
            return p
        except OSError:
            continue
    return None


def match_sig(sig: Dict, db: List[Dict]) -> Optional[Tuple[Dict, int, str]]:
    """打分: 标题强信号 + Server + token 重叠。≥4 分才算命中。"""
    best = None
    t, srv, toks = sig.get("title", ""), sig.get("server", ""), set(sig.get("tokens", []))
    generic = t in GENERIC_TITLES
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
        # token 单独不构成命中(通用词碰撞), 只在标题已有信号时加成;
        # 但重叠特别多(≥8)时例外——整站同构本身就是指纹
        if score > 0:
            if len(ov) >= 3:
                score += 2
                why.append(f"token重叠{len(ov)}")
        elif len(ov) >= 8:
            score += 4
            why.append(f"整站token重叠{len(ov)}")
        if score >= 4 and (best is None or score > best[1]):
            best = (e, score, "+".join(why))
    return best


def check_known(ctx, title: str, server: str, html: str) -> Optional[str]:
    """recon 钩子: 命中返回提示行(塞进 rep.hints 首位), 未命中返回 None。"""
    db = load_db()
    if not db:
        return None
    sig = page_sig(title, server, html)
    hit = match_sig(sig, db)
    if not hit:
        return None
    entry, score, why = hit
    note = (entry.get("note") or "").strip().replace("\n", " ")[:400]
    hint = f"已知题指纹命中: 与 {entry.get('name','?')} 同型 ({why}, score={score}) — {note}"
    try:
        ctx.add_finding("recon", "known_match", hint, key=f"known:{entry.get('name')}")
    except Exception:
        pass
    return hint
