"""flag 提取与质量门（防误报优先，三档严格度）。

设计思路参考 WoolongPechs/sidera 的 oneshot/flags.py（无 LICENSE，此处为按思路重写的独立实现）：
  - loose  : 任意 word{...} 都收（前缀黑名单过滤），格式诡异时的逃生门
  - normal : 默认 —— 信任头宽匹配；未知头要求 body 像生成值（token 形 + 含数字/分隔符/uuid/hex）
  - strict : 只认信任头

配合编排层的双保险：solver 自报 flag 先过本模块质量门，再到 flagcheck_runner 五检，最后以平台判定为准。
"""
from __future__ import annotations

import base64
import re

# 内置信任头：flag/ctf 系通用头 + 常见赛事家族头
TRUSTED_HEADS = ["flag", "ctf", "ctf2", "dasctf", "key", "fl4g", "f14g",
                 "nssctf", "susctf", "h3ctf", "iscc", "ciscn", "actf", "picoctf", "htb"]

# CSS 属性/HTML 标签/JS 关键字黑名单：{...} 形态在这些前缀下几乎都是样式或代码块
_DENY_PREFIX = {
    "div", "span", "body", "html", "head", "css", "style", "font", "media", "keyframes",
    "hover", "active", "input", "button", "table", "thead", "tbody", "tfoot", "td", "tr",
    "ul", "ol", "li", "nav", "main", "header", "footer", "section", "article", "aside",
    "pre", "code", "form", "class", "width", "height", "color", "background", "border",
    "margin", "padding", "text", "display", "position", "overflow", "opacity", "src",
    "href", "type", "name", "view", "views", "script", "function", "return", "var",
    "const", "import", "export", "public", "private", "static",
    "try", "catch", "finally", "else", "do", "switch", "case", "default", "if", "for",
    "while", "new", "typeof", "void", "delete", "yield", "async", "await", "null",
    "true", "false", "undefined", "err", "error", "msg", "message", "window", "document",
    "console", "location", "alert", "print", "data", "value", "test", "demo",
}

# 占位词黑名单：题面里的格式说明 flag{uuid}/flag{xxx} 不是真 flag
_PLACEHOLDER = {
    "uuid", "guid", "flag", "flags", "ctf", "key", "secret", "token",
    "xxx", "xxxx", "xxxxx", "xxx-xxx", "test", "demo", "sample", "example",
    "placeholder", "dummy", "mock", "fake", "redacted", "your_flag", "my_flag",
    "the_flag", "flag_here", "input_flag", "this_is_flag", "flag_content",
    "flag_value", "用户名", "密码",
}

_UUID_RX = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_RX = re.compile(r"^[0-9a-fA-F]{12,}$")
_TOKEN_RX = re.compile(r"^[A-Za-z0-9_\-+=/@#$%.?!]{6,160}$")
_CSS_DECL_RX = re.compile(r"^[A-Za-z-]+:")
_ASSIGN_RX = re.compile(r"^[A-Za-z_$][\w$]*=(?!=)")

_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_B64_INTEREST = ("<?php", "<?=", "$flag", "flag{", "FLAG{", "root:x:")
_UTF7_RUN = re.compile(r"\+([A-Za-z0-9+/]{2,})-?")


class FlagPolicy:
    """flag 识别策略：严格度分级 + 自定义信任头。"""

    LEVELS = ("loose", "normal", "strict")

    def __init__(self, strict: str = "normal", heads: list[str] | None = None):
        s = (strict or "normal").strip().lower()
        s = {"0": "loose", "1": "normal", "2": "strict"}.get(s, s)
        self.strict = s if s in self.LEVELS else "normal"
        merged: list[str] = []
        for h in TRUSTED_HEADS + list(heads or []):
            h = (h or "").strip()
            if not h or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", h):
                continue
            if h.lower() not in {x.lower() for x in merged}:
                merged.append(h)
        self.heads = merged
        alt = "|".join(re.escape(h) for h in sorted(self.heads, key=len, reverse=True))
        # 信任头不加 \b：命令回显常与页噪直连，词边界会漏真 flag；误报由 body 校验兜底
        self._trusted_rx = re.compile(r"(?:%s)\{[^{}\s]{3,160}\}" % alt, re.IGNORECASE)
        self._loose_rx = re.compile(
            r"\b[A-Za-z][A-Za-z0-9_]{1,15}\{[A-Za-z0-9_\-+=/@#$%.:!?]{6,160}\}"
        )

    # ---------- body 质量 ----------
    def _trusted_body_ok(self, body: str) -> bool:
        if body.lower() in _PLACEHOLDER:
            return False
        if self.strict == "loose":
            return True
        low = body.lower()
        return not ("!important" in low or _CSS_DECL_RX.match(body)
                    or (";" in body and ":" in body))

    def _body_ok(self, body: str) -> bool:
        if not _TOKEN_RX.match(body) or body.isdigit():
            return False
        if body.lower() in _PLACEHOLDER or _ASSIGN_RX.match(body):
            return False
        if _UUID_RX.match(body) or _HEX_RX.match(body):
            return True
        return any(c.isdigit() for c in body) or any(c in "_-+=/@#$%." for c in body)

    # ---------- 主入口 ----------
    def extract(self, text: str) -> list[str]:
        if not text:
            return []
        out, seen = [], set()
        for m in self._trusted_rx.finditer(text):
            s = m.group(0)
            if s in seen or not self._trusted_body_ok(s.split("{", 1)[1][:-1]):
                continue
            seen.add(s)
            out.append(s)
        if self.strict == "strict":
            return out
        for m in self._loose_rx.finditer(text):
            s = m.group(0)
            if s in seen:
                continue
            prefix, body = s.split("{", 1)[0], s.split("{", 1)[1][:-1]
            if prefix.lower() in _DENY_PREFIX or body.lower() in _PLACEHOLDER:
                continue
            if self.strict == "normal" and not self._body_ok(body):
                continue
            # JS 源里 \nDASCTF{..} 的转义 n 会被吃进头：头以信任头结尾时修剪
            for h in self.heads:
                if prefix.lower() != h.lower() and prefix.lower().endswith(h.lower()):
                    s = s[len(prefix) - len(h):]
                    break
            if s not in seen:
                seen.add(s)
                out.append(s)
        return out

    def looks_like(self, s: str | None) -> bool:
        """单串判定（编排层快速过滤用）。"""
        if not s or len(s) < 6:
            return False
        return bool(self.extract(s.strip())) or bool(re.fullmatch(r"[A-Za-z0-9_]{2,16}\{[ -~]{6,}\}", s.strip()))


# ---------- 兼容接口（orchestrator/solver 现用） ----------
_default = FlagPolicy("normal")


def extract_candidates(text: str) -> list[str]:
    return _default.extract(text)


def looks_like_flag(s: str | None) -> bool:
    return _default.looks_like(s)


def find_flags(text: str, policy: FlagPolicy | None = None) -> list[str]:
    return (policy or _default).extract(text)


# ---------- 变形回显解码（php://filter / iconv 过滤器） ----------
def b64_decode_blobs(text: str) -> list[str]:
    """抠 base64 块解码（php://filter 回显源码），只收含源码/flag 特征的内容。"""
    out = []
    for m in _B64_BLOB.finditer(text or ""):
        blob = m.group(0)
        try:
            dec = base64.b64decode(blob + "=" * ((-len(blob)) % 4), validate=False)
        except Exception:
            continue
        if not dec or len(dec) < 8:
            continue
        s = dec.decode("utf-8", errors="ignore")
        if any(k in s for k in _B64_INTEREST) and s not in out:
            out.append(s)
    return out


def _utf7_loose(text: str) -> str:
    """宽松 UTF-7 还原（PHP iconv 常省略 shift 终止符，严格 codec 解不了）。"""
    def dec(m):
        b64s = m.group(1)
        try:
            raw = base64.b64decode(b64s + "=" * ((-len(b64s)) % 4), validate=False)
        except Exception:
            return m.group(0)
        try:
            return raw.decode("utf-16-be") if len(raw) % 2 == 0 else raw.decode("latin-1")
        except Exception:
            return m.group(0)
    return _UTF7_RUN.sub(dec, text)


def utf7_decode_blobs(text: str) -> list[str]:
    """抠 UTF-7 块还原（iconv.UTF-8.UTF-7 过滤器回显）。"""
    out = []
    for m in _UTF7_RUN.finditer(text or ""):
        s = _utf7_loose(m.group(0))
        if len(s) < 4 or not any(k in s.lower() for k in ("flag", "php", "ctf", "root")):
            continue
        if s not in out:
            out.append(s)
    whole = _utf7_loose(text or "")
    if whole != (text or "") and any(k in whole.lower() for k in ("flag{", "ctf2{", "<?php")):
        if whole not in out:
            out.append(whole)
    return out


# ---------- 拆半 / 三段式 flag 拼合 ----------
_FRAG_OPEN_RX = re.compile(r"\b([A-Za-z][A-Za-z0-9_]{1,15})\{([^{}\s]{3,160})")
_FRAG_CLOSE_RX = re.compile(r"(?<!\{)([^{}\s]{3,160})\}")


def find_fragments(text: str, policy: FlagPolicy | None = None) -> tuple[list[tuple[str, str]], list[str]]:
    """返回 (开半 [(头, 体)], 闭半 [体])——泄漏题常把 flag 拆两处。"""
    pol = policy or _default
    opens: list[tuple[str, str]] = []
    closes: list[str] = []
    trusted = {h.lower() for h in pol.heads}
    for m in _FRAG_OPEN_RX.finditer(text or ""):
        head, body = m.group(1), m.group(2)
        if head.lower() not in trusted:
            continue
        if (text or "")[m.end():m.end() + 1] == "}":  # 完整形态，主通道负责
            continue
        if (head, body) not in opens:
            opens.append((head, body))
    for line in (text or "").splitlines():
        if "{" in line:
            continue
        for m in _FRAG_CLOSE_RX.finditer(line):
            body = m.group(1).strip("\"'")
            if not _TOKEN_RX.match(body) or body.isdigit():
                continue
            if not ("_" in body or any(c.isdigit() for c in body)):
                continue
            if body not in closes:
                closes.append(body)
    return opens, closes


def join_fragments(opens: list[tuple[str, str]], closes: list[str],
                   policy: FlagPolicy | None = None) -> list[str]:
    pol = policy or _default
    out: list[str] = []
    for head, a in opens:
        for b in closes:
            if b.isdigit():
                continue
            body = a + b
            if len(body) < 8 or not pol._body_ok(body):
                continue
            s = f"{head}{{{body}}}"
            if s not in out:
                out.append(s)
    return out


_MID_LINE_RE = re.compile(r"part|第.{0,3}段|fragment", re.I)
_MID_TOKEN_RE = re.compile(r"""["']([A-Za-z0-9_?!\-]{8,80})["']""")


def frag_middles(text: str) -> list[str]:
    out = []
    for line in (text or "").splitlines():
        if not _MID_LINE_RE.search(line):
            continue
        for m in _MID_TOKEN_RE.finditer(line):
            tok = m.group(1)
            if tok.isdigit() or "_" not in tok or not any(c.isdigit() for c in tok):
                continue
            if tok not in out:
                out.append(tok)
    return out


def join_three_part(opens: list[tuple[str, str]], mids: list[str],
                    closes: list[str], policy: FlagPolicy | None = None) -> list[str]:
    if len(opens) != 1 or len(closes) != 1 or not mids:
        return []
    pol = policy or _default
    cand = opens[0][0] + "{" + opens[0][1] + "".join(mids) + closes[0] + "}"
    if pol._trusted_rx.fullmatch(cand) and len(cand) >= 12:
        return [cand]
    return []


def extract_all(text: str) -> list[str]:
    """全通道提取：直接匹配 + 拆半拼合 + 三段拼合 + b64/utf7 解码后再匹配。"""
    pol = _default
    out: list[str] = pol.extract(text)
    opens, closes = find_fragments(text, pol)
    out += [c for c in join_fragments(opens, closes, pol) if c not in out]
    mids = frag_middles(text)
    out += [c for c in join_three_part(opens, mids, closes, pol) if c not in out]
    for dec in b64_decode_blobs(text) + utf7_decode_blobs(text):
        out += [c for c in pol.extract(dec) if c not in out]
    return out
