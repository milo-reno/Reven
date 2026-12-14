# -*- coding: utf-8 -*-
"""flag 识别策略（纯函数层，白盒可测）。

三层职责：
  - FlagPolicy: 严格度分级 + 信任头管理，extract() 是唯一入口
  - find_flags: 模块内便捷包装（注入 policy）
  - b64_decode_blobs: php://filter 回显里的 base64 块解码

设计要点（防误报优先）：
  - loose  : 任意 词{...} 都收（仅前缀黑名单过滤），格式诡异时的逃生门
  - normal : 默认 —— 信任头(内置+--flag-head)宽匹配; 未知头要求 body 像 flag
             (token 形: 无 CSS 的冒号/分号/!important, 且含数字或分隔符/uuid/hex)
  - strict : 只认信任头
"""

from __future__ import annotations

import base64
import re
from typing import List, Optional, Tuple

# 内置信任头(与 --flag-head 合并): flag/ctf 系通用头 + 常见平台家族头
TRUSTED_HEADS = ["flag", "ctf", "ctf2", "dasctf", "key", "fl4g", "f14g"]
FLAG_DENY = {
    "div", "span", "body", "html", "head", "css", "style", "font", "media",
    "keyframes", "hover", "active", "input", "button", "table", "thead",
    "tbody", "tfoot", "td", "tr", "ul", "ol", "li", "nav", "main",
    "header", "footer", "section", "article", "aside", "pre", "code", "form",
    "class", "width", "height", "color", "background", "border", "margin",
    "padding", "text", "display", "position", "overflow", "opacity", "src",
    "href", "type", "name", "view", "views", "script", "function", "return",
    "var", "const", "import", "export", "public", "private", "static",
    # JS/C 块关键字: 压缩 JS 里 try{Xt=i.href} 这类语句块会被 loose 分支
    # 认成 flag 头(function/return 等本就在表里, 这里补齐同族)
    "try", "catch", "finally", "else", "do", "switch", "case", "default",
    "if", "for", "while", "new", "typeof", "void", "delete", "yield",
    "async", "await", "null", "true", "false", "undefined", "err", "error",
    "msg", "message", "window", "document", "console", "location", "alert",
    "print", "data", "value", "test", "demo",
}
# base64 块下限 16 字符(≈12 字节原文): 48 字符的老下限会让"短小源码文件"的
# php://filter 泄露整块漏掉(如只含一行的 flag.php)。精度不靠长度兜:
# 解码后必须出现 <?php/$flag/flag{/root:x: 之类内容才算数, 随机串撞不出来。
B64_BLOB = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

# base64 解码命中才收的内容特征（源码/口令文件签名）
_B64_INTEREST = ("<?php", "<?=", "$flag", "flag{", "FLAG{", "root:x:")


class FlagPolicy:
    """flag 识别策略: 严格度分级 + 用户指定 flag 头(--flag-head)。"""

    LEVELS = ("loose", "normal", "strict")
    UUID_RX = re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )
    HEX_RX = re.compile(r"^[0-9a-fA-F]{12,}$")
    TOKEN_RX = re.compile(r"^[A-Za-z0-9_\-+=/@#$%.?!]{6,160}$")  # 剔除 : ; 等 CSS 标点(? ! 是 flag 体常见尾字符)
    CSS_DECL_RX = re.compile(r"^[A-Za-z-]+:")                   # property:value 声明
    # JS 赋值语句形: 标识符=值(压缩代码 try{a=b.c} 的 body 常是这个形态)
    ASSIGN_RX = re.compile(r"^[A-Za-z_$][\w$]*=(?!=)")
    # 模板占位 body 黑名单: 题面/文档里 flag{uuid} 这类"格式说明"会被 trusted_rx
    # 当真 flag 抓走(真实部署 body 是 uuid 形态的随机值, 不会恰好等于这些字面词),
    # 命中即弃——不然引擎假胜利截停, 还往台账里灌永远裁决不掉的假候选
    PLACEHOLDER_BODIES = {
        "uuid", "guid", "flag", "flags", "ctf", "key", "secret", "token",
        "xxx", "xxxx", "xxxxx", "xxx-xxx", "test", "demo", "sample",
        "example", "placeholder", "dummy", "mock", "fake", "redacted",
        "your_flag", "my_flag", "the_flag", "flag_here", "input_flag",
        "this_is_flag", "flag_content", "flag_value", "用户名", "密码",
    }

    def __init__(self, strict: str = "normal", heads: Optional[List[str]] = None):
        s = (strict or "normal").strip().lower()
        s = {"0": "loose", "1": "normal", "2": "strict"}.get(s, s)
        self.strict = s if s in self.LEVELS else "normal"
        merged: List[str] = []
        for h in TRUSTED_HEADS + list(heads or []):
            h = (h or "").strip()
            if not h or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", h):
                continue
            if h.lower() not in (x.lower() for x in merged):
                merged.append(h)
        self.heads = merged
        alt = "|".join(re.escape(h) for h in sorted(self.heads, key=len, reverse=True))
        # 信任头不带 \b: 命令回显常与页噪直连(UJvf641CTF2{..}), 词边界会漏真 flag;
        # 误报面由 _trusted_ok 的 body 校验兜底
        self.trusted_rx = re.compile(r"(?:%s)\{[^{}\s]{3,160}\}" % alt, re.IGNORECASE)
        self.loose_rx = re.compile(
            r"\b[A-Za-z][A-Za-z0-9_]{1,15}\{[A-Za-z0-9_\-+=/@#$%.:!?]{6,160}\}"
        )

    def _trusted_ok(self, body: str) -> bool:
        # 模板占位词在所有严格度下都拒: flag{uuid} 是文档格式说明不是 flag
        if body.lower() in self.PLACEHOLDER_BODIES:
            return False
        # 信任头也挡一下 CSS 声明(.flag{color:red} 这类样式规则)
        if self.strict == "loose":
            return True
        low = body.lower()
        return not (
            "!important" in low
            or self.CSS_DECL_RX.match(body)
            or (";" in body and ":" in body)
        )

    def _body_ok(self, body: str) -> bool:
        """未知头的 body 质量: token 形 + 结构像生成值(uuid/hex/含数字或分隔符)。

        纯数字 body 一律不认: 探测载荷贴着反射值会拼出 word{123456} 形态的
        假 flag(如 SSTI 数字标记), 真 flag 的 body 几乎总混有字母或分隔符;
        信任头(flag/ctf 系)走 trusted_rx 不受影响。"""
        if not self.TOKEN_RX.match(body):
            return False
        if body.isdigit():
            return False
        if body.lower() in self.PLACEHOLDER_BODIES:
            return False
        if self.ASSIGN_RX.match(body):
            # 标识符=值 形态是代码赋值不是 flag(信任头走 trusted_rx 不受影响)
            return False
        if self.UUID_RX.match(body) or self.HEX_RX.match(body):
            return True
        return any(c.isdigit() for c in body) or any(c in "_-+=/@#$%." for c in body)

    def extract(self, text: str) -> List[str]:
        if not text:
            return []
        out, seen = [], set()
        for m in self.trusted_rx.finditer(text):
            s = m.group(0)
            if s in seen or not self._trusted_ok(s.split("{", 1)[1][:-1]):
                continue
            seen.add(s)
            out.append(s)
        if self.strict == "strict":
            return out
        for m in self.loose_rx.finditer(text):
            s = m.group(0)
            if s in seen:
                continue
            prefix, body = s.split("{", 1)[0], s.split("{", 1)[1][:-1]
            if prefix.lower() in FLAG_DENY:
                continue
            if body.lower() in self.PLACEHOLDER_BODIES:
                continue
            if self.strict == "normal" and not self._body_ok(body):
                continue
            # 头部吞了前缀的场景: JS 源里 \nDASCTF{..} 的转义 n 会被
            # loose 正则吃进头 → 头以信任头结尾时修剪回信任头本体
            for h in self.heads:
                if prefix.lower() != h.lower() and prefix.lower().endswith(h.lower()):
                    s = s[len(prefix) - len(h):]
                    break
            if s in seen:
                continue
            seen.add(s)
            out.append(s)
        return out


def find_flags(text: str, policy: Optional[FlagPolicy] = None) -> List[str]:
    """从文本中提取 flag, 按 FlagPolicy 严格度分级识别。"""
    return (policy or FlagPolicy()).extract(text)


# flag 拆半形态: 泄漏题常把 flag 拆在 robots.txt(有头无闭括号)和
# 源码/备份(有闭括号无头)两处, 完整形态的正则两边都匹配不上
FRAG_OPEN_RX = re.compile(r"\b([A-Za-z][A-Za-z0-9_]{1,15})\{([^{}\s]{3,160})")
FRAG_CLOSE_RX = re.compile(r"(?<!\{)([^{}\s]{3,160})\}")


def find_flag_fragments(text: str,
                        policy: Optional[FlagPolicy] = None
                        ) -> Tuple[List[Tuple[str, str]], List[str]]:
    """返回 (开半 [(头, 体)], 闭半 [体])。

    开半只认信任头(flag/ctf 系)且后面确实没有闭括号——完整 flag 由主通道
    收走, 这里只留半截; 闭半要求所在行无 {(完整 flag 的行带 {), 体过 token
    形且有下划线或数字(像 flag 尾, 滤掉 minified JS 的 xxx} 残尾)。"""
    pol = policy or FlagPolicy()
    opens: List[Tuple[str, str]] = []
    closes: List[str] = []
    trusted = {h.lower() for h in pol.heads}
    for m in FRAG_OPEN_RX.finditer(text or ""):
        head, body = m.group(1), m.group(2)
        if head.lower() not in trusted:
            continue
        nxt = (text or "")[m.end():m.end() + 1]
        if nxt == "}":            # 完整 flag, 主通道的活
            continue
        if (head, body) not in opens:
            opens.append((head, body))
    for line in (text or "").splitlines():
        if "{" in line:
            continue
        for m in FRAG_CLOSE_RX.finditer(line):
            body = m.group(1).strip("\"'")   # PHP 字符串闭半带包裹引号
            if not pol.TOKEN_RX.match(body) or body.isdigit():
                continue
            if not ("_" in body or any(c.isdigit() for c in body)):
                continue
            if body not in closes:
                closes.append(body)
    return opens, closes


def join_fragments(opens: List[Tuple[str, str]], closes: List[str],
                   policy: Optional[FlagPolicy] = None) -> List[str]:
    """开半×闭半拼合, 只留拼出来仍像 flag 的组合(体过质量检查且长度≥8)。"""
    pol = policy or FlagPolicy()
    out: List[str] = []
    for head, a in opens:
        for b in closes:
            if b.isdigit():        # 纯数字闭半是噪声残尾, 不参与拼合
                continue
            body = a + b
            if len(body) < 8 or not pol._body_ok(body):
                continue
            s = f"{head}{{{body}}}"
            if s not in out:
                out.append(s)
    return out


def b64_decode_blobs(text: str) -> List[str]:
    """从文本里抠 base64 块解码(php://filter 回显的源码), 返回解码文本列表。"""
    out = []
    for m in B64_BLOB.finditer(text or ""):
        blob = m.group(0)
        pad = (-len(blob)) % 4
        try:
            dec = base64.b64decode(blob + "=" * pad, validate=False)
        except Exception:
            continue
        if not dec or len(dec) < 8:
            continue
        try:
            s = dec.decode("utf-8", errors="ignore")
        except Exception:
            continue
        if any(k in s for k in _B64_INTEREST):
            out.append(s)
    return out


# UTF-7 编码块(iconv.UTF-8.UTF-7 过滤器回显的源码): +ADw?php / +AGs 这类
UTF7_RUN = re.compile(r"\+([A-Za-z0-9+/]{2,})-?")


def _utf7_loose(text: str) -> str:
    """宽松 UTF-7 还原: PHP iconv 常省略 shift 终止符 '-', 严格 codec 解不了。

    逐段把 +XXXX(-) 的 base64 段解回字节(UTF-16BE 再容错降级 latin),
    非法段原样保留。"""
    def dec(m):
        b64s = m.group(1)
        pad = (-len(b64s)) % 4
        try:
            raw = base64.b64decode(b64s + "=" * pad, validate=False)
        except Exception:
            return m.group(0)
        # UTF-7 的 shift 段是 UTF-16BE; 偶数长度按 UTF-16 解, 否则 latin 容错
        try:
            if len(raw) % 2 == 0:
                return raw.decode("utf-16-be")
            return raw.decode("latin-1")
        except Exception:
            return m.group(0)

    return UTF7_RUN.sub(dec, text)


def utf7_decode_blobs(text: str) -> List[str]:
    """从文本里抠 UTF-7 块还原(iconv 变体过滤器的响应侧解码)。

    base|rot 黑名单题用 php://filter/convert.iconv.UTF-8.UTF-7 读源,
    回显是 +ADw?php... 的 UTF-7 流, 不还原则 flag/marker 全部不可见。
    只收还原后含源码/flag 特征的块(与 b64_decode_blobs 同闸)。"""
    out = []
    for m in UTF7_RUN.finditer(text or ""):
        s = _utf7_loose(m.group(0))
        if len(s) < 4 or not any(k in s.lower() for k in
                                 ("flag", "php", "ctf", "root")):
            continue
        if s not in out:
            out.append(s)
    # 整体还原后含特征也收(碎片化 shift 段逐段闸门会漏)
    whole = _utf7_loose(text or "")
    if whole != (text or "") and any(k in whole.lower() for k in
                                     ("flag{", "ctf2{", "<?php")):
        if whole not in out:
            out.append(whole)
    return out


# ── 三段式 flag: Part_one/two/three 分藏在多个文件(robots/swap/zip) ──
# 中段特征: 行里有 part/段 标记 + 引号包裹的 flag 体样 token
MID_LINE_RE = re.compile(r"part|第.{0,3}段|fragment", re.I)
MID_TOKEN_RE = re.compile(r"""["']([A-Za-z0-9_?!\-]{8,80})["']""")


def frag_middles(text: str) -> List[str]:
    """收集三段式 flag 的中段候选(单一功能: 中段提取)。"""
    out = []
    for line in (text or "").splitlines():
        if not MID_LINE_RE.search(line):
            continue
        for m in MID_TOKEN_RE.finditer(line):
            tok = m.group(1)
            if tok.isdigit() or "_" not in tok:
                continue
            if not any(c.isdigit() for c in tok):
                continue
            if tok not in out:
                out.append(tok)
    return out


def join_three_part(opens: List[Tuple[str, str]], mids: List[str],
                    closes: List[str], policy: FlagPolicy) -> List[str]:
    """开半 + 中段(按发现序) + 闭半 拼三段式 flag。

    只有恰好一组开/闭时才拼(多组时顺序歧义, 宁缺勿错);
    拼出的完整体要过信任头正则才算数。"""
    if len(opens) != 1 or len(closes) != 1 or not mids:
        return []
    body = "".join(mids)
    # 闭半按 find_flag_fragments 惯例存"体"(不带 })
    cand = opens[0][0] + "{" + opens[0][1] + body + closes[0] + "}"
    if policy.trusted_rx.fullmatch(cand) and len(cand) >= 12:
        return [cand]
    return []
