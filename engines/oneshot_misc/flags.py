# -*- coding: utf-8 -*-
"""flags.py — flag 识别(三档)。仅 engine 顶层终扫调用, 模块禁止 import 本文件。

档位:
- loose : 任意 word{...}; 误报多, 只在目标格式怪异时用
- normal: 字母开头 head{...} 且内部无代码味(:;()<>), 排除 CSS/JS 常见头
- strict: 私有头精确匹配(--flag-head 指定, 如 CTF2)
"""
from __future__ import annotations

import re
from typing import Iterable, List, Optional

# CSS/JS/HTML 常见花括号头 + 流量里的设备命名空间串, normal 档拒收
_DENY_HEADS = {
    "body", "html", "font", "root", "svg", "path", "div", "span", "img", "a",
    "p", "ul", "li", "h1", "h2", "h3", "table", "tr", "td", "style", "script",
    "function", "class", "keyframes", "media", "import", "if", "for", "while",
    "switch", "catch", "finally", "else", "try", "do", "return",
    "npf",   # WinPcap 设备 GUID: NPF_{...} 永远不是 flag, 但 pcaps 里遍地都是
}

_RE_LOOSE = re.compile(rb"[A-Za-z0-9_]{2,24}\{[ -~]{4,}\}")
_RE_NORMAL = re.compile(rb"[A-Za-z][A-Za-z0-9_]{1,24}\{[ -~]{4,196}\}")

# inner 较短时只认常见 flag 头(拦 "NuU{4X'88}" 类随机字节撞形)
_KNOWN_HEADS = {"flag", "ctf", "ctf2", "key", "buu", "answer", "password",
                "passwd", "flag2", "secret"}


def _inner_code_smell(inner: bytes) -> bool:
    """normal 档: 内容含代码标点视为 CSS/JS 片段而非 flag。"""
    return any(c in inner for c in b":;()<>{}[]")


def find_flags(data: bytes, strict: str = "normal",
               heads: Optional[Iterable[str]] = None) -> List[str]:
    """在字节流里找 flag 候选, 去重保序。strict ∈ loose/normal/strict。"""
    out: List[str] = []
    seen = set()

    def _add(m: bytes) -> None:
        try:
            s = m.decode("utf-8")
        except UnicodeDecodeError:
            return
        if s not in seen:
            seen.add(s)
            out.append(s)

    if strict == "strict":
        for h in (heads or ["flag"]):
            for m in re.finditer(
                    re.escape(h).encode() + rb"\{[ -~]{4,}\}", data, re.IGNORECASE):
                _add(m.group(0))
        return out

    for m in _RE_NORMAL.finditer(data):
        raw_head = m.group(0).split(b"{", 1)[0].lower().rstrip(b"_")
        inner = m.group(0).split(b"{", 1)[1].rstrip(b"}")
        # head 逐段查黑名单: "\Device\NPF_{...}" 的 regex head 是 device_npf
        try:
            segs = raw_head.decode("ascii").split("_")
        except UnicodeDecodeError:
            segs = []
        if any(seg in _DENY_HEADS for seg in segs):
            continue
        if _inner_code_smell(inner):
            continue
        if len(inner) < 6 and not (segs and segs[0] in _KNOWN_HEADS):
            continue  # 短 inner 只认已知头
        _add(m.group(0))
    if strict == "loose":
        for m in _RE_LOOSE.finditer(data):
            _add(m.group(0))
    return out


def scan_paths(paths: Iterable, strict: str = "normal",
               heads: Optional[Iterable[str]] = None) -> List[str]:
    """对一组产物文件做终扫, 返回去重 flag 候选。读失败静默跳过(二进制大文件截断前 4MB)。"""
    out: List[str] = []
    seen = set()
    for p in paths:
        try:
            data = p.read_bytes()[:4 * 1024 * 1024]
        except OSError:
            continue
        for f in find_flags(data, strict=strict, heads=heads):
            if f not in seen:
                seen.add(f)
                out.append(f)
    return out
