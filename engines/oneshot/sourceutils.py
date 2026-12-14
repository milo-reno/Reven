# -*- coding: utf-8 -*-
"""源码分析与解包工具（纯函数层，白盒可测）。

包含: 备份包解包 / 着色源码归一化 / flag 路径挖掘 /
preg_replace 过滤词表挖掘 / 删除单元判定 / 硬币 DP / 静态表达式长度。
这些函数被 read 与 deser 两个模块共用。
"""

from __future__ import annotations

import base64
import html
import io
import re
import tarfile
import zipfile
from typing import List, Optional, Tuple

ARCHIVE_EXTS = (".zip", ".tar.gz", ".tgz", ".tar")


def flag_paths_from_read(text: str) -> List[str]:
    """从已读文件内容里挖 flag 路径, 两类线索:
    (1) 容器启动命令 `echo $FLAG > /weird_name` 的重定向目标(金矿 /proc/1/cmdline);
    (2) 出题人提示语 "flag in X" / "flag is at X" / "flag 在 X" 的目标名(可相对可绝对)。"""
    out: List[str] = []
    for m in re.finditer(r">\s*([/\w.\-]{2,80})", text or ""):
        p = m.group(1)
        if p.startswith("/") and p not in out:
            out.append(p)
    for m in re.finditer(
            r"flag\s*(?:is\s*)?(?:(?:in|at)\b|位于|在)\s*:?\s*([/\w.\-]{2,80})",
            text or "", re.I):
        p = m.group(1)
        if p.lower() not in ("the", "a", "here") and p not in out:
            out.append(p)
    return out[:6]


def normalize_source(text: str) -> str:
    """highlight_file/语法着色页的源码视图 → 纯源码:
    <br /> 换行、去 span 等标签、实体还原(&lt; &gt; &nbsp;)、&nbsp; 归一空格。
    着色输出会把 unserialize/($_POST 等用标签切开、关键字全转实体,
    不归一化任何源码正则都匹配不上。"""
    t = re.sub(r"<br\s*/?>", "\n", text or "", flags=re.I)
    t = re.sub(r"<[^>]+>", "", t)
    return html.unescape(t).replace("\xa0", " ")


def unpack_archive(path: str, blob: bytes) -> List[Tuple[str, bytes]]:
    """备份包内存解包(zip/tar/tar.gz), 返回 [(条目名, 内容)]。
    泄露的整站源码包里通常有 flag/类定义/反序列化入口, 是源码辅助利用的语料来源。"""
    low = (path or "").lower().split("?")[0]
    if not low.endswith(ARCHIVE_EXTS):
        return []
    out: List[Tuple[str, bytes]] = []
    try:
        if low.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(blob)) as z:
                for n in z.namelist()[:40]:
                    info = z.getinfo(n)
                    if not n.endswith("/") and 0 < info.file_size <= 512 * 1024:
                        out.append((n, z.read(n)))
        else:
            with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as t:
                for m in t.getmembers()[:40]:
                    if m.isfile() and 0 < m.size <= 512 * 1024:
                        fh = t.extractfile(m)
                        if fh is not None:
                            out.append((m.name, fh.read()))
    except Exception:
        return []
    return out


def preg_alternation_words(pat: str) -> List[str]:
    """preg_replace 的模式串 → 备选词表: /cat|dog/i → [cat, dog]。"""
    dm = re.match(r"^(.)(.*)\1[a-z]*$", pat)
    core = dm.group(2) if dm else pat
    out = []
    for w in core.split("|"):
        w = re.sub(r"[\\^$.*+?()\[\]{}|/]", "", w).strip()
        if w:
            out.append(w)
    return out


def mine_filter_words(text: str) -> List[str]:
    """挖 preg_replace 删除型过滤的词表:
    ① 字面量模式 preg_replace('/a|b/i', ...) ② implode('|', $arr) + $arr = array(...)。"""
    words: List[str] = []
    for m in re.finditer(r"preg_replace\s*\(\s*['\"]([^'\"]+)['\"]", text or ""):
        words += preg_alternation_words(m.group(1))
    for m in re.finditer(r"implode\s*\(\s*['\"]\|['\"]\s*,\s*\$(\w+)", text or ""):
        var = re.escape(m.group(1))
        am = re.search(r"\$%s\s*=\s*array\s*\(([^)]*)\)" % var, text)
        if am:
            words += re.findall(r"['\"]([A-Za-z0-9_]{2,12})['\"]", am.group(1))
    return list(dict.fromkeys(words))


def clean_deletion_units(words: List[str]) -> List[str]:
    """过滤后整词消失的词才算"删除单元"(如 php5 过滤剩 '5' 会破坏长度算术)。"""
    if not words:
        return []
    rx = re.compile("|".join(re.escape(w) for w in words), re.I)
    return [w for w in words if not rx.sub("", w)]


def coin_solve(units: List[int], total: int) -> Optional[List[int]]:
    """用删除单元的长度凑出精确总长(3/4 硬币问题, DP)。"""
    ls = sorted(set(units))
    dp: List[Optional[List[int]]] = [None] * (total + 1)
    dp[0] = []
    for i in range(total + 1):
        if dp[i] is None:
            continue
        for l in ls:
            if i + l <= total and dp[i + l] is None:
                dp[i + l] = dp[i] + [l]
    return dp[total]


def static_expr_len(expr: str) -> Optional[int]:
    """静态求赋值表达式的字符串长度(base64_encode('x')/sha1()/md5()/字面量)。"""
    e = (expr or "").strip()
    m = re.match(r"""base64_encode\s*\(\s*['\"]([^'\"]*)['\"]\s*\)""", e)
    if m:
        return len(base64.b64encode(m.group(1).encode()))
    if re.match(r"sha1\s*\(", e):
        return 40
    if re.match(r"md5\s*\(", e):
        return 32
    m = re.fullmatch(r"""['\"]([^'\"]*)['\"]""", e)
    if m:
        return len(m.group(1))
    return None


def payload_echoed(payload: str, text: str) -> bool:
    """载荷是否只是被原样回显(未执行)。

    标记类载荷(数字算式/表达式)会被回显页面连同包装符一起吐回,
    子串命中即假阳性; 真执行会把包装符吃掉或换掉。
    检查原文与 URL 编码两种形态即可分辨。
    (ssti 的双标记确认与 sqli 的无空格 oracle 筛选共用。)"""
    from urllib.parse import quote
    enc = quote(payload, safe="")
    forms = (payload, enc, enc.lower(), payload.lower())
    return any(f in (text or "") for f in forms)


# ── vim swap 文本提取(单一功能: .swp/.swo 备份泄露还原) ──
VIM_SWAP_MAGIC = b"b0VIM"


def vim_swap_text(data: bytes) -> str:
    """从 vim swap 文件提取可读文本(源码/字符串常量都在数据区)。

    swap 是分块结构, 直接剥 NUL 后按可打印段拼回; 重复块(vim 旧版本
    惯例)按行去重保序。空/非 swap 数据返回空串。"""
    if not data or VIM_SWAP_MAGIC not in data[:64]:
        return ""
    body = data.replace(b"\x00", b"")
    try:
        text = body.decode("utf-8", "replace")
    except Exception:
        return ""
    lines, seen = [], set()
    for ln in text.splitlines():
        ln = ln.strip("\r\x01\x02")
        if not ln or not re.search(r"[A-Za-z0-9]", ln):
            continue
        if ln in seen:
            continue
        seen.add(ln)
        lines.append(ln)
    return "\n".join(lines)
