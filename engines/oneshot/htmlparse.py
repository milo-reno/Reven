# -*- coding: utf-8 -*-
"""HTML 解析(正则实现, 零依赖)。

拆分说明: 原文件里 parse_forms/discover_params_all 是模块级函数, 但
SourceReader 的链接提取正则(ASSET_RE/HREF_RE/COMMENT_RE/TOKEN_RE)挂在类上
且被 DeserScanner._bootstrap_sources 跨模块引用 —— 统一收敛到本模块。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Tuple
from urllib.parse import parse_qs, urljoin, urlparse

# ── 链接/资产识别正则(原 SourceReader 类属性, read 与 deser 共用) ──

ASSET_RE = re.compile(
    r"\.(?:css|js|jpe?g|png|gif|ico|svg|woff2?|ttf|eot|mp4|mp3|zip|rar)(?:[?#]|$)",
    re.I)
HREF_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'<>]+)["']""", re.I)
COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
# 注释/正文里散落的路径词(如 <!-- secr3t.php --> 这类隐藏入口)
TOKEN_RE = re.compile(
    r"[A-Za-z0-9_\-./]{1,80}\.(?:php\d?|phtml|asp|aspx|jsp|html?|txt|inc|bak|old|src)")


@dataclass
class Form:
    action: str
    method: str
    enctype: str
    fields: Dict[str, str]        # 普通字段(含 hidden)
    file_field: object            # Optional[str] 文件字段名
    page_url: str = ""


def parse_forms(html: str, page_url: str) -> List[Form]:
    forms: List[Form] = []
    for m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", html or "", re.I | re.S):
        attrs, body = m.group(1), m.group(2)

        def attr(name: str) -> str:
            # 兼容无引号属性值(action=login.ok.php 这类老式页面写法)
            mm = re.search(
                rf'{name}\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))',
                attrs, re.I)
            if not mm:
                return ""
            return next(g for g in mm.groups() if g is not None).strip()

        action = attr("action")
        method = (attr("method") or "GET").upper()
        enctype = attr("enctype")
        fields: Dict[str, str] = {}
        file_field = None
        for im in re.finditer(r"<input\b([^>]*)/?>", body, re.I):
            iattrs = im.group(1)

            def iattr(name: str) -> str:
                # 兼容无引号属性值(name=username 这类老式页面写法)
                mm = re.search(
                    rf'{name}\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))',
                    iattrs, re.I)
                if not mm:
                    return ""
                return next(g for g in mm.groups() if g is not None).strip()

            name, typ, val = iattr("name"), (iattr("type") or "text").lower(), iattr("value")
            if not name:
                continue
            if typ in ("file",):
                file_field = name
            elif typ in ("submit", "button", "image", "reset"):
                if val:
                    fields.setdefault(name, val)
            else:
                fields[name] = val
        for tm in re.finditer(r"<textarea\b[^>]*name=[\"']([^\"']+)[\"'][^>]*>(.*?)</textarea>",
                              body, re.I | re.S):
            fields.setdefault(tm.group(1), tm.group(2).strip())
        # <button name=submit value=...> 也是表单字段: 很多后端靠 isset($_POST['submit'])
        # 判定"点过上传按钮", 漏掉它整个 POST 会被无视
        for bm in re.finditer(r"<button\b([^>]*)>(.*?)</button>", body, re.I | re.S):
            battrs = bm.group(1)
            nm = re.search(r'name\s*=\s*["\']([^"\']+)["\']', battrs, re.I)
            if not nm:
                continue
            vm = re.search(r'value\s*=\s*["\']([^"\']*)["\']', battrs, re.I)
            val = vm.group(1).strip() if vm else re.sub(r"<[^>]+>", "", bm.group(2)).strip()
            if val:
                fields.setdefault(nm.group(1), val)
        for sm in re.finditer(r"<select\b[^>]*name=[\"']([^\"']+)[\"'][^>]*>(.*?)</select>",
                              body, re.I | re.S):
            om = re.search(r"<option[^>]*value=[\"']([^\"']*)[\"']", sm.group(2), re.I)
            fields.setdefault(sm.group(1), om.group(1) if om else "")
        forms.append(Form(action, method, enctype, fields, file_field, page_url))
    return forms


def discover_params_all(html: str, page_url: str) -> List[Tuple[str, str]]:
    """发现全部 (参数名, 样例 URL) 对 —— 同名参数出现在不同端点时都保留。"""
    out: List[Tuple[str, str]] = []
    seen = set()
    for m in re.finditer(r"""(?:href|src|action)\s*=\s*["']([^"'<>]+)["']""", html or "", re.I):
        full = urljoin(page_url, m.group(1))
        q = urlparse(full).query
        if q:
            for k in parse_qs(q, keep_blank_values=True):
                key = (k, full)
                if key not in seen:
                    seen.add(key)
                    out.append((k, full))
    for m in re.finditer(r"[?&]([A-Za-z_][A-Za-z0-9_\-]*)\s*=", html or ""):
        key = (m.group(1), page_url)
        if key not in seen:
            seen.add(key)
            out.append((m.group(1), page_url))
    return out
