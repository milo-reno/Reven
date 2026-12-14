# -*- coding: utf-8 -*-
"""海量 PHP 源码的 webshell 存活分诊(纯函数)。

仅用于授权 CTF 比赛 / 教育练习靶场。

对抗生成器手法(强网杯"高明的黑客"一类海量假 shell 题, 同样适用于真实
源码泄露后的批量 getshell 排查):
  - 死守卫: if('a'=='b') / if(function_exists(未定义函数))
  - 注释块 /* */ 与从未被调用的函数里的假 sink
  - $_GET['k'] = ' ' 先覆写使后续使用失效
  - preg_replace /e 但 pattern 根本不命中 subject
纯静态判定永远滞后于生成器套路, 所以这里只做"粗筛 + 形态提取",
存活与否交给动态重放(标记命令验证), 静态规则仅用于排序降噪。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List

# 引号感知剥注释: 正则字面量 '/x/i'、双引号串里的 // 都不能当注释
def strip_comments(php: str) -> str:
    out = []
    i, n = 0, len(php)
    state = None            # None | "'" | '"' | 'line' | 'block'
    while i < n:
        c = php[i]
        nxt = php[i + 1] if i + 1 < n else ""
        if state == "'" or state == '"':
            out.append(c)
            if c == "\\" and nxt:
                out.append(nxt)
                i += 2
                continue
            if c == state:
                state = None
            i += 1
            continue
        if state == "line":
            if c == "\n":
                state = None
                out.append(c)
            i += 1
            continue
        if state == "block":
            if c == "*" and nxt == "/":
                state = None
                out.append(" ")
                i += 2
                continue
            i += 1
            continue
        if c in ("'", '"'):
            state = c
            out.append(c)
            i += 1
        elif c == "/" and nxt == "/":
            state = "line"
            i += 2
        elif c == "#" and nxt != "[":
            state = "line"
            i += 1
        elif c == "/" and nxt == "*":
            state = "block"
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


ARG_RE = re.compile(r"\$_(GET|POST|REQUEST)\[['\"](\w+)['\"]\]")
SINK_LINE = re.compile(
    r"\b(system|exec|passthru|shell_exec|assert|eval|popen|proc_open|"
    r"include|require|call_user_func|array_map|preg_replace|create_function)\b")
BACKTICK_LINE = re.compile(r"`\s*\{\s*\$_(GET|POST|REQUEST)\[")
DYNCALL_LINE = re.compile(r"\(\s*\$\w+\s*\)\s*\(\s*\$_(GET|POST|REQUEST)\[")
# 混淆动态调用: ($obj->prop)($v) / ($v1)($v2) —— 函数名拼接/explode 碾碎
# 关键字 grep, 唯一暴露点是"取输入值的变量被当函数参数调用"
DYNVAR_CALL = re.compile(r"\(\s*\$\w+(?:->\w+|\[[^\]]*\])?\s*\)\s*\(\s*(\$\w+)\s*\)")
ASSIGN_SUPER = re.compile(
    r"(\$\w+)\s*=\s*\$_(GET|POST|REQUEST)\[['\"](\w+)['\"]\](?:\s*\?\?[^;]*)?;")
IF_FALSE = re.compile(r"if\s*\(\s*['\"]([^'\"]*)['\"]\s*={2,3}\s*['\"]([^'\"]*)['\"]\s*\)")
IF_FEXISTS = re.compile(r"if\s*\(\s*function_exists\s*\(\s*[\"'](\w+)[\"']\s*\)\s*\)")
OVERWRITE = re.compile(r"\$_(GET|POST|REQUEST)\[['\"](\w+)['\"]\]\s*=\s*['\"][ ]*['\"]")


@dataclass
class ShellCandidate:
    """一个 (HTTP 方法, 参数名) 候选; line 供日志。"""
    method: str
    param: str
    line: str = ""
    score: int = 0         # 静态存活概率分(仅排序用)


def _line_score(ln: str, prev: str, overwritten: set) -> int:
    """静态分: 0 = 大概率死, 1 = 存疑, 2 = 大概率活。只用于排序。"""
    if IF_FALSE.search(prev):
        a, b = IF_FALSE.search(prev).groups()
        return 2 if a == b else 0      # 同串比较为真守卫(少见但存在)
    if IF_FEXISTS.search(prev):
        return 1                        # function_exists 需动态验证
    for om in OVERWRITE.finditer(ln):
        # 覆写只杀对应超全局的那个参数($_GET['k']='' 不影响 $_POST['k'])
        overwritten.add((om.group(1), om.group(2)))
    return 1


def extract_shell_candidates(php: str) -> List[ShellCandidate]:
    """从单个 PHP 源码提取全部 (方法, 参数) 候选, 按静态分排序。"""
    out, seen = [], set()
    lines = strip_comments(php).split("\n")
    overwritten: set = set()
    # 输入变量流: $v = $_GET['k'] → 之后 ($x)($v) 混淆调用也算 sink
    varmap = {}
    for m in ASSIGN_SUPER.finditer(php):
        varmap[m.group(1)] = (m.group(2), m.group(3))
    for i, ln in enumerate(lines):
        prev = lines[i - 1] if i else ""
        base = _line_score(ln, prev, overwritten)
        interesting = bool(SINK_LINE.search(ln)) or \
            BACKTICK_LINE.search(ln) or DYNCALL_LINE.search(ln)
        extra = []
        for dm in DYNVAR_CALL.finditer(ln):
            if dm.group(1) in varmap:
                interesting = True
                method, param = varmap[dm.group(1)]
                extra.append((method, param))
        if not interesting:
            continue
        hits = [(m.group(1), m.group(2)) for m in ARG_RE.finditer(ln)] + extra
        for method, param in hits:
            if (method, param) in seen:
                continue
            seen.add((method, param))
            score = 0 if (method, param) in overwritten else base
            out.append(ShellCandidate(method, param, ln.strip()[:80], score))
    out.sort(key=lambda c: -c.score)
    return out


ARCHIVE_TOKEN_RE = re.compile(
    r"[A-Za-z0-9_\-./]{1,60}\.(?:tar\.gz|tgz|tar\.bz2|tar|zip|rar|7z)", re.I)

# 常见备份归档名(页面纯文本里点名, 无 <a> 链接): 首先试这些, 再扫正文 token
COMMON_ARCHIVES = [
    "www.tar.gz", "web.tar.gz", "src.tar.gz", "backup.tar.gz", "bak.tar.gz",
    "website.tar.gz", "www.zip", "web.zip", "src.zip", "backup.zip",
    "source.zip", "website.zip", "code.zip", "wwwroot.zip",
]


def archive_tokens(text: str) -> List[str]:
    """页面正文里出现的归档名: 常见名 + 正文 token 扫描, 去重保序。"""
    out: List[str] = []
    for name in COMMON_ARCHIVES:
        if name in (text or "") and name not in out:
            out.append(name)
    for m in ARCHIVE_TOKEN_RE.finditer(text or ""):
        t = m.group(0).rstrip(".,;:!'\")")
        if t not in out:
            out.append(t)
    return out


def archive_kind(data: bytes) -> str:
    """按魔数判归档类型: zip / gzip(tar.gz) / tar; 空返回 ''。"""
    if data[:4] == b"PK\x03\x04":
        return "zip"
    if data[:2] == b"\x1f\x8b":
        return "targz"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    return ""
