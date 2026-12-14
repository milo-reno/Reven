# -*- coding: utf-8 -*-
"""泄露 PHP 源码的条件求解(纯函数, 白盒可单测)。

phpinspect 只做两件事:
  1. extract_puzzles(php): 追踪 $var = $_GET/POST/REQUEST/COOKIE['name'] 的
     简单赋值与 $var = "字面量" 的字符串赋值, 再提取用户变量参与的校验比较:
       松散比较 == / !=          (intval 类型混淆面)
       md5/sha1($v) == "0e..."   (magic hash 面)
       strcmp($v, "lit")         (PHP<8 数组绕过面)
  2. puzzle_candidates(pz): 按 PHP 类型混淆语义推导可通过校验的提交值:
       松散比较 → 字面量前导数字前缀(intval 强转语义); 无前导数字 → "0" 双方归零;
                  另给 前缀+字母 的非数字串变体, 配合 is_numeric 正反守卫方向
       magic hash → 常用 0e 碰撞明文表
       strcmp → 标记数组提交(name[]=), PHP<8 对数组返回 NULL≠0 从而绕过
     守卫方向在这里过滤候选(要求数字串的只留数字串, 拒绝数字串的只留变形)。
比较方向不做语义区分: 候选值统一取"让比较为真"的一侧, 真题里
出 flag 的分支都是比较成立分支(不成立就 exit)。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Tuple

# $key = $_GET['key'];
ASSIGN_INPUT_RE = re.compile(
    r"(\$\w+)\s*=\s*\$_(GET|POST|REQUEST|COOKIE)\[['\"](\w+)['\"]\]")
# $v = intval($key); / $v = (int)$key;   ← 输入变量的取值别名, 一并跟踪
ALIAS_FN_RE = re.compile(
    r"(\$\w+)\s*=\s*(?:intval|floatval|abs)\s*\(\s*(\$\w+)\s*\)")
ALIAS_CAST_RE = re.compile(
    r"(\$\w+)\s*=\s*\((?:int|integer|float|double)\)\s*(\$\w+)")
# $sec = "literal";
ASSIGN_STR_RE = re.compile(r"(\$\w+)\s*=\s*['\"]([^'\"]{2,})['\"]")
# if (!is_numeric($key)) exit / if (is_numeric($key)) die
# 尾部窗口抓 exit/die/return, 区分"要求数字串"与"拒绝数字串"两种守卫方向
GUARD_RE = re.compile(r"(!?)\s*is_numeric\s*\(\s*(\$\w+)\s*\)([^;]{0,24})")
# strcmp($key, "lit")
STRCMP_RE = re.compile(r"strcmp\s*\(\s*(\$\w+)\s*,\s*['\"]([^'\"]*)['\"]\s*\)")
# md5($key) == "0e830400..."
HASH0E_RE = re.compile(
    r"\b(md5|sha1)\s*\(\s*(\$\w+)\s*\)\s*[=!]=\s*['\"](0[eE]\d*)['\"]")
# set_error_handler 回调里打印秘密 + 用户输入参与 .= 拼接:
# 传数组让拼接报错(Array to string conversion), 错误回调把秘密吐出来
ERRHANDLER_RE = re.compile(r"set_error_handler", re.I)
CONCAT_RE = re.compile(r"(\$\w+)\s*\.?=(?:\s*\.)?\s*(\$\w+)")
# file_get_contents($text,'r') === "literal" → data://text/plain,literal 满足
# 攻击点: 内容校验参数(参数被当文件路径读且比对固定串)
FGC_CMP_RE = re.compile(
    r"file_get_contents\s*\(\s*(\$\w+)[^)]*\)\s*={2,3}\s*['\"]([^'\"]{2,200})['\"]")
# include($file) / require($file): 参数是包含点, 候选由调用方按上下文给
# (php://filter 读本地文件名等); 攻击点: 包含参数
INCLUDE_RE = re.compile(r"\b(?:include|require)(?:_once)?\s*\(?\s*(\$\w+)")

# 松散比较两侧: 函数包裹/裸变量/字符串字面量/数字字面量(严格 === 不参与混淆, 不收)
_CMP_SIDE = r"(?:\w+\s*\(\s*\$\w+\s*\)|\$\w+|['\"][^'\"]*['\"]|-?\d+\.?\d*)"
LOOSE_CMP_RE = re.compile(
    r"(" + _CMP_SIDE + r")\s*(==|!=)\s*(" + _CMP_SIDE + r")")

# PHP is_numeric 认的数字串形态(纯数字/小数/科学计数, PHP7 起 0x 十六进制不算)
_NUM_STR_RE = re.compile(r"^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$")

MAGIC_HASHES = [
    "ffifdyop", "QNKCDZO", "240610708", "s878926199a",
    "s155964671a", "s214587387a", "0e1137126905",
]


def is_numeric_str(s: str) -> bool:
    return bool(_NUM_STR_RE.match(s or ""))


@dataclass
class Puzzle:
    """一条"用户输入参与的校验条件"。"""
    param: str                     # 请求参数名
    method: str                    # GET / POST / COOKIE(REQUEST 按 GET)
    kind: str                      # loose / hash0e / strcmp
    literal: str = ""              # 比较字面量(松散比较/strcmp)
    algo: str = "md5"              # hash0e 用的摘要算法
    want_numeric: bool = False     # 源码要求数字串(!is_numeric → exit 型)
    reject_numeric: bool = False   # 源码拒绝数字串(is_numeric → exit 型)

    def desc(self) -> str:
        head = {"loose": f"松散比较 == {self.literal!r}",
                "hash0e": f"{self.algo}($v) == 0e...",
                "strcmp": f"strcmp($v, {self.literal!r})",
                "errhandler": ".= 拼接输入 × set_error_handler 打印",
                "filecontent": f"file_get_contents($v) == {self.literal!r}",
                "include": "include($v) 包含点"}[self.kind]
        guard = (" [要求数字串]" if self.want_numeric
                 else " [拒绝数字串]" if self.reject_numeric else "")
        return f"{self.method} {self.param}: {head}{guard}"


def _guard_polarity(php: str) -> Tuple[Dict[str, bool], Dict[str, bool]]:
    """返回 ({var: 要求数字串}, {var: 拒绝数字串字串})。

    只有 !is_numeric+exit(必须数字)和 is_numeric+exit(必须非数字)两种
    方向读得准; 无 exit 的裸 is_numeric 失败分支可能是 echo(拒绝数字)也
    可能是放行条件(要求数字), 不猜 —— 两种候选都留, 多花一两个请求。"""
    want: Dict[str, bool] = {}
    reject: Dict[str, bool] = {}
    for bang, var, tail in GUARD_RE.findall(php):
        exits = bool(re.search(r"\b(exit|die|return)\b", tail))
        if bang and exits:          # if(!is_numeric($v)) exit → 必须数字串
            want[var] = True
        elif not bang and exits:    # if(is_numeric($v)) exit → 必须非数字串
            reject[var] = True
    return want, reject


def _resolve_side(side: str, inputs: Dict[str, Tuple[str, str]],
                  strs: Dict[str, str]):
    """比较侧归类: ('user', param) / ('lit', 值) / None(认不出)。"""
    side = side.strip()
    if side.startswith(("'", '"')):
        return ("lit", side[1:-1])
    if re.fullmatch(r"-?\d+\.?\d*", side):     # 数字字面量(== 404 型)
        return ("lit", side)
    if side.startswith("$"):
        if side in inputs:
            return ("user", side)
        if side in strs:
            return ("lit", strs[side])
        return None
    m = re.match(r"(\w+)\s*\(\s*(\$\w+)\s*\)$", side)   # func($var) 包装
    if m and m.group(2) in inputs:
        return ("user", m.group(2))
    return None


def extract_puzzles(php: str) -> List[Puzzle]:
    """从泄露源码提取校验条件; 无用户输入参与时返回空表。"""
    inputs: Dict[str, Tuple[str, str]] = {}      # $var -> (method, param)
    for var, how, name in ASSIGN_INPUT_RE.findall(php):
        method = {"GET": "GET", "POST": "POST", "REQUEST": "GET",
                  "COOKIE": "COOKIE"}[how]
        inputs[var] = (method, name)
    if not inputs:
        return []
    # 取值别名跟到不动点(intval 链可套两层): $v = intval($key) → $v 也是输入
    for _ in range(3):
        grew = False
        for rx in (ALIAS_FN_RE, ALIAS_CAST_RE):
            for dst, src in rx.findall(php):
                if src in inputs and dst not in inputs:
                    inputs[dst] = inputs[src]
                    grew = True
        if not grew:
            break
    strs = {var: val for var, val in ASSIGN_STR_RE.findall(php)}
    want, reject = _guard_polarity(php)
    out: List[Puzzle] = []
    seen: set = set()

    def add(pz: Puzzle, var: str):
        key = (pz.param, pz.kind, pz.literal, pz.algo)
        if key in seen:
            return
        seen.add(key)
        # 守卫可能打在 $pin 上而比较用别名 $v = intval($pin):
        # 按"同一输入的不同变量名"回查守卫极性
        w = rj = False
        for cand in (var, *[v for v, e in inputs.items() if e == inputs[var]]):
            if want.get(cand) or reject.get(cand):
                w, rj = want.get(cand, False), reject.get(cand, False)
                break
        pz.want_numeric, pz.reject_numeric = w, rj
        # 守卫方向互斥时两者都不设(读歪了不如不过滤, 候选也就 3 个)
        if pz.want_numeric and pz.reject_numeric:
            pz.want_numeric = pz.reject_numeric = False
        out.append(pz)

    for algo, var, lit in HASH0E_RE.findall(php):
        if var in inputs:
            method, param = inputs[var]
            add(Puzzle(param, method, "hash0e", algo=algo), var)
    for var, lit in STRCMP_RE.findall(php):
        if var in inputs:
            method, param = inputs[var]
            add(Puzzle(param, method, "strcmp", literal=lit), var)
    # 错误回调打印型: set_error_handler(打印秘密) + .= 拼接用户输入
    if ERRHANDLER_RE.search(php):
        for dst, src in CONCAT_RE.findall(php):
            if src in inputs:
                method, param = inputs[src]
                add(Puzzle(param, method, "errhandler"), src)
                break
    # 内容校验型: file_get_contents($v) === 字面量 → data:// 包装
    for var, lit in FGC_CMP_RE.findall(php):
        if var in inputs:
            method, param = inputs[var]
            add(Puzzle(param, method, "filecontent", literal=lit), var)
    # 包含点: include($v) —— 候选由 srcsolve 按上下文(挖到的本地文件名)给
    for var in INCLUDE_RE.findall(php):
        if var in inputs:
            method, param = inputs[var]
            add(Puzzle(param, method, "include"), var)
    for left, _op, right in LOOSE_CMP_RE.findall(php):
        li = _resolve_side(left, inputs, strs)
        ri = _resolve_side(right, inputs, strs)
        pair = None
        if li and ri and li[0] != ri[0]:
            pair = (li, ri) if li[0] == "user" else (ri, li)
        if not pair:
            continue
        (kind_u, var), (_kind_l, lit) = pair
        method, param = inputs[var]
        add(Puzzle(param, method, "loose", literal=lit), var)
    return out


def puzzle_candidates(pz: Puzzle) -> List[Tuple[str, str, bool]]:
    """推导 (提交值, 缘由, 是否数组提交), 按守卫方向过滤。"""
    if pz.kind == "hash0e":
        return [(v, f"{pz.algo} magic hash 明文", False)
                for v in MAGIC_HASHES]
    if pz.kind == "strcmp":
        return [("1", "strcmp 数组绕过(name[]=)", True)]
    if pz.kind == "errhandler":
        # 数组让 .= 拼接报错, set_error_handler 回调把秘密打印出来
        return [("1", "数组触发错误回调打印", True)]
    if pz.kind == "filecontent":
        # data:// 内联包装让 file_get_contents 读到指定字面量内容
        return [("data://text/plain," + (pz.literal or ""),
                 "data:// 满足内容校验", False)]
    if pz.kind == "include":
        return []          # 候选依赖上下文(本地文件名), 由 srcsolve 注入
    vals: List[Tuple[str, str, bool]] = []
    m = re.match(r"\s*(-?\d+)", pz.literal or "")
    if m:
        prefix = m.group(1)
        vals.append((prefix, "字面量前导数字(intval 语义)", False))
        vals.append((prefix + "x", "前缀+字母(intval 同值, 非数字串)", False))
    else:
        vals.append(("0", "双方 intval 归零", False))
        vals.append(("0x", "intval 归零且非数字串", False))
    if pz.want_numeric:
        vals = [v for v in vals if is_numeric_str(v[0])]
    elif pz.reject_numeric:
        vals = [v for v in vals if not is_numeric_str(v[0])]
    return vals


# ── 文件写入代码注入面: 用户输入被引号拼进写入 .php 的字符串 ──
# 形如 $code .= '\'' . $value; file_put_contents($name.php, $code)
# 输入可能经 数组字面量/foreach/直接赋值 流入, 不做数据流追踪(过拟合),
# 只要求: 有 file_put_contents + 取了超全局参数 + 存在字符串拼接写入痕迹
FILEWRITE_RE = re.compile(r"\bfile_put_contents\b", re.I)
SUPERGLOBAL_RE = re.compile(r"\$_(GET|POST|REQUEST)\[['\"](\w+)['\"]\]")
CONCAT_ANY_RE = re.compile(r"\$\w+\s*\.?=\s*[^;]{0,60}\.\s*\$\w+")
WRITE_NAME_RE = re.compile(r"\$\w+\s*=\s*[^;]{0,80}\.\s*[\"']\.php[\"']")


def extract_filewrite(php: str) -> List[Tuple[str, str, str]]:
    """返回 [(method, param, quote)]: 写文件 + 超全局输入 + 拼接证据。

    quote 是默认包裹引号('), 逃逸载荷单双引号形态都会试。
    """
    if not FILEWRITE_RE.search(php):
        return []
    out = [(m.group(1), m.group(2), "'")
           for m in SUPERGLOBAL_RE.finditer(php)]
    if not out:
        return []
    if not (CONCAT_ANY_RE.search(php) or WRITE_NAME_RE.search(php)):
        return []          # 没有拼接写入痕迹, 不算这个面
    return out
