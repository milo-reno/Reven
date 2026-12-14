# -*- coding: utf-8 -*-
"""encoding/chains.py — 编码家族纯函数(判定 + 解码), 零状态零 IO。

判定哲学与模块铁律一致: classify 回答「这串数据像哪种编码」(手法存在性),
decode 回答「解出来是什么」(产物)。全部可单测。
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import string
from typing import List, Optional, Tuple

B64_STD = re.compile(rb"^[A-Za-z0-9+/]+={0,2}$")
B64_URL = re.compile(rb"^[A-Za-z0-9_\-=]+$")
B32 = re.compile(rb"^[A-Z2-7]+={0,6}$")
B16 = re.compile(rb"^(?:[0-9A-Fa-f]{2})+$")
B62 = re.compile(rb"^[0-9A-Za-z]+$")
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
A85 = re.compile(rb"^[!-u]+$")

_PRINTABLE = set(bytes(string.printable[:-5], "ascii"))  # 去掉 \x0b\x0c

# 解码出二进制但带文件头 = 载荷藏文件(正当形态, 不按可打印率拒收)
_FILE_MAGICS = (b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"Rar!",
                b"7z\xbc\xaf", b"%PDF", b"BZh", b"\x1f\x8b", b"SQLite format",
                b"BM", b"\xff\xd8", b"\x00\x00\x01\x00")


def _magic_conf(decoded: bytes) -> float:
    head = decoded[:64]
    if any(head.startswith(m) for m in _FILE_MAGICS):
        return 0.9
    if any(m in decoded[:4096] for m in (b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff")):
        return 0.75
    return 0.0


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for b in data if b in _PRINTABLE or b in (9, 10, 13)) / len(data)


def b58decode(data: bytes) -> Optional[bytes]:
    try:
        s = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not s or any(c not in B58_ALPHABET for c in s):
        return None
    num = 0
    for c in s:
        num = num * 58 + B58_ALPHABET.index(c)
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    # bitcoin 风格前导 1 = 前导 0x00
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def rot_n(data: bytes, n: int) -> bytes:
    out = bytearray()
    for b in data:
        if 97 <= b <= 122:
            out.append((b - 97 + n) % 26 + 97)
        elif 65 <= b <= 90:
            out.append((b - 65 + n) % 26 + 65)
        else:
            out.append(b)
    return bytes(out)


def _try_b64(data: bytes, urlsafe: bool = False) -> Optional[bytes]:
    d = data.strip()
    if len(d) < 8 or len(d) % 4 != 0:
        # 长度非 4 倍数时补齐一次再试(赛题常少 padding)
        pad = (-len(d)) % 4
        if pad == 3:
            return None
        d = d + b"=" * pad
    try:
        return (base64.urlsafe_b64decode if urlsafe else base64.b64decode)(d, validate=True)
    except (binascii.Error, ValueError):
        return None


def classify(data: bytes) -> List[Tuple[str, float]]:
    """返回 [(编码名, 置信)] 按置信降序; 空表 = 不像任何编码(手法不存在)。
    置信综合: 字符集约束满足 + 解码结果可打印率。
    输入先剥全部空白(标准 b64 按 76 字符换行包裹是常态)。"""
    d = b"".join(data.split())
    if len(d) < 8:
        return []
    out: List[Tuple[str, float]] = []

    def _consider(name: str, decoded: Optional[bytes], charset_ok: bool, min_conf: float) -> None:
        if decoded is None or not decoded:
            return
        pr = printable_ratio(decoded)
        if pr >= 0.85 and charset_ok:
            out.append((name, round(min(min_conf + pr * 0.2, 1.0), 2)))
            return
        mc = _magic_conf(decoded)
        if mc >= 0.75 and charset_ok:
            out.append((name, mc))

    if B64_STD.match(d):
        _try_variants = [("base64", _try_b64(d, False))]
        for name, dec in _try_variants:
            _consider(name, dec, True, 0.6)
    if B64_URL.match(d) and (b"-" in d or b"_" in d):
        _consider("base64url", _try_b64(d, True), True, 0.6)
    if B32.match(d) and len(d) % 8 == 0:
        try:
            _consider("base32", base64.b32decode(d, casefold=False), True, 0.6)
        except (binascii.Error, ValueError):
            pass
    if B16.match(d) and len(d) % 2 == 0:
        try:
            _consider("hex", binascii.unhexlify(d), True, 0.7)
        except (binascii.Error, ValueError):
            pass
    if B62.match(d) and any(c in b"0123456789" for c in d[:4]):
        b58_bytes = B58_ALPHABET.encode()
        _consider("base58", b58decode(d),
                  all(c in b58_bytes for c in d), 0.5)
    # rot13: 纯字母且解出后英文可读性提升(有常见词)
    if re.fullmatch(rb"[A-Za-z ]+", d):
        r13 = rot_n(d, 13)
        if re.search(rb"[aeotAEOT]", r13) and printable_ratio(r13) == 1.0:
            out.append(("rot13", 0.5))
    # URL 编码: %XX 占比
    pct = len(re.findall(rb"%[0-9A-Fa-f]{2}", d))
    if pct >= 3 and pct * 3 >= len(d) // 2:
        try:
            dec = codecs.decode(d.decode("ascii"), "unicode_escape").encode("latin-1")
            _consider("url", dec, True, 0.6)
        except (UnicodeDecodeError, UnicodeEncodeError):
            pass
    out.sort(key=lambda t: -t[1])
    return out


def decode(data: bytes, name: str) -> Optional[bytes]:
    """按编码名解码; 失败返回 None。"""
    d = b"".join(data.split())
    try:
        if name == "base64":
            return _try_b64(d, False)
        if name == "base64url":
            return _try_b64(d, True)
        if name == "base32":
            return base64.b32decode(d, casefold=False)
        if name == "hex":
            return binascii.unhexlify(d)
        if name == "base58":
            return b58decode(d)
        if name == "rot13":
            return rot_n(d, 13)
        if name == "url":
            import urllib.parse
            return urllib.parse.unquote_to_bytes(d.decode("ascii"))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return None


def decode_chain(data: bytes, max_depth: int = 8) -> Tuple[List[Tuple[str, bytes]], bytes]:
    """贪心解码链: 每层取 classify 最高置信者, 不可再解或达深度上限停。
    返回 ([(层编码名, 层产物)], 最终数据)。链本身就是证据(DESIGN.md §8)。"""
    layers: List[Tuple[str, bytes]] = []
    cur = b"".join(data.split())
    for _ in range(max_depth):
        cands = classify(cur)
        if not cands:
            break
        name, conf = cands[0]
        if conf < 0.6:
            break
        dec = decode(cur, name)
        if dec is None or dec == cur:
            break
        layers.append((name, dec))
        cur = dec
    return layers, cur
