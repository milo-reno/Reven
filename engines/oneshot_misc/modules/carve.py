# -*- coding: utf-8 -*-
"""modules/carve.py — 嵌入文件雕刻(magic 扫描 + 结构感知截取)。

对任意输入扫 magic, 按格式结构算边界(PNG chunk 链 / JPEG 到 EOI /
zip 到 EOCD / gzip 用 decompressobj.unused_data 反推流长 / pdf 到 %%EOF),
截出完整内层文件。兜底: 无法算边界时截到下一个 magic 或 EOF。
"""
from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import List, Optional, Tuple

from ..artifacts import ArtifactStore
from ..verdict import Verdict, err

TECH = "embedded-file"

# (magic, 扩展名)
_SIGS: List[Tuple[bytes, str]] = [
    (b"\x89PNG", ".png"),
    (b"PK\x03\x04", ".zip"),
    (b"\xff\xd8\xff", ".jpg"),
    (b"GIF87a", ".gif"),
    (b"GIF89a", ".gif"),
    (b"Rar!\x1a\x07", ".rar"),
    (b"7z\xbc\xaf\x27\x1c", ".7z"),
    (b"%PDF", ".pdf"),
    (b"BM", ".bmp"),          # BM 误报多, 由结构长度过滤
    (b"\x1f\x8b", ".gz"),
    (b"\xa1\xb2\xc3\xd4", ".pcap"),
    (b"\xd4\xc3\xb2\xa1", ".pcap"),
    (b"\x0a\x0d\x0d\x0a", ".pcapng"),
    (b"SQLite format 3\x00", ".sqlite"),
    (b"-----BEGIN", ".pem"),
]


def _len_png(data: bytes, off: int) -> Optional[int]:
    pos = off
    while pos + 8 <= len(data):
        (ln,) = struct.unpack_from(">I", data, pos)
        if data[pos + 4: pos + 8] == b"IEND":
            return pos + 12 + ln - off
        pos += 12 + ln
    return None


def _len_jpg(data: bytes, off: int) -> Optional[int]:
    idx = data.find(b"\xff\xd9", off)
    return idx - off + 2 if idx != -1 else None


def _len_zip(data: bytes, off: int) -> Optional[int]:
    # 嵌入 zip 以【第一个】EOCD 结束; rfind 会吃到外层容器的 EOCD 把内层切坏
    idx = data.find(b"PK\x05\x06", off)
    if idx == -1:
        return None
    (comment,) = struct.unpack_from("<H", data, idx + 20)
    end = idx + 22 + comment
    return min(end, len(data)) - off


def _len_gz(data: bytes, off: int) -> Optional[int]:
    if off + 10 > len(data) or data[off + 2] & 0x08 == 0 and data[off + 3] & 0x0E == 0:
        # 无 FNAME/FCOMMENT/FEXTRA 时数据从 off+10 开始
        start = off + 10
    else:
        p = off + 10
        flags = data[off + 3]
        if flags & 0x04:  # FEXTRA
            (xl,) = struct.unpack_from("<H", data, p)
            p += 2 + xl
        if flags & 0x08:  # FNAME
            p = data.find(b"\x00", p) + 1
        if flags & 0x10:  # FCOMMENT
            p = data.find(b"\x00", p) + 1
        if flags & 0x02:  # FHCRC
            p += 2
        start = p
    try:
        d = zlib.decompressobj(-15)
        d.decompress(data[start:])
        consumed = len(data) - start - len(d.unused_data)
        return start + consumed + 8 - off  # +CRC32+ISIZE
    except zlib.error:
        return None


def _len_pdf(data: bytes, off: int) -> Optional[int]:
    idx = data.find(b"%%EOF", off)
    return idx - off + 5 if idx != -1 else None


_LEN_FNS = {
    ".png": _len_png, ".jpg": _len_jpg, ".zip": _len_zip,
    ".gz": _len_gz, ".pdf": _len_pdf,
}

_MIN_LEN = {".bmp": 70, ".pem": 30}


def _bmp_valid(data: bytes, off: int) -> bool:
    """BM 误报多(压缩流里随手可撞): 头部字段必须自洽才算真 BMP。"""
    if off + 54 > len(data):
        return False
    try:
        (pix_off,) = struct.unpack_from("<I", data, off + 10)
        w, h = struct.unpack_from("<ii", data, off + 18)
        (bpp,) = struct.unpack_from("<H", data, off + 28)
    except struct.error:
        return False
    if bpp not in (1, 4, 8, 24, 32):
        return False
    if not (1 <= abs(w) <= 20000 and 1 <= abs(h) <= 20000):
        return False
    filesize = struct.unpack_from("<I", data, off + 2)[0]
    total = len(data) - off
    if filesize not in (0, total) and filesize < 70:
        return False
    return 14 + 40 <= pix_off <= total


def scan(data: bytes) -> List[Tuple[int, str, int]]:
    """[(偏移, 扩展名, 长度)]; 结构感知算长, 失败兜底(到下一 magic)。"""
    out: List[Tuple[int, str, int]] = []
    for magic, ext in _SIGS:
        start = 0
        while True:
            off = data.find(magic, start)
            if off == -1:
                break
            start = off + max(1, len(magic))
            # 头部 magic 的文件本身就是容器本体 → carve 只关心「嵌入」
            if off == 0:
                continue
            if ext == ".bmp" and not _bmp_valid(data, off):
                continue
            ln_fn = _LEN_FNS.get(ext)
            ln = ln_fn(data, off) if ln_fn else None
            if ln is None or ln < _MIN_LEN.get(ext, 16) or ln > len(data) - off:
                # 兜底: 截到下一个 magic 或 EOF
                nxt = len(data)
                for m2, _ in _SIGS:
                    n = data.find(m2, off + len(magic))
                    if n != -1:
                        nxt = min(nxt, n)
                ln = nxt - off
                if ln < _MIN_LEN.get(ext, 16) or ln > len(data) - off:
                    continue
            out.append((off, ext, ln))
    out.sort()
    # 去重叠(嵌套 magic 保留更长/更早者)
    dedup: List[Tuple[int, str, int]] = []
    for item in out:
        if dedup and item[0] < dedup[-1][0] + dedup[-1][2]:
            continue
        dedup.append(item)
    return dedup


def crack(path: Path, store: ArtifactStore) -> Verdict:
    try:
        data = path.read_bytes()
    except OSError as ex:
        return err(TECH, f"读取失败: {ex}")
    found = scan(data)
    if not found:
        return Verdict(technique=TECH, present=False, confidence=0.9,
                       evidence=["未发现嵌入文件 magic"])
    depth = store.depth_of(path)
    v = Verdict(technique=TECH, present=True, confidence=0.95,
                evidence=[f"发现 {len(found)} 个嵌入文件候选"])
    for off, ext, ln in found:
        blob = data[off: off + ln]
        out = store.allocate(depth + 1, f"carve-@0x{off:x}{ext}")
        out.write_bytes(blob)
        if store.register(out, depth=depth + 1, source="carve"):
            v.artifacts.append(out)
            v.evidence.append(f"@0x{off:x} {ext} ({ln}B)")
    return v


class CarveModule:
    name = "carve"
    label = "嵌入文件雕刻"
    accepts = ("any",)

    def detect(self, path: Path) -> Optional[Verdict]:
        try:
            found = scan(path.read_bytes())
        except OSError:
            return None
        return Verdict(technique=TECH, present=bool(found), confidence=0.9,
                       evidence=[f"{len(found)} 个嵌入候选"] if found else [])

    def crack(self, path: Path, store: ArtifactStore) -> Verdict:
        return crack(path, store)
