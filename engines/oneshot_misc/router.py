# -*- coding: utf-8 -*-
"""router.py — 文件类型嗅探(magic 优先) → 模块候选预排序。

三层信号(DESIGN.md §6): magic bytes > 平台 MIME > 扩展名。
返回的模块列表是「候选有序表」, engine 依序执行; bytes-any 模块(encchain)垫底。
"""
from __future__ import annotations

from pathlib import Path
from typing import List, Optional

# 模块名常量(避免字符串散落)
M_ZIPFAKE, M_ZIPCRACK = "zipfake", "zipcrack"
M_ENCCHAIN, M_QRDECODE = "encchain", "qrdecode"
M_IMGMETA, M_LSB, M_CARVE, M_PCAP = "imgmeta", "lsb", "carve", "pcap"
M_RARFAKE, M_AUDMORSE, M_STEGHIDE = "rarfake", "audmorse", "steghide"

_ROUTES = {
    "zip":   [M_ZIPFAKE, M_ZIPCRACK, M_CARVE],
    "png":   [M_IMGMETA, M_LSB, M_QRDECODE, M_STEGHIDE, M_CARVE],
    "jpg":   [M_IMGMETA, M_QRDECODE, M_STEGHIDE, M_CARVE],
    "gif":   [M_IMGMETA, M_QRDECODE, M_CARVE],
    "bmp":   [M_LSB, M_QRDECODE, M_STEGHIDE, M_CARVE],
    "wav":   [M_AUDMORSE, M_LSB, M_STEGHIDE, M_CARVE],
    "mp3":   [M_AUDMORSE, M_CARVE],
    "flac":  [M_AUDMORSE, M_CARVE],
    "ogg":   [M_AUDMORSE, M_CARVE],
    "pcap":  [M_PCAP, M_CARVE],
    "pcapng": [M_PCAP, M_CARVE],
    "gzip":  [M_CARVE],
    "pdf":   [M_CARVE],
    "rar":   [M_RARFAKE, M_CARVE],
    "7z":    [M_CARVE],
}
_BYTES_ANY = [M_ENCCHAIN]
_FALLBACK = [M_CARVE] + _BYTES_ANY   # 未知类型: 雕刻 + 编码链

# (magic, offset, 类型)
_MAGICS = [
    (b"PK\x03\x04", 0, "zip"),
    (b"PK\x05\x06", 0, "zip"),      # 空 zip
    (b"\x89PNG", 0, "png"),
    (b"\xff\xd8\xff", 0, "jpg"),
    (b"GIF87a", 0, "gif"),
    (b"GIF89a", 0, "gif"),
    (b"BM", 0, "bmp"),
    (b"\xd0\xcf\x11\xe0", 0, "ole"),   # 老 Office; P0 只当未知容器给 carve
    (b"%PDF", 0, "pdf"),
    (b"Rar!\x1a\x07", 0, "rar"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z"),
    (b"\x1f\x8b", 0, "gzip"),
    (b"\xa1\xb2\xc3\xd4", 0, "pcap"),
    (b"\xd4\xc3\xb2\xa1", 0, "pcap"),
    (b"\xa1\xb2\x3c\x4d", 0, "pcap"),  # ns 精度
    (b"\x4d\x3c\xb2\xa1", 0, "pcap"),
    (b"\x0a\x0d\x0d\x0a", 0, "pcapng"),
    (b"ID3", 0, "mp3"),
    (b"\xff\xfb", 0, "mp3"),
    (b"\xff\xf3", 0, "mp3"),
    (b"\xff\xf2", 0, "mp3"),
    (b"fLaC", 0, "flac"),
    (b"OggS", 0, "ogg"),
]
_EXT_MAP = {
    ".zip": "zip", ".png": "png", ".jpg": "jpg", ".jpeg": "jpg", ".gif": "gif",
    ".bmp": "bmp", ".pcap": "pcap", ".pcapng": "pcapng", ".pdf": "pdf",
    ".rar": "rar", ".7z": "7z", ".gz": "gzip", ".tar": "tar", ".txt": "txt",
    ".wav": "wav", ".mp3": "mp3", ".flac": "flac", ".ogg": "ogg",
}


def sniff(path: Path) -> Optional[str]:
    """文件类型键; 识别不出返回 None(engine 走 fallback)。"""
    try:
        with open(path, "rb") as f:
            head = f.read(64)
    except OSError:
        return None
    for magic, off, kind in _MAGICS:
        if head[off:off + len(magic)] == magic:
            return kind
    ext = Path(path).suffix.lower()
    return _EXT_MAP.get(ext)


def match(path: Path) -> List[str]:
    """该文件应跑的模块候选(有序)。"""
    kind = sniff(path)
    if kind is None:
        return list(_FALLBACK)
    mods = list(_ROUTES.get(kind, []))
    if kind in ("png", "jpg", "gif", "bmp"):
        pass  # 图片类: encchain 由可打印率预筛, 不全局垫底
    else:
        mods += _BYTES_ANY
    if M_CARVE not in mods:
        mods.append(M_CARVE)
    return mods


def kind_of(path: Path) -> Optional[str]:
    return sniff(path)
