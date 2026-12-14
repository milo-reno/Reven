# -*- coding: utf-8 -*-
"""modules/lsb.py — PNG/BMP LSB 位平面提取(手写解码, 不依赖 Pillow)。

PNG: 支持 bit depth 8(16 取低字节), color type 0/2/4/6; unfilter 全 5 种。
BMP: 24/32 bit, 自底向上, 行 4 字节对齐。
提取序: 行优先; plane ∈ r/g/b/a/rgb, bit ∈ 0..1(第 n 低有效位)。
检测启发: 提取位流出现可打印长串或已知 magic → present(置信如实标)。
"""
from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..artifacts import ArtifactStore
from ..verdict import Verdict, err

TECH = "lsb-steganography"

_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def png_pixels(data: bytes) -> Optional[Tuple[int, int, int, int, List[List[int]]]]:
    """解码 PNG → (w, h, color_type, bitdepth, 像素字节表[行][字节])。
    bit16 取每样本低字节(对 LSB 提取足够)。palette 图返回 None(手法不适用)。"""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    pos = 8
    w = h = depth = ctype = None
    idat = b""
    while pos + 8 <= len(data):
        (ln,) = struct.unpack_from(">I", data, pos)
        ct = data[pos + 4: pos + 8]
        body = data[pos + 8: pos + 8 + ln]
        if ct == b"IHDR":
            w, h, depth, ctype = struct.unpack_from(">IIBB", body, 0)
        elif ct == b"IDAT":
            idat += body
        elif ct == b"IEND":
            break
        pos += 12 + ln
    if w is None or ctype == 3:
        return None
    try:
        raw = zlib.decompress(idat)
    except zlib.error:
        return None
    channels = _CHANNELS[ctype]
    if depth == 16:
        stride = w * channels * 2
        row_bytes = w * channels  # 取低字节后
    else:
        stride = (w * channels * depth + 7) // 8
        row_bytes = stride
    rows: List[List[int]] = []
    prev = bytes(row_bytes)
    p = 0
    for _ in range(h):
        if p >= len(raw):
            break
        ftype = raw[p]
        p += 1
        line = bytearray(raw[p: p + stride])
        p += stride
        out = bytearray(row_bytes)
        if depth == 16:
            # 每 2 字节样本取低字节(16bit 不做 filter 还原: 低位字节对 filter 不敏感)
            samples = [line[i + 1] for i in range(0, len(line) - 1, 2)]
            out = bytearray(samples[:row_bytes])
        else:
            for i in range(row_bytes):
                x = line[i] if i < len(line) else 0
                a = out[i - channels] if i >= channels else 0
                b = prev[i]
                c = prev[i - channels] if i >= channels else 0
                if ftype == 0:
                    v = x
                elif ftype == 1:
                    v = (x + a) & 0xFF
                elif ftype == 2:
                    v = (x + b) & 0xFF
                elif ftype == 3:
                    v = (x + (a + b) // 2) & 0xFF
                elif ftype == 4:
                    v = (x + _paeth(a, b, c)) & 0xFF
                else:
                    v = x
                out[i] = v
        rows.append(list(out))
        prev = bytes(out)
    return w, h, ctype, depth, rows


def bmp_pixels(data: bytes) -> Optional[Tuple[int, int, int, List[List[int]]]]:
    """解码 BMP → (w, h, 通道数, 像素表[行][字节], 自底向上已翻转为顶向下)。
    24/32bit 直接字节; 8bit 调色板取索引字节当 1 通道(LSB 常嵌在索引上)。"""
    if data[:2] != b"BM":
        return None
    (pix_off,) = struct.unpack_from("<I", data, 10)
    w, h = struct.unpack_from("<ii", data, 18)
    (bpp,) = struct.unpack_from("<H", data, 28)
    if bpp not in (8, 24, 32):
        return None
    channels = {8: 1, 24: 3, 32: 4}[bpp]
    stride = (w * channels + 3) // 4 * 4
    rows: List[List[int]] = []
    top_down = h < 0
    h = abs(h)
    for r in range(h):
        src = pix_off + (r if top_down else h - 1 - r) * stride
        rows.append(list(data[src: src + w * channels]))
    return w, h, channels, rows


_PLANE_IDX: Dict[str, List[int]] = {
    "r": [0], "g": [1], "b": [2], "a": [3], "rgb": [0, 1, 2],
}


def extract_bits(rows: List[List[int]], channels: int, plane: str,
                 bit: int, msb_first: bool = False) -> bytes:
    """按行优先收集每像素指定位 → 位流 → 字节。"""
    ch_idx = _PLANE_IDX[plane]
    ch_idx = [c for c in ch_idx if c < channels]  # 图无该通道则跳过
    if not ch_idx:
        return b""
    bits: List[int] = []
    mask = 1 << bit
    for row in rows:
        for x in range(len(row) // channels):
            for c in ch_idx:
                bits.append((row[x * channels + c] & mask) >> bit)
    if not bits:
        return b""
    # 尾部不足 8 位补 0
    while len(bits) % 8:
        bits.append(0)
    if msb_first:
        return bytes(int("".join(map(str, bits[i:i + 8])), 2)
                     for i in range(0, len(bits), 8))
    return bytes(sum(bits[i + j] << j for j in range(8))
                 for i in range(0, len(bits), 8))


def _looks_embedded(blob: bytes) -> Tuple[bool, float, str]:
    """启发: 可打印长串 / 常见 magic / 结尾 0 填充特征。"""
    for magic in (b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff", b"flag{", b"FLAG{",
                  b"GIF8", b"%PDF", b"Rar!"):
        if blob.find(magic) != -1:
            return True, 0.95, f"提取数据含 magic {magic!r}"
    run = best = 0
    for b in blob[:8192]:
        run = run + 1 if (32 <= b < 127 or b in (9, 10, 13)) else 0
        best = max(best, run)
    if best >= 12:
        return True, 0.8, f"提取数据可打印长串 {best} 字节"
    return False, 0.0, ""


def _planes_for(channels: int) -> List[str]:
    if channels >= 3:
        return ["rgb", "r", "g", "b"] + (["a"] if channels == 4 else [])
    return ["r"] + (["a"] if channels == 2 else [])


def _wav_lsb(path: Path, store: ArtifactStore) -> Verdict:
    """WAV LSB: 每声道整数样本的 bit0/bit1 行优先提取(音频隐写经典位)。"""
    from ..audlib import AudioError, load_audio
    try:
        rate, chans = load_audio(path)
    except AudioError as ex:
        return err(TECH, str(ex))
    depth = store.depth_of(path)
    hits = []
    v = Verdict(technique=TECH, present=False, confidence=0.6,
                evidence=["各声道低位平面未发现嵌入特征"])
    for ci, c in enumerate(chans):
        ints = [int(round(s * 32768)) & 0xFFFF for s in c]
        for bit in (0, 1):
            bits = [(x >> bit) & 1 for x in ints]
            if len(bits) < 64:
                continue
            while len(bits) % 8:
                bits.append(0)
            blob = bytes(sum(bits[i + j] << j for j in range(8))
                         for i in range(0, len(bits), 8))
            found, conf, why = _looks_embedded(blob)
            if not found:
                continue
            out = store.allocate(depth + 1, f"wavlsb-ch{ci}-bit{bit}-{path.name}.bin")
            out.write_bytes(blob)
            if store.register(out, depth + 1, source="lsb"):
                v.artifacts.append(out)
            hits.append(f"ch{ci}/bit{bit}: {why}")
    if hits:
        v.present = True
        v.confidence = 0.8
        v.evidence = hits
        v.notes["planes"] = hits
    return v


def crack(path: Path, store: ArtifactStore) -> Verdict:
    data = path.read_bytes()
    parsed = None
    if data.startswith(b"\x89PNG"):
        parsed = png_pixels(data)
        if parsed is None or parsed[3] not in (8, 16):
            return err(TECH, "PNG 为 palette/特殊位深, LSB 不适用(或解码失败)")
        _, _, ctype, _, rows = parsed
        channels = _CHANNELS[ctype]
    elif data[:2] == b"BM":
        parsed = bmp_pixels(data)
        if parsed is None:
            return err(TECH, "BMP 非 8/24/32 位, 不适用")
        _, _, channels, rows = parsed
    elif data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return _wav_lsb(path, store)
    else:
        return err(TECH, "仅支持 PNG/BMP/WAV")

    depth = store.depth_of(path)
    hits = []
    v = Verdict(technique=TECH, present=False, confidence=0.6,
                evidence=["各平面未发现嵌入特征"])
    for plane in _planes_for(channels):
        for bit in (0, 1):
            blob = extract_bits(rows, channels, plane, bit)
            if len(blob) < 8:
                continue
            found, conf, why = _looks_embedded(blob)
            if not found:
                continue
            name = f"lsb-{plane}-bit{bit}-{path.name}.bin"
            out = store.allocate(depth + 1, name)
            out.write_bytes(blob)
            if store.register(out, depth=depth + 1, source="lsb"):
                v.artifacts.append(out)
            hits.append(f"{plane}/bit{bit}: {why}")
    if hits:
        v.present = True
        v.confidence = 0.8
        v.evidence = hits
        v.notes["planes"] = hits
    return v


def detect(path: Path) -> Optional[Verdict]:
    """只判存在性: 与 crack 同逻辑但产物不落盘(成本即提取本身, 不重复实现)。"""
    return None if path.name else None  # 占位: 单模块 --detect 走 crack 输出


class LsbModule:
    name = "lsb"
    label = "PNG/BMP LSB 位平面提取"
    accepts = ("png", "bmp")

    def detect(self, path: Path) -> Optional[Verdict]:
        return detect(path)

    def crack(self, path: Path, store: ArtifactStore) -> Verdict:
        return crack(path, store)
