# -*- coding: utf-8 -*-
"""modules/imgmeta.py — 图片元数据手法: 宽高伪造 / 尾挂数据。

宽高伪造(确定性, 置信 1.0): PNG 每个 chunk 带 CRC32。IHDR 被改宽/高后其 CRC
必失配。修复: 用解压后的 IDAT 总长约束 stride 反推原始 (w,h), 再与原 CRC
比对(应精确命中), 重写 IHDR + 修 CRC。

JPEG 尾挂: FFD9 (EOI) 之后仍有字节 → carve 出尾挂产物(嵌 zip/明文是常态)。
PNG 尾挂: IEND 之后仍有字节同理。
"""
from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import List, Optional, Tuple

from ..artifacts import ArtifactStore
from ..verdict import Verdict, err

TECH_WH = "png-dimensions-tamper"
TECH_TRAIL = "image-trailing-data"

PNG_SIG = b"\x89PNG\r\n\x1a\n"


# ---------- PNG 结构 ----------

def _png_chunks(data: bytes) -> List[Tuple[str, int, int]]:
    """[(类型, 数据偏移, 数据长)] 按序; 坏 chunk 停。"""
    out = []
    pos = 8
    while pos + 8 <= len(data):
        (ln,) = struct.unpack_from(">I", data, pos)
        ctype = data[pos + 4: pos + 8]
        if pos + 12 + ln > len(data):
            break
        out.append((ctype.decode("latin-1"), pos + 8, ln))
        if ctype == b"IEND":
            break
        pos += 12 + ln
    return out


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def _png_idat_raw(data: bytes) -> Optional[bytes]:
    """全部 IDAT 拼接解压后的原始像素流(含每行 1 字节 filter 头)。"""
    buf = b""
    for ctype, off, ln in _png_chunks(data):
        if ctype == "IDAT":
            buf += data[off: off + ln]
    try:
        return zlib.decompress(buf)
    except zlib.error:
        return None


def _stride_bytes(width: int, bit_depth: int, color_type: int) -> int:
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    return (width * channels * bit_depth + 7) // 8


def _fix_ihdr(path: Path, store: ArtifactStore) -> Optional[Verdict]:
    """宽高伪造检测+修复; 非 png 或无篡改返回 None(交给其它手法)。"""
    data = path.read_bytes()
    if not data.startswith(PNG_SIG):
        return None
    chunks = _png_chunks(data)
    ihdr = next((c for c in chunks if c[0] == "IHDR"), None)
    if ihdr is None:
        return None
    _, off, ln = ihdr
    ihdr_data = data[off: off + ln]
    (crc_stored,) = struct.unpack_from(">I", data, off + ln)
    crc_calc = _crc32(b"IHDR" + ihdr_data)
    if crc_calc == crc_stored:
        return None  # IHDR 完好

    w, h, depth, ctype = struct.unpack_from(">IIBB", ihdr_data, 0)
    raw = _png_idat_raw(data)
    if raw is None:
        return Verdict(technique=TECH_WH, present=True, confidence=1.0,
                       evidence=[f"IHDR CRC 失配 @0x{off - 4:x}(存储 {crc_stored:08x} ≠ 实算 {crc_calc:08x}), IDAT 无法解压"],
                       notes={"width": w, "height": h})
    # stride 反推: ulen 必须被 (stride+1) 整除
    cands = []
    for cw in range(1, 20001):
        stride = _stride_bytes(cw, depth, ctype)
        rowlen = stride + 1
        if len(raw) % rowlen == 0:
            ch = len(raw) // rowlen
            if 1 <= ch <= 20000:
                # CRC 精确验证: 原始 IHDR 的 CRC 应等于候选参数重算值
                cands.append((cw, ch))
    fixed = None
    for cw, ch in cands:
        new_ihdr = struct.pack(">IIBBBBB", cw, ch, depth, ctype,
                               ihdr_data[10], ihdr_data[11], ihdr_data[12])
        if _crc32(b"IHDR" + new_ihdr) == crc_stored:
            fixed = (cw, ch)
            break
    v = Verdict(technique=TECH_WH, present=True, confidence=1.0,
                evidence=[f"IHDR CRC 失配 @0x{off - 4:x}(存储 {crc_stored:08x} ≠ 实算 {crc_calc:08x})",
                          f"当前宽高 {w}x{h}, IDAT 实际像素流 {len(raw)} 字节"])
    if fixed is None:
        # CRC 无候选命中(篡改者连 CRC 一起改了): 取 stride 整除的首个合理候选
        if cands:
            fixed = cands[0]
            v.confidence = 0.7
            v.evidence.append(f"CRC 被同步篡改, 按 stride 整除性取候选 {fixed[0]}x{fixed[1]}(置信降级)")
        else:
            v.evidence.append("stride 整除性无候选, 无法自动修复")
            return v
    cw, ch = fixed
    new_ihdr = struct.pack(">IIBBBBB", cw, ch, depth, ctype,
                           ihdr_data[10], ihdr_data[11], ihdr_data[12])
    out = bytearray(data)
    out[off: off + ln] = new_ihdr
    struct.pack_into(">I", out, off + ln, _crc32(b"IHDR" + new_ihdr))
    dst = store.allocate(store.depth_of(path) + 1, f"imgmeta-fixed-{path.name}")
    dst.write_bytes(bytes(out))
    v.artifacts.append(dst)
    v.notes["fixed"] = {"width": cw, "height": ch}
    v.evidence.append(f"修复为 {cw}x{ch}: {dst.name}")
    return v


# ---------- PNG 文本块(tEXt/zTXt/iTXt) ----------

def _png_texts(data: bytes) -> List[str]:
    """PNG 元数据文本块提取(经典隐写位之一)。zTXt 是 zlib 压缩的。"""
    out: List[str] = []
    for ctype, off, ln in _png_chunks(data):
        if ctype == "tEXt":
            out.append(data[off: off + ln].decode("latin-1", "replace"))
        elif ctype == "zTXt":
            try:
                body = data[off: off + ln]
                null = body.find(b"\x00")
                if null > 0:
                    out.append(body[:null].decode("latin-1", "replace") + ": "
                               + zlib.decompress(body[null + 1:]).decode("latin-1", "replace"))
            except zlib.error:
                continue
        elif ctype == "iTXt":
            body = data[off: off + ln]
            try:
                out.append(body.decode("utf-8", "replace"))
            except Exception:
                continue
    return out


_DATE_KEYS = ("date:create", "date:modify", "software", "xml:xliff")  # 编辑器噪声


def _png_text_verdict(path: Path, store: ArtifactStore) -> Optional[Verdict]:
    """tEXt 存在且有非噪声内容才算手法命中(纯日期戳是编辑器常态, 只记线索)。"""
    data = path.read_bytes()
    if not data.startswith(PNG_SIG):
        return None
    texts = _png_texts(data)
    if not texts:
        return None
    notable = [t for t in texts
               if not any(t.lower().startswith(k) for k in _DATE_KEYS)]
    evidence = [f"PNG 文本块 × {len(texts)}" +
                (f", 值得注意的: {notable[:2]}" if notable else ", 均为编辑器日期噪声")]
    v = Verdict(technique="png-text-metadata",
                present=bool(notable), confidence=1.0 if notable else 0.5,
                evidence=evidence, notes={"texts": texts[:16]})
    out = store.allocate(store.depth_of(path) + 1, f"pngtext-{path.name}.txt")
    out.write_text("\n".join(texts), encoding="utf-8")
    if store.register(out, depth=store.depth_of(path) + 1, source="imgmeta"):
        v.artifacts.append(out)
    return v

def _trailing(path: Path, store: ArtifactStore) -> Optional[Verdict]:
    data = path.read_bytes()
    tail_off = None
    kind = ""
    if data.startswith(PNG_SIG):
        for ctype, off, ln in _png_chunks(data):
            if ctype == "IEND":
                tail_off = off + ln + 4  # +CRC4: chunk 末端 = 数据尾 + 4
                kind = "PNG"
                break
    elif data[:3] == b"\xff\xd8\xff":
        idx = data.rfind(b"\xff\xd9")
        if idx != -1:
            tail_off = idx + 2
            kind = "JPEG"
    elif data[:3] == b"GIF":
        idx = data.rfind(b"\x3b")  # trailer
        if idx != -1 and len(data) - (idx + 1) > 8:
            tail_off = idx + 1
            kind = "GIF"
    if tail_off is None or len(data) - tail_off < 4:
        return None
    blob = data[tail_off:]
    out = store.allocate(store.depth_of(path) + 1,
                         f"trailing-{path.name}.bin")
    out.write_bytes(blob)
    v = Verdict(technique=TECH_TRAIL, present=True, confidence=1.0,
                evidence=[f"{kind} 结束标记后仍有 {len(blob)} 字节 @0x{tail_off:x}"],
                artifacts=[out],
                notes={"size": len(blob)})
    store.register(out, depth=store.depth_of(path) + 1, source="imgmeta")
    return v


def detect(path: Path) -> Optional[Verdict]:
    """组合判定(供单模块 --detect): 任一手法命中即报。"""
    vs = []
    try:
        wh = _fix_ihdr_detect_only(path)
        if wh:
            vs.append(wh)
        tr = _trailing_detect_only(path)
        if tr:
            vs.append(tr)
    except OSError:
        return None
    if not vs:
        return Verdict(technique=TECH_WH + "|" + TECH_TRAIL, present=False,
                       confidence=0.9, evidence=["IHDR CRC 一致且无尾挂"])
    return vs[0] if len(vs) == 1 else Verdict(
        technique="|".join(x.technique for x in vs), present=True,
        confidence=max(x.confidence for x in vs),
        evidence=[e for x in vs for e in x.evidence])


def _fix_ihdr_detect_only(path: Path) -> Optional[Verdict]:
    data = path.read_bytes()
    if not data.startswith(PNG_SIG):
        return None
    chunks = _png_chunks(data)
    ihdr = next((c for c in chunks if c[0] == "IHDR"), None)
    if ihdr is None:
        return None
    _, off, ln = ihdr
    (crc_stored,) = struct.unpack_from(">I", data, off + ln)
    if _crc32(b"IHDR" + data[off: off + ln]) == crc_stored:
        return None
    w, h, depth, ctype = struct.unpack_from(">IIBB", data[off:off + ln], 0)
    return Verdict(technique=TECH_WH, present=True, confidence=1.0,
                   evidence=[f"IHDR CRC 失配 @0x{off - 4:x}, 当前宽高 {w}x{h}"])


def _trailing_detect_only(path: Path) -> Optional[Verdict]:
    data = path.read_bytes()
    if data.startswith(PNG_SIG):
        for ctype, off, ln in _png_chunks(data):
            if ctype == "IEND":
                if len(data) - (off + ln) >= 4:
                    return Verdict(technique=TECH_TRAIL, present=True, confidence=1.0,
                                   evidence=[f"IEND 后 {len(data) - off - ln} 字节尾挂"])
                return None
    elif data[:3] == b"\xff\xd8\xff":
        idx = data.rfind(b"\xff\xd9")
        if idx != -1 and len(data) - idx - 2 >= 4:
            return Verdict(technique=TECH_TRAIL, present=True, confidence=1.0,
                           evidence=[f"EOI 后 {len(data) - idx - 2} 字节尾挂"])
    return None


def crack(path: Path, store: ArtifactStore) -> Verdict:
    try:
        vs = []
        wh = _fix_ihdr(path, store)
        if wh:
            for a in wh.artifacts:
                store.register(a, depth=store.depth_of(path) + 1, source="imgmeta")
            vs.append(wh)
        tr = _trailing(path, store)
        if tr:
            vs.append(tr)
        tx = _png_text_verdict(path, store)
        if tx:
            vs.append(tx)
    except OSError as ex:
        return err("imgmeta", f"读取失败: {ex}")
    if not vs:
        return Verdict(technique="imgmeta", present=False, confidence=0.9,
                       evidence=["IHDR CRC 一致且无尾挂无文本块"])
    if len(vs) == 1:
        return vs[0]
    merged = Verdict(technique="|".join(x.technique for x in vs), present=True,
                     confidence=max(x.confidence for x in vs),
                     evidence=[e for x in vs for e in x.evidence],
                     artifacts=[a for x in vs for a in x.artifacts],
                     notes={"hits": [x.technique for x in vs]})
    return merged


class ImgMetaModule:
    name = "imgmeta"
    label = "宽高伪造检测修复 / 尾挂 carve"
    accepts = ("png", "jpg", "gif")

    def detect(self, path: Path) -> Optional[Verdict]:
        return detect(path)

    def crack(self, path: Path, store: ArtifactStore) -> Verdict:
        return crack(path, store)
