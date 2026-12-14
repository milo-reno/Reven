# -*- coding: utf-8 -*-
"""modules/rarfake.py — RAR 伪加密识别与修复。

RAR4: 文件头(类型 0x74) HEAD_FLAGS 的 0x04 位 = 文件内容加密。
伪加密题 = 数据实际未加密但该位被置 1。修复 = 清位重写。
(RAR4 压缩算法专有, 无法像 zip 那样用"deflate 能否解开"做确定性反证;
置信按 0.8 如实标注, 修复产物交 unrar/7z 验证。)

RAR5: 加密信息在文件头 extra 区(record type 0x01)。P0 只探测不改
(RAR5 vint 结构复杂, 清错会毁档案)。
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import List, Optional, Tuple

from ..artifacts import ArtifactStore
from ..verdict import Verdict, err

TECH = "rar-fake-encryption"

RAR4_SIG = b"Rar!\x1a\x07\x00"
RAR5_SIG = b"Rar!\x1a\x07\x01\x00"
FILE_HEAD_TYPE = 0x74
FLAG_ENCRYPTED = 0x04
FLAG_SALT = 0x400


def _read_vint(data: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        val |= (b & 0x7F) << shift
        pos += 1
        if not b & 0x80:
            return val, pos
        shift += 7
        if shift > 35:
            break
    return val, pos


def _rar4_blocks(data: bytes):
    """遍历 RAR4 块 → (offset, type, flags, size)。"""
    pos = len(RAR4_SIG)
    out = []
    while pos + 7 <= len(data):
        (crc, btype, flags, size) = struct.unpack_from("<HBHH", data, pos)
        if size < 7:
            break
        out.append((pos, btype, flags, size))
        if flags & 0x8000:  # LONG_BLOCK: 数据区跟在头后
            # 文件头: data size 在 offset+7 (PACK_SIZE)
            if btype == FILE_HEAD_TYPE and pos + 11 <= len(data):
                (pack,) = struct.unpack_from("<I", data, pos + 7)
                pos += size + pack
            else:
                pos += size
        else:
            pos += size
    return out


def _rar4_scan(data: bytes) -> List[dict]:
    """文件头加密位扫描 → [{offset, flags, name}]。"""
    hits = []
    for pos, btype, flags, size in _rar4_blocks(data):
        if btype != FILE_HEAD_TYPE:
            continue
        if flags & FLAG_ENCRYPTED:
            # FILE_HEAD: NAME_SIZE @+26, FILE_NAME @+32 (RAR4 技术规范)
            (name_len,) = struct.unpack_from("<H", data, pos + 26)
            name = data[pos + 32: pos + 32 + name_len].decode("latin-1", "replace")
            hits.append({"offset": pos, "flags": flags, "name": name})
    return hits


def _rar5_encrypted(data: bytes) -> Optional[List[str]]:
    """RAR5: 文件头(type=2) extra 区含加密 record(type 0x01) → 名单。"""
    pos = len(RAR5_SIG)
    names = []
    while pos < len(data):
        crc_pos = pos
        _, p = _read_vint(data, pos)          # header CRC
        hsize, p = _read_vint(data, p)
        htype, p = _read_vint(data, p)
        hflags, p = _read_vint(data, p)
        end = p + hsize - (p - crc_pos - 1) if hsize else len(data)
        # 粗 end: 用 hsize 从 size 字段后算
        size_field_end = p
        end = min(len(data), size_field_end + hsize - (size_field_end - crc_pos) + 1)
        if htype == 2:  # file header
            _, p2 = _read_vint(data, p)       # extra size
            _, p2 = _read_vint(data, p2)      # data size
            _, p2 = _read_vint(data, p2)      # flags(file)
            _, p2 = _read_vint(data, p2)      # unpacked size
            _, p2 = _read_vint(data, p2)      # attributes
            (mlen, p2) = _read_vint(data, p2)
            name = data[p2:p2 + mlen].decode("latin-1", "replace")
            # extra 区逐 record 找加密(0x01)
            if hflags & 0x0001:
                ep = p2 + mlen
                extra_end = min(end, len(data))
                while ep < extra_end:
                    rsize, np = _read_vint(data, ep)
                    if rsize <= 0:
                        break
                    rtype, np = _read_vint(data, np)
                    if rtype == 0x01:
                        names.append(name)
                        break
                    ep += rsize
        pos = max(end, pos + 1)
    return names


def detect(path: Path) -> Optional[Verdict]:
    data = path.read_bytes()
    if data.startswith(RAR4_SIG):
        hits = _rar4_scan(data)
        if not hits:
            return Verdict(technique=TECH, present=False, confidence=1.0,
                           evidence=["所有文件头加密位未置位"])
        ev = [f"entry {h['name']!r} HEAD_FLAGS bit0x04=1 @0x{h['offset'] + 3:x}" for h in hits]
        if any(h["flags"] & FLAG_SALT for h in hits):
            return Verdict(technique=TECH, present=True, confidence=0.5,
                           evidence=ev + ["SALT 位同时置位 → 可能真加密(修复不保证可解)"])
        return Verdict(technique=TECH, present=True, confidence=0.8, evidence=ev)
    if data.startswith(RAR5_SIG):
        enc = _rar5_encrypted(data)
        if enc:
            return Verdict(technique=TECH, present=True, confidence=0.7,
                           evidence=[f"RAR5 加密 record: {enc} (P0 只探测, 不自动修复)"])
        return Verdict(technique=TECH, present=False, confidence=1.0,
                       evidence=["RAR5 无加密 record"])
    return None


def crack(path: Path, store: ArtifactStore) -> Verdict:
    v = detect(path)
    if v is None:
        return err(TECH, f"非 RAR: {path.name}")
    if not v.present:
        return v
    data = bytearray(path.read_bytes())
    depth = store.depth_of(path)
    patched = 0
    entries = []
    for pos, btype, flags, size in _rar4_blocks(bytes(data)):
        if btype != FILE_HEAD_TYPE:
            continue
        entries.append((pos, flags, size))
        if flags & FLAG_ENCRYPTED:
            (f,) = struct.unpack_from("<H", data, pos + 3)
            struct.pack_into("<H", data, pos + 3, f & ~FLAG_ENCRYPTED)
            patched += 1
    if not patched:
        # 无加密位: stored 条目仍然纯 Python 抽出来(免 unrar 的常见形态)
        return _extract_stored(path, store, v, entries)
    out = store.allocate(depth + 1, f"rarfake-fixed-{path.name}")
    out.write_bytes(bytes(data))
    v.artifacts.append(out)
    v.notes["patched_headers"] = patched
    v.evidence.append(f"清位 × {patched}, 产物 {out.name}")
    store.register(out, depth + 1, source="rarfake")
    # 修复件继续尝试 stored 抽取
    return _extract_stored(out, store, v, entries)


def _extract_stored(path: Path, store: ArtifactStore, v: Verdict,
                    entries: List[tuple]) -> Verdict:
    """STORED(method 0x30)条目直接从文件头布局抽数据(纯 Python, 免 unrar)。
    压缩条目留产物给 unrar/7z。"""
    data = path.read_bytes()
    d = store.round_dir(store.depth_of(path) + 1) / "rarfake"
    d.mkdir(parents=True, exist_ok=True)
    for pos, flags, size in entries:
        try:
            (pack, unp) = struct.unpack_from("<II", data, pos + 7)
            method = data[pos + 25]
            (name_len,) = struct.unpack_from("<H", data, pos + 26)
            name = data[pos + 32: pos + 32 + name_len].decode("latin-1", "replace")
            head_size = struct.unpack_from("<H", data, pos + 4)[0]
        except struct.error:
            continue
        if method != 0x30 or pack != unp:
            v.notes.setdefault("compressed", []).append(name)
            continue
        # SALT 位时数据前有 8 字节盐(RAR4); 已清加密位场景按无盐
        salt = 8 if (flags & FLAG_SALT) else 0
        start = pos + head_size + salt
        blob = data[start: start + pack]
        if len(blob) != pack:
            continue
        out = d / name.replace("/", "_").replace("\\", "_")
        out.write_bytes(blob)
        if store.register(out, depth=store.depth_of(path) + 1, source="rarfake"):
            v.artifacts.append(out)
            v.evidence.append(f"stored 抽取 {name} ({pack}B, 免 unrar)")
    return v


class RarFakeModule:
    name = "rarfake"
    label = "RAR 伪加密识别与修复(RAR4)"
    accepts = ("rar",)

    def detect(self, path: Path) -> Optional[Verdict]:
        return detect(path)

    def crack(self, path: Path, store: ArtifactStore) -> Verdict:
        return crack(path, store)
