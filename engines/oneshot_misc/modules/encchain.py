# -*- coding: utf-8 -*-
"""modules/encchain.py — 编码链判定与解码。

无文件类型要求(bytes-any): 吃 bytes。present = 解码链 ≥1 层且产物可打印。
每层产物落盘留痕(链路即证据)。engine 侧对二进制乱喂有可打印率预筛,
模块内 classify 再把一道关。
"""
from __future__ import annotations

from pathlib import Path

from ..artifacts import ArtifactStore
from ..encoding.chains import classify, decode_chain, printable_ratio
from ..verdict import Verdict

TECH = "encoded-payload"

_XOR_MAGICS = (b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"%PDF",
               b"Rar!", b"\x1f\x8b", b"RIFF", b"\x00\x00\x00\x18ftyp",
               b"\x00\x00\x00 ftyp", b"OggS", b"fLaC", b"ID3", b"BM",
               b"SQLite format", b"\x7fELF", b"MZ")


def _single_byte_xor(data: bytes) -> tuple[bytes, int] | None:
    """整文件单字节 XOR 检测(music 实战: vip.m4a XOR 0xA1)。
    256 键 × 头部 magic 匹配; 命中返回 (解码数据, 密钥)。"""
    head = data[:64]
    for k in range(1, 256):
        dec_head = bytes(b ^ k for b in head)
        for m in _XOR_MAGICS:
            if dec_head.startswith(m):
                full = bytes(b ^ k for b in data)
                # magic 更全验证(防止 1 字节巧合)
                if len(m) >= 4 or m in (b"PK\x03\x04",):
                    return full, k
    return None


def _candidate(data: bytes) -> bytes | None:
    """编码链候选段: 整体可打印, 或「可打印段+零填充」里抠出的最长可打印游程
    (LSB 产物常态: 前段 base64 后面全是 0)。"""
    if printable_ratio(data) >= 0.85:
        return data
    best_start, best_len = 0, 0
    run_start = None
    for i, b in enumerate(data[:65536]):
        ok = 32 <= b < 127 or b in (9, 10, 13)
        if ok:
            if run_start is None:
                run_start = i
        else:
            if run_start is not None and i - run_start > best_len:
                best_start, best_len = run_start, i - run_start
            run_start = None
    if run_start is not None and len(data[:65536]) - run_start > best_len:
        best_start, best_len = run_start, len(data[:65536]) - run_start
    if best_len >= 16:
        return data[best_start: best_start + best_len].strip()
    return None


def detect(path: Path) -> Verdict | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    cand = _candidate(data)
    if cand is None:
        return None  # 二进制无可打印段, 不是编码链模块的靶
    cands = classify(cand)
    if not cands:
        return Verdict(technique=TECH, present=False, confidence=0.9,
                       evidence=["无可识别编码特征"])
    top = cands[0]
    return Verdict(technique=TECH, present=True, confidence=top[1],
                   evidence=[f"最可能编码: {top[0]} (置信 {top[1]})"])


def crack(path: Path, store: ArtifactStore) -> Verdict:
    depth = store.depth_of(path)
    # 单字节 XOR 载荷(文件级, 先于可打印门槛: XOR 文件本身是二进制)
    xr = _single_byte_xor(path.read_bytes())
    if xr is not None:
        dec, key = xr
        out = store.allocate(depth + 1, f"xor-{key:02x}-{path.name}.bin")
        out.write_bytes(dec)
        if store.register(out, depth + 1, source="encchain"):
            v = Verdict(technique=TECH, present=True, confidence=1.0,
                        evidence=[f"单字节 XOR 0x{key:02x} → 内层文件 {out.name}"],
                        artifacts=[out])
            return v
        return Verdict(technique=TECH, present=True, confidence=1.0,
                       evidence=[f"单字节 XOR 0x{key:02x}(产物重复, 已有处理)"])

    v = detect(path)
    if v is None:
        return Verdict(technique=TECH, present=False, confidence=0.0,
                       evidence=["非可打印数据, 跳过"])
    if not v.present:
        return v

    cand = _candidate(path.read_bytes())
    layers, final = decode_chain(cand)
    if not layers:
        return Verdict(technique=TECH, present=False, confidence=0.5,
                       evidence=["classify 有候选但链解码失败"])
    names = " -> ".join(n for n, _ in layers)
    v.evidence.append(f"解码链({len(layers)} 层): {names}")
    v.confidence = 1.0
    depth = store.depth_of(path)
    for name, dec in layers:
        out = store.allocate(depth + 1, f"enc-{name}-{path.name}.txt")
        out.write_bytes(dec)
        if store.register(out, depth=depth + 1, source="encchain"):
            v.artifacts.append(out)
    # 终态单独成产物(可能就是明文 flag 载体)
    final_out = store.allocate(depth + 1, f"enc-final-{path.name}.txt")
    final_out.write_bytes(final)
    if store.register(final_out, depth=depth + 1, source="encchain"):
        v.artifacts.append(final_out)
    v.notes["chain"] = [n for n, _ in layers]
    v.notes["final_printable"] = round(printable_ratio(final), 2)
    return v


class EncChainModule:
    name = "encchain"
    label = "编码链判定与解码"
    accepts = ("bytes-any",)
    wants_bytes_any = True

    def detect(self, path: Path) -> Verdict | None:
        return detect(path)

    def crack(self, path: Path, store: ArtifactStore) -> Verdict:
        return crack(path, store)
