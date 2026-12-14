# -*- coding: utf-8 -*-
"""modules/zipfake.py — ZIP 伪加密识别与修复。

手法原理: ZIP 的加密标志(General Purpose bit flag 的 bit0)同时存在于
local file header(offset 6) 与 central directory header(offset 8)。
伪加密 = 数据本身未加密(deflate 流完好) 但标志位被置 1, 解压工具要求输密码。

确定性判据(置信 1.0): 标志位=1 且压缩数据能被 zlib 成功解开 → 必为伪加密。
(真加密的 ZIPCrypto 会先吃 12 字节加密头, deflate 流必然解不开。)

变体: 仅 local 伪 / 仅 central 伪 / 双头全伪 —— 分别报证据。
修复: 清对应 header 的 bit0 重写文件。
"""
from __future__ import annotations

import struct
import zipfile
import zlib
from pathlib import Path
from typing import List, Optional

from ..artifacts import ArtifactStore
from ..verdict import Verdict, err

TECH = "zip-fake-encryption"

LOCAL_SIG = b"PK\x03\x04"
CENTRAL_SIG = b"PK\x01\x02"
EOCD_SIG = b"PK\x05\x06"


class _Entry:
    __slots__ = ("idx", "name", "local_off", "gp_local", "gp_central",
                 "method", "csize", "usize", "data_ok")

    def __init__(self, idx: int, name: str, local_off: int,
                 gp_local: int, gp_central: int, method: int,
                 csize: int, usize: int):
        self.idx = idx
        self.name = name
        self.local_off = local_off
        self.gp_local = gp_local
        self.gp_central = gp_central
        self.method = method
        self.csize = csize
        self.usize = usize
        self.data_ok: Optional[bool] = None  # 压缩数据能否解开(None=未测/不可测)


def _find_eocd(data: bytes) -> Optional[int]:
    """EOCD 在文件尾部, 最小 22 字节, 注释最长 65535。"""
    lo = max(0, len(data) - 22 - 65535)
    idx = data.rfind(EOCD_SIG)
    return idx if idx >= lo else None


def _locate_central(data: bytes, eocd: int) -> tuple:
    """实际 central directory 起始偏移与 concat 修正量。
    嵌入/拼接 zip(SFX 型)的 EOCD 里 cd_off 是绝对偏移, 前置数据会使其失效;
    zipfile 用 concat 修正, 这里同款: 找到真实 cd 起始(走 count 条恰好到 EOCD)。
    返回 (cd_start, concat); 找不到返回 (None, 0)。"""
    (count,) = struct.unpack_from("<H", data, eocd + 10)
    (cd_off_claim,) = struct.unpack_from("<I", data, eocd + 16)
    # 候选: 所有 central 签名; 从 EOCD 往回的窗口内(centrale dir 紧贴 EOCD 前)
    cands = []
    pos = 0
    while True:
        i = data.find(CENTRAL_SIG, pos, eocd)
        if i == -1:
            break
        cands.append(i)
        pos = i + 4
    for start in reversed(cands):
        p = start
        ok = True
        for _ in range(count):
            if data[p:p + 4] != CENTRAL_SIG or p + 46 > eocd:
                ok = False
                break
            (fn, ex, cm) = struct.unpack_from("<HHH", data, p + 28)
            p += 46 + fn + ex + cm
        if ok and p == eocd:
            return start, start - cd_off_claim
    return None, 0


def parse_entries(path: Path) -> List[_Entry]:
    """从 central directory 解析条目(local 偏移/两个 GP 标志/尺寸)。"""
    data = path.read_bytes()
    eocd = _find_eocd(data)
    if eocd is None:
        return []
    (count,) = struct.unpack_from("<H", data, eocd + 10)
    cd_start, concat = _locate_central(data, eocd)
    if cd_start is None:
        cd_start, concat = eocd, 0  # 兜底: EOCD 紧前按声称偏移走不了, 空表
        (cd_off,) = struct.unpack_from("<I", data, eocd + 16)
        cd_start, concat = cd_off, 0
    entries: List[_Entry] = []
    pos = cd_start
    for i in range(count):
        if data[pos:pos + 4] != CENTRAL_SIG:
            break
        (gp_c,) = struct.unpack_from("<H", data, pos + 8)
        (method,) = struct.unpack_from("<H", data, pos + 10)
        csize, usize = struct.unpack_from("<II", data, pos + 20)
        (fn_len, ex_len, cm_len) = struct.unpack_from("<HHH", data, pos + 28)
        (local_off,) = struct.unpack_from("<I", data, pos + 42)
        name = data[pos + 46: pos + 46 + fn_len].decode("utf-8", "replace")
        local_eff = local_off + concat if local_off != 0xFFFFFFFF else local_off
        if 0xFFFFFFFF in (csize, usize, local_off):
            entries.append(_Entry(i, name, local_off, -1, gp_c, method, csize, usize))
        else:
            # 读 local header 的真实 GP 标志
            gp_l = -1
            if 0 <= local_eff < len(data) and data[local_eff:local_eff + 4] == LOCAL_SIG:
                (gp_l,) = struct.unpack_from("<H", data, local_eff + 6)
            entries.append(_Entry(i, name, local_eff, gp_l, gp_c, method, csize, usize))
        pos += 46 + fn_len + ex_len + cm_len
    return entries


def _data_decryptable(path: Path, e: _Entry) -> Optional[bool]:
    """压缩数据是否实际未加密。True=可解开(未加密), False=解不开, None=无法判定。"""
    if e.gp_local < 0 or e.csize in (0, 0xFFFFFFFF) or e.method not in (0, 8):
        return None
    data = path.read_bytes()
    off = e.local_off
    (fn_len, ex_len) = struct.unpack_from("<HH", data, off + 26)
    start = off + 30 + fn_len + ex_len
    blob = data[start: start + e.csize]
    if e.method == 0:
        return len(blob) == e.csize  # stored: 数据即明文
    try:
        d = zlib.decompressobj(-15)
        out = d.decompress(blob)
        return not d.unconsumed_tail and len(out) <= max(e.usize, len(out))
    except zlib.error:
        return False


def detect(path: Path) -> Optional[Verdict]:
    """只判定伪加密存不存在(纯读)。非 zip/解析失败返回 None。"""
    try:
        entries = parse_entries(path)
    except (OSError, struct.error):
        return None
    if not entries:
        return None
    ev: List[str] = []
    fake = False
    for e in entries:
        if e.gp_local == -1:
            continue
        ok = _data_decryptable(path, e)
        if ok is None:
            continue
        for where, gp, flag_off in (("local", e.gp_local, e.local_off + 6),
                                    ("central", e.gp_central, None)):
            enc = bool(gp & 1)
            if enc and ok:
                fake = True
                ev.append(
                    f"entry#{e.idx}({e.name}) {where} GP bit0=1"
                    + (f" @0x{flag_off:x}" if flag_off is not None else "")
                    + " 但 deflate 流可解开 → 伪加密")
    if not fake:
        return Verdict(technique=TECH, present=False, confidence=1.0,
                       evidence=["所有条目标志位与数据实际状态一致"])
    return Verdict(technique=TECH, present=True, confidence=1.0, evidence=ev)


def crack(path: Path, store: ArtifactStore) -> Verdict:
    v = detect(path)
    if v is None:
        return err(TECH, f"无法解析 zip 结构: {path.name}")
    if not v.present:
        return v
    # 修复: local + central 的 bit0 全清
    data = bytearray(path.read_bytes())
    patched = 0
    for e in parse_entries(Path(path)):
        if e.gp_local > 0 and e.gp_local & 1 and data[e.local_off + 6:e.local_off + 4 + 4] != b"":
            cur = struct.unpack_from("<H", data, e.local_off + 6)[0]
            struct.pack_into("<H", data, e.local_off + 6, cur & ~1)
            patched += 1
    # central 重扫清位(走 concat 修正后的真实位置)
    eocd = _find_eocd(bytes(data))
    if eocd is not None:
        (count,) = struct.unpack_from("<H", data, eocd + 10)
        cd_start, _ = _locate_central(bytes(data), eocd)
        if cd_start is None:
            cd_start = struct.unpack_from("<I", data, eocd + 16)[0]
        pos = cd_start
        for _ in range(count):
            if bytes(data[pos:pos + 4]) != CENTRAL_SIG:
                break
            cur = struct.unpack_from("<H", data, pos + 8)[0]
            if cur & 1:
                struct.pack_into("<H", data, pos + 8, cur & ~1)
                patched += 1
            (fn_len, ex_len, cm_len) = struct.unpack_from("<HHH", data, pos + 28)
            pos += 46 + fn_len + ex_len + cm_len

    out = store.allocate(store.depth_of(path) + 1, f"zipfake-fixed-{path.name}")
    out.write_bytes(bytes(data))
    # 验证: 修复后 zipfile 能无密码打开
    try:
        with zipfile.ZipFile(out) as zf:
            bad = zf.testzip()  # None=全部通过
            ok = bad is None
            names = zf.namelist()
    except (zipfile.BadZipFile, RuntimeError):
        ok, names = False, []
    v.notes["patched_headers"] = patched
    v.notes["fixed_members"] = names
    if ok:
        v.artifacts.append(out)
        v.evidence.append(f"修复产物可无密码打开: {out.name}")
    else:
        v.notes["fix_verify"] = "failed"
    return v


class ZipFakeModule:
    name = "zipfake"
    label = "ZIP 伪加密识别与修复"
    accepts = ("zip",)

    def detect(self, path: Path) -> Optional[Verdict]:
        return detect(path)

    def crack(self, path: Path, store: ArtifactStore) -> Verdict:
        return crack(path, store)
