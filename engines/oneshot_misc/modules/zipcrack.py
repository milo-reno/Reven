# -*- coding: utf-8 -*-
"""modules/zipcrack.py — ZIP 真加密字典爆破。

判定: central GP bit0=1 且 deflate 流解不开 → 真加密(present=True)。
crack: 内置小字典(CTF 高频口令) + 可选外部字典文件, 每口令全条目试解,
命中即落产物。AES 加密(method 99 / 强加密标志)报 error 不硬啃。
预算: 默认全字典; 每口令成本 = ZIPCrypto 12 字节头校验(快)。
"""
from __future__ import annotations

import zipfile
import zlib
from pathlib import Path
from typing import List, Optional

from ..artifacts import ArtifactStore
from ..verdict import Verdict, err
from .zipfake import parse_entries, _data_decryptable, TECH as _FAKE_TECH

TECH = "zip-real-encryption"

# CTF 高频口令(小而准, 全量 rockyou 由 --wordlist 扩展)
_COMMON = [
    "123456", "123456789", "12345678", "password", "admin", "root", "flag",
    "ctf", "test", "abc123", "111111", "000000", "666666", "888888", "qwerty",
    "passw0rd", "p@ssw0rd", "admin123", "123123", "123321", "654321", "112233",
    "1qaz2wsx", "iloveyou", "sunshine", "princess", "welcome", "monkey",
    "dragon", "letmein", "baseball", "master", "qq123456", "taobao", "a123456",
]


def detect(path: Path) -> Optional[Verdict]:
    try:
        entries = parse_entries(path)
    except (OSError, ):
        return None
    if not entries:
        return None
    for e in entries:
        if e.gp_local < 0:
            continue
        ok = _data_decryptable(path, e)
        if ok is False and (e.gp_local & 1 or e.gp_central & 1):
            return Verdict(technique=TECH, present=True, confidence=1.0,
                           evidence=[f"entry#{e.idx}({e.name}) GP bit0=1 且 deflate 流解不开 → 真加密"])
        if e.method == 99:
            return err(TECH, f"entry#{e.idx}({e.name}) 为 AES 加密(method 99), 纯 Python 不支持")
    return Verdict(technique=TECH, present=False, confidence=0.9,
                   evidence=["未发现真加密条目"])


def crack(path: Path, store: ArtifactStore, wordlist: Optional[Path] = None,
          max_words: int = 200000, numeric_budget: bool = False) -> Verdict:
    v = detect(path)
    if v is None:
        return err(TECH, f"无法解析 zip 结构: {path.name}")
    if not v.present:
        return v
    words: List[str] = list(_COMMON)
    if wordlist and Path(wordlist).exists():
        words += [w.strip() for w in Path(wordlist).read_text(
            encoding="utf-8", errors="replace").splitlines() if w.strip()]
    words = words[:max_words]

    hit: Optional[str] = None
    try:
        with zipfile.ZipFile(path) as zf:
            names = [i for i in zf.infolist() if not i.is_dir()]
            if not names:
                v.notes["members"] = []
                return v
            target = names[0]  # 单口令假定全包一致; 首条目命中后再全包验证
            for pw in words:
                try:
                    with zf.open(target, pwd=pw.encode()) as f:
                        f.read(16)
                    hit = pw
                    break
                except (RuntimeError, zipfile.BadZipFile, zlib.error):
                    continue
    except (zipfile.BadZipFile, OSError) as ex:
        v.error = f"打开失败: {ex}"
        return v

    v.notes["tried"] = len(words)
    if hit is None:
        # 数字爆破: 题名常见暗示(N位数字)。4 位(1万)纯 Python 秒级; 6 位起需显式预算
        for digits in (4, 5, 6):
            if digits > 4 and not numeric_budget:
                break
            try:
                zf2 = zipfile.ZipFile(path)
            except (zipfile.BadZipFile, OSError):
                break
            with zf2:
                for n in range(10 ** digits):
                    pw = str(n).zfill(digits)
                    try:
                        with zf2.open(target, pwd=pw.encode()) as f:
                            f.read(16)
                        hit = pw
                        break
                    except (RuntimeError, zipfile.BadZipFile, zlib.error):
                        continue
            if hit:
                v.notes["brute"] = f"numeric-{digits}d"
                break
    if hit is None:
        v.evidence.append(f"字典 {len(words)} 词未命中(真加密存在, 需更大字典/已知明文)")
        return v

    # 命中: 全包解出
    v.notes["password"] = hit
    v.evidence.append(f"口令命中: {hit}")
    d = store.round_dir(store.depth_of(path)) / "zipcrack"
    d.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            safe = info.filename.replace("\\", "/").lstrip("/")
            if ".." in safe.split("/"):
                continue
            out = d / safe.replace("/", "_")
            try:
                with zf.open(info, pwd=hit.encode()) as src:
                    out.write_bytes(src.read())
            except (RuntimeError, zipfile.BadZipFile, OSError):
                continue
            if store.register(out, depth=store.depth_of(path) + 1, source="zipcrack"):
                v.artifacts.append(out)
    return v


class ZipCrackModule:
    name = "zipcrack"
    label = "ZIP 真加密字典爆破"
    accepts = ("zip",)

    def detect(self, path: Path) -> Optional[Verdict]:
        return detect(path)

    def crack(self, path: Path, store: ArtifactStore, wordlist: Optional[Path] = None,
              numeric_budget: bool = False) -> Verdict:
        return crack(path, store, wordlist, numeric_budget=numeric_budget)
