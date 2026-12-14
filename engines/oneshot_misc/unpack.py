# -*- coding: utf-8 -*-
"""unpack.py — 通用解包原语(engine 调用, 不是模块)。

容器拆包(zip/tar/gz)与手法破解(zipfake)是两件事(DESIGN.md §5):
解包只做「把内层文件落产物树」, 不做任何判定。解不开(真加密/损坏)静默返回空,
交给 zipfake/zipcrack 产出修复产物后再入队时自然解开。
"""
from __future__ import annotations

import shutil
import tarfile
import zipfile
import zlib
from pathlib import Path
from typing import List

from .artifacts import ArtifactStore
from . import router


def _safe_extract_zip(zf: zipfile.ZipFile, dest: Path) -> List[Path]:
    """逐条目落盘(zip-slip 防护: 剥绝对路径与 ..)。解不开的条目跳过。"""
    out: List[Path] = []
    for info in zf.infolist():
        if info.is_dir():
            continue
        name = info.filename.replace("\\", "/")
        name = name.lstrip("/")
        if not name or ".." in name.split("/"):
            continue
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            with zf.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
        except (RuntimeError, zipfile.BadZipFile, NotImplementedError, OSError):
            continue  # RuntimePasswordNeeded / 压缩算法不支持 / 磁盘问题
        out.append(target)
    return out


def maybe_unpack(path: Path, store: ArtifactStore) -> List[Path]:
    """path 是可解归档时解开并登记产物; 否则返回空。产物路径平铺进 round 目录。
    子目录结构保留在产物文件名里(engine 不递归目录, 平铺才能入队)。"""
    kind = router.sniff(path)
    fresh: List[Path] = []
    d = store.round_dir(store.depth_of(path))

    if kind == "zip":
        try:
            with zipfile.ZipFile(path) as zf:
                members = _safe_extract_zip(zf, d / "unpack")
        except (zipfile.BadZipFile, RuntimeError, OSError):
            return []
    elif kind == "gzip":
        import gzip
        try:
            with gzip.open(path, "rb") as f:
                data = f.read(64 * 1024 * 1024)
        except (OSError, EOFError, zlib.error):
            return []  # 损坏的 gz 流(嵌入/carve 产物常见)
        out = d / "unpack" / (path.stem or "gunzipped.bin")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        members = [out]
    elif kind == "tar" or (path.suffix.lower() == ".tar"):
        try:
            with tarfile.open(path) as tf:
                dest = d / "unpack"
                dest.mkdir(parents=True, exist_ok=True)
                members = []
                for m in tf.getmembers():
                    if m.isfile():
                        p = dest / m.name
                        p.parent.mkdir(parents=True, exist_ok=True)
                        with tf.extractfile(m) as src, open(p, "wb") as dst:
                            shutil.copyfileobj(src, dst)
                        members.append(p)
        except (tarfile.TarError, OSError):
            return []
    else:
        return []

    for m in members:
        if store.register(m, depth=store.depth_of(path), source="unpack"):
            fresh.append(m)
    return fresh
