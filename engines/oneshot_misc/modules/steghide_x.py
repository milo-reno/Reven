# -*- coding: utf-8 -*-
"""modules/steghide_x.py — steghide 外接(jpg/wav 隐写, 可选外部工具)。

steghide 是 jpg/bmp/wav 隐写事实标准; 无纯 Python 实现 → 外部二进制优雅降级
(同 pyzbar 模式): 工具缺失报 error, 不与「手法不存在」混淆。
命中产物 = 提取出的嵌入文件; 空密码 + CTF 高频密码逐个试。
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Optional

from ..artifacts import ArtifactStore
from ..verdict import Verdict, err

TECH = "steghide-steganography"

_PASSWORDS = ["", "123456", "password", "admin", "ctf", "flag", "root",
              "steghide", "1234", "test", "secret", "key"]


def _have() -> Optional[str]:
    return shutil.which("steghide")


def detect(path: Path) -> Optional[Verdict]:
    exe = _have()
    if not exe:
        return err(TECH, "steghide 未安装(Arch: pacman -S steghide; "
                         "Windows: 下载 steghide.exe 放 PATH)")
    ext = path.suffix.lower()
    if ext not in (".jpg", ".jpeg", ".bmp", ".wav"):
        return None
    return Verdict(technique=TECH, present=True, confidence=0.3,
                   evidence=["载体格式在 steghide 支持面内(命中与否需提取验证)"])


def crack(path: Path, store: ArtifactStore) -> Verdict:
    exe = _have()
    if not exe:
        return err(TECH, "steghide 未安装(Windows: 下载 steghide.exe 放 PATH)")
    depth = store.depth_of(path)
    out_dir = store.round_dir(depth + 1) / "steghide"
    out_dir.mkdir(parents=True, exist_ok=True)
    for pw in _PASSWORDS:
        out = out_dir / (f"steg-pw{pw or 'empty'}.bin")
        cmd = [exe, "extract", "-sf", str(path), "-p", pw, "-xf", str(out)]
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=20)
        except (subprocess.TimeoutExpired, OSError):
            continue
        if r.returncode == 0 and out.exists() and out.stat().st_size > 0:
            v = Verdict(technique=TECH, present=True, confidence=1.0,
                        evidence=[f"密码 {pw!r} 提取成功 {out.stat().st_size}B"],
                        notes={"password": pw})
            if store.register(out, depth + 1, source="steghide"):
                v.artifacts.append(out)
            return v
    return Verdict(technique=TECH, present=False, confidence=0.7,
                   evidence=[f"空密码+{_len(_PASSWORDS)} 常用密码均未提取出数据"],
                   notes={"tried": len(_PASSWORDS)})


def _len(x) -> int:
    return len(x)


class StegHideModule:
    name = "steghide"
    label = "steghide 隐写提取(jpg/bmp/wav, 外部工具)"
    accepts = ("jpg", "bmp", "wav")

    def detect(self, path: Path) -> Optional[Verdict]:
        return detect(path)

    def crack(self, path: Path, store: ArtifactStore) -> Verdict:
        return crack(path, store)
