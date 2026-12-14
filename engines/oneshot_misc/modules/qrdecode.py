# -*- coding: utf-8 -*-
"""modules/qrdecode.py — QR 码识别(pyzbar 可选依赖, 缺失优雅降级)。

present = 图中存在可解码 QR; 产物 = 解码文本。缺 pyzbar 报 error(≠手法不存在)。
"""
from __future__ import annotations

from pathlib import Path

from ..artifacts import ArtifactStore
from ..verdict import Verdict, err

TECH = "qr-code"


def _decode_raw(data: bytes):
    """PIL Image + pyzbar 两侧都要在; 缺任一返回 None(error 由调用方报)。"""
    try:
        from PIL import Image
        from pyzbar import pyzbar
    except Exception:
        return None
    try:
        img = Image.open(__import__("io").BytesIO(data))
        return pyzbar.decode(img)
    except Exception:
        return []


def _dep_error() -> str | None:
    try:
        from PIL import Image  # noqa
    except Exception:
        return "Pillow 未安装(pip install Pillow)"
    try:
        from pyzbar import pyzbar  # noqa
    except Exception:
        return "pyzbar 未安装(pip install pyzbar; Windows 需 zbar dll)"
    return None


def detect(path: Path) -> Verdict | None:
    dep = _dep_error()
    if dep:
        return err(TECH, dep)
    found = _decode_raw(Path(path).read_bytes())
    if found is None:
        return err(TECH, "decode 调用失败")
    if not found:
        return Verdict(technique=TECH, present=False, confidence=0.9,
                       evidence=["图中无 QR 码"])
    return Verdict(technique=TECH, present=True, confidence=1.0,
                   evidence=[f"检出 {len(found)} 个条码"])


def crack(path: Path, store: ArtifactStore) -> Verdict:
    v = detect(path)
    if v is None or not v.present:
        return v if v is not None else err(TECH, "decode 调用失败")
    found = _decode_raw(Path(path).read_bytes())
    texts = []
    for i, item in enumerate(found, 1):
        try:
            s = item.data.decode("utf-8")
        except UnicodeDecodeError:
            s = item.data.decode("latin-1", "replace")
        texts.append(s)
        out = store.allocate(store.depth_of(path) + 1, f"qr-{i}.txt")
        out.write_text(s, encoding="utf-8")
        if store.register(out, depth=store.depth_of(path) + 1, source="qrdecode"):
            v.artifacts.append(out)
    v.notes["texts"] = texts
    v.evidence[0] = f"解码: {texts[:3]}"
    return v


class QrDecodeModule:
    name = "qrdecode"
    label = "QR/条码识别"
    accepts = ("png", "jpg", "gif", "bmp")

    def detect(self, path: Path) -> Verdict | None:
        return detect(path)

    def crack(self, path: Path, store: ArtifactStore) -> Verdict:
        return crack(path, store)
