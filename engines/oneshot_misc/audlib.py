# -*- coding: utf-8 -*-
"""audlib.py — 音频解码共享层(纯 Python WAV + soundfile 可选兜底)。

返回统一形态: (sample_rate, [声道0样本, 声道1样本, ...]), 样本为 float 归一化。
WAV 手写解析(P0 零依赖); mp3/flac/ogg 走 soundfile(可选, 缺失报明确 error)。
"""
from __future__ import annotations

import struct
import wave
from pathlib import Path
from typing import List, Optional, Tuple


class AudioError(RuntimeError):
    pass


def load_audio(path: Path) -> Tuple[int, List[List[float]]]:
    """→ (rate, channels)。不支持的格式抛 AudioError(带可行动信息)。
    非 wav: ffmpeg(imageio-ffmpeg 自带二进制) → 临时 wav; 缺则 soundfile 兜底。"""
    path = Path(path)
    head = path.read_bytes()[:12]
    if head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return _load_wav(path)
    wav = _ffmpeg_to_wav(path)
    if wav is not None:
        try:
            return _load_wav(wav)
        finally:
            try:
                wav.unlink()
            except OSError:
                pass
    try:
        import soundfile as sf
    except Exception:
        raise AudioError(
            "非 WAV 音频且 ffmpeg/soundfile 均不可用(pip install imageio-ffmpeg)")
    try:
        data, rate = sf.read(str(path), dtype="float64", always_2d=True)
    except Exception as ex:
        raise AudioError(f"soundfile 解码失败: {ex}")
    chans = [data[:, i].tolist() for i in range(data.shape[1])]
    return int(rate), chans


def _ffmpeg_to_wav(path: Path):
    """有 ffmpeg 就转 16bit PCM wav(m4a/aac/flac/ogg 全吃), 没有返回 None。"""
    import shutil
    import subprocess
    import tempfile
    exe = shutil.which("ffmpeg")
    if not exe:
        try:
            import imageio_ffmpeg
            exe = imageio_ffmpeg.get_ffmpeg_exe()
        except Exception:
            return None
    fd, tmp = tempfile.mkstemp(suffix=".wav")
    import os
    os.close(fd)
    try:
        r = subprocess.run(
            [exe, "-y", "-loglevel", "error", "-i", str(path),
             "-ar", "16000", "-f", "wav", tmp],
            capture_output=True, timeout=120)
        if r.returncode == 0 and os.path.getsize(tmp) > 44:
            return Path(tmp)
    except (subprocess.TimeoutExpired, OSError):
        pass
    try:
        os.unlink(tmp)
    except OSError:
        pass
    return None


def _load_wav(path: Path) -> Tuple[int, List[List[float]]]:
    """标准 wave 模块吃不了的形态(fmt 扩展/List 块)自己做一遍兜底。"""
    try:
        with wave.open(str(path), "rb") as w:
            rate = w.getframerate()
            nch = w.getnchannels()
            sw = w.getsampwidth()
            n = w.getnframes()
            raw = w.readframes(n)
        chans = _pcm_to_float(raw, sw, nch)
        if chans:
            return rate, chans
    except (wave.Error, EOFError):
        pass
    # 手写 RIFF 解析(wave 模块挑格式; 手写版容错 LIST/fact/PEAK 块)
    data = path.read_bytes()
    return _parse_riff(data)


def _pcm_to_float(raw: bytes, sampwidth: int, nch: int) -> List[List[float]]:
    if sampwidth == 2:
        vals = struct.unpack(f"<{len(raw) // 2}h", raw)
        scale = 32768.0
    elif sampwidth == 1:
        vals = [b - 128 for b in raw]
        scale = 128.0
    elif sampwidth == 4:
        vals = struct.unpack(f"<{len(raw) // 4}i", raw)
        scale = 2147483648.0
    elif sampwidth == 3:
        vals = []
        for i in range(0, len(raw) - 2, 3):
            v = raw[i] | (raw[i + 1] << 8) | (raw[i + 2] << 16)
            if v & 0x800000:
                v -= 0x1000000
            vals.append(v)
        scale = 8388608.0
    else:
        return []
    chans = [[] for _ in range(nch)]
    for i, v in enumerate(vals):
        chans[i % nch].append(v / scale)
    return chans


def _parse_riff(data: bytes) -> Tuple[int, List[List[float]]]:
    if data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        raise AudioError("RIFF/WAVE 签名不符")
    pos = 12
    fmt = None
    raw = None
    while pos + 8 <= len(data):
        cid = data[pos:pos + 4]
        (ln,) = struct.unpack_from("<I", data, pos + 4)
        body = data[pos + 8: pos + 8 + ln]
        if cid == b"fmt ":
            fmt = body
        elif cid == b"data":
            raw = body
        pos += 8 + ln + (ln & 1)
    if fmt is None or raw is None:
        raise AudioError("缺 fmt/data 块")
    tag, nch, rate, _br, _align, bits = struct.unpack_from("<HHIIHH", fmt, 0)
    if tag not in (1, 3):
        raise AudioError(f"压缩 WAV(tag={tag}), 需 soundfile")
    if tag == 3:  # IEEE float
        per = bits // 8
        vals = struct.unpack(f"<{len(raw) // per}{'f' if per == 4 else 'd'}", raw)
        chans = [[] for _ in range(nch)]
        for i, v in enumerate(vals):
            chans[i % nch].append(float(v))
        return rate, chans
    chans = _pcm_to_float(raw, bits // 8, nch)
    if not chans:
        raise AudioError(f"{bits}bit PCM 不支持")
    return rate, chans
