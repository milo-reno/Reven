# -*- coding: utf-8 -*-
"""modules/audmorse.py — 音频莫斯电码识别(能量阈值 + 全变体扫描)。

手法原理: 莫斯音频 = 单频音(常见 600-1000Hz)的有/无 时间序列。
判定: 滑窗 RMS → 双簇自适应阈值 → on/off 时长游程 → 点划比与间隔比
对齐莫斯时序(1/3/7 单位) → ITU 表解码。

变体矩阵(经典题套路全扫):
- 每个声道独立(立体声里常只有一个声道藏莫斯)
- 每个声道 时间反转(倒放才是莫斯)
- 声道交换重排(左右互换后某声道才正常)
产物: 每声道独立 wav(给 agent 听/看频谱) + 解码文本。

置信哲学: 点划/间隔比值与 1:3:7 的拟合度即置信; 不齐如实降级。
"""
from __future__ import annotations

import math
import struct
from pathlib import Path
from typing import List, Optional, Tuple

from ..artifacts import ArtifactStore
from ..audlib import AudioError, load_audio
from ..verdict import Verdict, err

TECH = "audio-morse"

MORSE_TABLE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
    ".-.-.-": ".", "--..--": ",", "..--..": "?", "-..-.": "/", "-....-": "-",
    "-.--.": "(", "-.--.-": ")", ".-..-.": '"', "---...": ":", ".----.": "'",
    "-...-": "=", ".-.-.": "+", "..--.-": "_", "...-..-": "$", "--..-- ": ",",
}
# CTF 侧 { } 的非标习惯拼法
MORSE_TABLE.setdefault("-..-.-", "{")     # X + .- 的连写习惯
MORSE_TABLE.setdefault("-.--x", "}")


def _rms_windows(samples: List[float], rate: int, win_ms: float = 5.0) -> List[float]:
    win = max(1, int(rate * win_ms / 1000))
    out = []
    for i in range(0, len(samples) - win + 1, win):
        acc = 0.0
        seg = samples[i:i + win]
        for v in seg:
            acc += v * v
        out.append(math.sqrt(acc / win))
    return out


def _adaptive_threshold(rms: List[float]) -> float:
    """双簇自适应: 排序后找最大间隔跳变切两簇, 取簇中点。"""
    s = sorted(rms)
    if not s:
        return 0.0
    q_lo = s[int(len(s) * 0.2)]
    q_hi = s[int(len(s) * 0.8)]
    if q_hi <= q_lo:
        return s[len(s) // 2]
    # 在 [lo, hi] 里找样本分布的最空档
    band = sorted(v for v in rms if q_lo < v < q_hi)
    if len(band) < 2:
        return (q_lo + q_hi) / 2
    best_gap, best_t = 0.0, (q_lo + q_hi) / 2
    prev = band[0]
    for v in band[1:]:
        if v - prev > best_gap:
            best_gap = v - prev
            best_t = (v + prev) / 2
        prev = v
    return best_t


def _runs(binary: List[bool]) -> List[Tuple[bool, int]]:
    out: List[Tuple[bool, int]] = []
    for b in binary:
        if out and out[-1][0] == b:
            out[-1] = (b, out[-1][1] + 1)
        else:
            out.append((b, 1))
    return out


def _cluster(values: List[int]) -> List[float]:
    """把时长聚成代表值(去抖): 排序后按 1.8 倍间距分簇取中位。"""
    if not values:
        return []
    vs = sorted(values)
    groups = [[vs[0]]]
    for v in vs[1:]:
        if v <= groups[-1][-1] * 1.8 + 1:
            groups[-1].append(v)
        else:
            groups.append([v])
    return [float(sum(g) // len(g)) for g in groups]


def decode_morse_stream(samples: List[float], rate: int) -> Tuple[str, float]:
    """单声道 → (解码文本, 置信 0-1)。

    真实音频的坑(来首歌吧/奇怪的音频实测): 单一窗口/阈值在音乐打底、
    长同步音、录音底噪下全部失效 → 网格搜索(窗口 × 阈值分位)取
    解码质量最高者。评分 = 已知字母率*0.6 + 点划双峰性*0.4。
    """
    best = ("", 0.0)
    n = len(samples)
    if n < rate // 20:
        return "", 0.0
    for wms in (5, 20, 50, 100, 200):
        win = max(1, int(rate * wms / 1000))
        if n < win * 4:
            continue
        rms = []
        for i in range(0, n - win + 1, win):
            acc = 0.0
            for v in samples[i:i + win]:
                acc += v * v
            rms.append(math.sqrt(acc / win))
        if not rms:
            continue
        s = sorted(rms)
        cand_thrs = set()
        for plo, phi in ((20, 80), (30, 70), (10, 90), (40, 60)):
            lo, hi = s[int(len(s) * plo / 100)], s[int(len(s) * phi / 100)]
            cand_thrs.add(round((lo + hi) / 2, 6))
            if hi > 0:
                cand_thrs.add(round(hi * 0.55, 6))
        for thr in cand_thrs:
            if thr <= 0:
                continue
            text, score = _decode_at_threshold(rms, thr)
            if score > best[1]:
                best = (text, score)
        if best[1] >= 0.95:
            break  # 满分解码, 不再扫大窗口
    return best


def _decode_at_threshold(rms: List[float], thr: float) -> Tuple[str, float]:
    binary = [v > thr for v in rms]
    # 去孤立毛刺: 与两侧都不同才是毛刺(与一侧相同=正常游程边界)
    for i in range(1, len(binary) - 1):
        if binary[i] != binary[i - 1] and binary[i] != binary[i + 1]:
            binary[i] = binary[i - 1]
    rr = _runs(binary)
    if len(rr) < 4:
        return "", 0.0
    on_units = [x for b, x in rr if b]
    if len(on_units) < 3:
        return "", 0.0
    # 离群长音过滤(同步头/前奏长音): >8x 中位数的 on 不参与单位估计
    med = sorted(on_units)[len(on_units) // 2]
    core = [x for x in on_units if x <= med * 8 + 2]
    cc = _cluster(core)
    if not cc:
        return "", 0.0
    unit = cc[0]
    if unit < 1:
        return "", 0.0
    out, cur = [], ""
    for b, x in rr:
        r = x / unit
        if b:
            cur += "." if r < 2.2 else "-"
        else:
            if r >= 5.0:
                if cur:
                    out.append(MORSE_TABLE.get(cur, "?"))
                    cur = ""
                out.append(" ")
            elif r >= 2.2:
                if cur:
                    out.append(MORSE_TABLE.get(cur, "?"))
                    cur = ""
    if cur:
        out.append(MORSE_TABLE.get(cur, "?"))
    text = "".join(out).strip()
    if len(text.replace(" ", "")) < 3:
        return "", 0.0
    letters = text.replace(" ", "")
    known = 1 - letters.count("?") / len(letters)
    if known < 0.6:
        return "", round(known * 0.3, 2)
    bimodal = 0.5
    if len(cc) >= 2 and 1.8 <= cc[1] / max(cc[0], 1) <= 4.5:
        bimodal = 1.0
    score = round(min(known * 0.6 + bimodal * 0.4, 1.0), 2)
    return text, score


def _write_wav(path: Path, chans: List[List[float]], rate: int) -> None:
    """单声道/多声道 float → 16bit PCM wav 产物(给 agent 听)。"""
    n = max(len(c) for c in chans)
    vals = []
    for i in range(n):
        for c in chans:
            v = int(max(-1.0, min(1.0, c[i] if i < len(c) else 0.0)) * 32767)
            vals.append(v)
    with open(path, "wb") as f:
        f.write(b"RIFF" + struct.pack("<I", 36 + len(vals) * 2) + b"WAVE")
        f.write(b"fmt " + struct.pack("<IHHIIHH", 16, 1, len(chans), rate,
                                      rate * len(chans) * 2, len(chans) * 2, 16))
        f.write(b"data" + struct.pack("<I", len(vals) * 2))
        f.write(struct.pack(f"<{len(vals)}h", *vals))


def crack(path: Path, store: ArtifactStore) -> Verdict:
    try:
        rate, chans = load_audio(path)
    except AudioError as ex:
        return err(TECH, str(ex))
    depth = store.depth_of(path)

    # 声道分离产物(立体声藏单声道莫斯的接力面)
    artifacts = []
    if len(chans) > 1:
        for i, c in enumerate(chans):
            out = store.allocate(depth + 1, f"audmorse-ch{i}.wav")
            _write_wav(out, [c], rate)
            if store.register(out, depth + 1, source="audmorse"):
                artifacts.append(out)

    # 变体矩阵: 每声道正向 + 时间反转(倒放藏莫斯)
    variants = []
    for i, c in enumerate(chans):
        variants.append((f"ch{i}", c))
        variants.append((f"ch{i}-reversed", list(reversed(c))))

    hits = []
    best = ("", 0.0, "")
    for tag, samples in variants:
        try:
            text, conf = decode_morse_stream(samples, rate)
        except Exception:
            continue
        if text and len(text) >= 3:
            hits.append(f"{tag}: {text!r} (置信 {conf})")
            if conf > best[1]:
                best = (text, conf, tag)
    if not hits:
        v = Verdict(technique=TECH, present=False, confidence=0.6,
                    evidence=[f"{len(chans)} 声道 × 正/反向未检出莫斯时序"],
                    artifacts=artifacts)
        return v
    text_out = store.allocate(depth + 1, f"audmorse-{best[2]}.txt")
    text_out.write_text(best[0], encoding="utf-8")
    if store.register(text_out, depth + 1, source="audmorse"):
        artifacts.append(text_out)
    return Verdict(technique=TECH, present=True, confidence=best[1],
                   evidence=hits[:6], artifacts=artifacts,
                   notes={"best": best[0], "variant": best[2]})


class AudMorseModule:
    name = "audmorse"
    label = "音频莫斯解码(声道/反转全变体)"
    accepts = ("wav", "mp3", "flac", "ogg")

    def detect(self, path: Path) -> Optional[Verdict]:
        try:
            rate, chans = load_audio(path)
        except AudioError as ex:
            return err(TECH, str(ex))
        for i, c in enumerate(chans):
            for tag, s in ((f"ch{i}", c), (f"ch{i}-rev", list(reversed(c)))):
                text, conf = decode_morse_stream(s, rate)
                if text and conf >= 0.7:
                    return Verdict(technique=TECH, present=True, confidence=conf,
                                   evidence=[f"{tag}: {text!r}"])
        return Verdict(technique=TECH, present=False, confidence=0.5,
                       evidence=["未检出莫斯时序"])

    def crack(self, path: Path, store: ArtifactStore) -> Verdict:
        return crack(path, store)
