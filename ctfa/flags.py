"""flag 提取与复核：内置宽松正则 + flagcheck_runner 五检（双保险，防 solver 幻觉 flag）。"""
import re

# 常见赛事前缀 + 通用 xxx{...}，宽松匹配（最终判定以平台为准）
_FLAG_PATTERNS = [
    re.compile(r"(?:flag|ctf|susctf|SUSCTF|NSSCTF|DASCTF|H3CTF|ISCC|CISCN|ACTF|SYCTF|litctf|LITCTF|picoCTF|HTB)\{[^}\s]{1,200}\}"),
    re.compile(r"\b[A-Za-z0-9_]{2,16}\{[ -~]{8,200}\}"),  # 通用 xxx{...}
]


def extract_candidates(text: str) -> list[str]:
    """从文本提取 flag 候选（去重保序）。"""
    out: list[str] = []
    for pat in _FLAG_PATTERNS:
        for m in pat.finditer(text):
            s = m.group(0)
            if s not in out:
                out.append(s)
    return out


def looks_like_flag(s: str | None) -> bool:
    """编排层快速判定：solver 自报的 flag 是否形似（终检仍走 flagcheck_runner + 平台判定）。"""
    if not s or len(s) < 6:
        return False
    return bool(extract_candidates(s)) or bool(re.match(r"^[A-Za-z0-9_]{2,16}\{[ -~]{8,}\}$", s.strip()))
