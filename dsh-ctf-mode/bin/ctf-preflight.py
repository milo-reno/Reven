#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTF 模式预检：一次调用给出本机工具链现状（工具面 + python 库 + 兜底建议）。

为什么要有它：把"本机到底有什么"从模型的猜测变成一次实测输出 —— 猜错的代价是
反复试不存在的命令（每次都是一轮 token）。pi 那边同位置是 lab-preflight / tools/bin/selfcheck。

用法：
    python bin\\ctf-preflight.py            # 简表
    python bin\\ctf-preflight.py --json     # 机读（写进 evidence-index.md 的 tool-plane 节）
退出码：0 = 关键面就绪；1 = 关键面缺东西（缺什么会列出来）。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

# 本机控制台默认 GBK：不强制 UTF-8 的话，打印非 GBK 字符（✔/中文/emoji）会直接 UnicodeEncodeError 崩掉。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

HERE = Path(__file__).resolve().parent
BUNDLE = HERE.parent
VENV = Path(os.environ.get("CTF_VENV", r"D:\AI\dsh\ctf-venv"))
VENV_PY = VENV / "Scripts" / "python.exe"

# 关键面：缺了会直接卡住某类题
CLI = [
    ("python", "全题型"),
    ("curl", "web"),
    ("nc", "pwn/网络"),
    ("socat", "pwn"),
    ("nmap", "侦察"),
    ("sqlmap", "web"),
    ("ffuf", "web"),
    ("nuclei", "web"),
    ("httpx", "web"),
    ("7z", "misc/取证"),
    ("file", "misc/取证/逆向"),
    ("strings", "逆向/取证"),
    ("objdump", "逆向/pwn"),
    ("gdb", "pwn"),
    ("r2", "逆向"),
    ("jadx", "逆向(APK)"),
    ("zsteg", "misc(图片)"),
    ("binwalk", "取证"),
    ("tshark", "取证"),
    ("volatility3", "取证"),
    ("sage", "crypto(格/ECC)"),
    ("patchelf", "pwn"),
    ("qemu-x86_64", "pwn(跨架构)"),
    ("seccomp-tools", "pwn(sandbox)"),
    ("pycdc", "逆向(pyc)"),
    ("ghidra", "逆向(大二进制)"),
    ("ffmpeg", "misc(音视频)"),
    ("sox", "misc(音频)"),
    ("convert", "misc(图片)"),
    ("zbarimg", "misc(二维码)"),
    ("pngcheck", "misc(PNG)"),
    ("olevba", "取证(Office)"),
    ("strace", "动态分析"),
    ("ewfmount", "取证(E01)"),
    # 2026-11 补的攻击面（都在 WSL /opt/ctf-tools，/usr/local/bin 有包装）
    ("rsactftool", "crypto(RSA 自动)"),
    ("hash_extender", "crypto(长度扩展)"),
    ("hashpump", "crypto(长度扩展)"),
    ("phpggc", "web(PHP 反序列化)"),
    ("ysoserial", "web(Java 反序列化)"),
    ("jwt_tool", "web(JWT)"),
    ("sstimap", "web(SSTI)"),
    ("padbuster", "web(Padding Oracle)"),
    ("outguess", "misc(JPEG 隐写)"),
    ("stegsolve", "misc(图片 GUI)"),
    ("docker", "环境隔离"),
    ("wsl", "Linux 工具链兜底"),
]
# 别名：venv 里的可执行名 ≠ 上游项目名（volatility3 装出来是 vol.exe/volshell.exe）
ALIAS = {"volatility3": "vol"}
# Windows 自带的同名exe ≠ 我们要的那个工具（convert 是 FAT→NTFS 的转换器，ImageMagick 的在 WSL 里）
WIN_FALSE_POSITIVE = {"convert"}
# python 侧关键库 → 落地到哪个解释器（venv 优先）
PY_LIBS = ["pwn", "z3", "Crypto", "requests", "gmpy2", "sympy", "capstone", "PIL", "numpy", "fitz",
           # 2026-11 补：符号执行/二进制结构/xor 分析
           "angr", "claripy", "lief", "xortool", "elftools"]


def _which(name: str) -> str | None:
    if name == "python":
        return sys.executable
    # ① Windows PATH ② 本包 venv 的 Scripts（sqlmap/vol/ropper/checksec/py7zr 都装在那里，
    #    不进 PATH —— 只查 PATH 会把这些报成"缺"，正好毁掉本脚本存在的意义）
    p = shutil.which(name) or shutil.which(name + ".exe")
    if p:
        return p
    for cand_name in (ALIAS.get(name, name), name):
        cand = VENV / "Scripts" / (cand_name + ".exe")
        if cand.exists():
            return str(cand)
    return None


def probe_wsl(names: list[str]) -> dict[str, str]:
    """一次性批量探 WSL 里的同名工具（Linux 侧工具面，r2/binwalk/zsteg/nc/socat 全在那儿）。

    返回 名 → WSL 里的绝对路径（空串 = 没有）。Windows PATH 里没有 ≠ 本机没有：
    wsl.mjs 封装得动就按"有"算，只在显示里标 `(wsl)`。
    """
    if not shutil.which("wsl"):
        return {}
    script = "for t in " + " ".join(names) + '; do printf "%s=%s\\n" "$t" "$(command -v $t || echo)"; done'
    try:
        r = subprocess.run(
            ["wsl", "-e", "bash", "-lc", script],
            capture_output=True,
            text=True,
            timeout=90,
            encoding="utf-8",
            errors="replace",
        )
        out = r.stdout or ""
    except Exception:
        return {}
    found: dict[str, str] = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            if v.strip():
                found[k.strip()] = v.strip()
    return found


def probe_py_libs(py: Path | None) -> dict[str, bool]:
    if py is None or not py.exists():
        return {}
    code = (
        "import importlib,json,sys\n"
        f"names={PY_LIBS!r}\n"
        "out={}\n"
        "for n in names:\n"
        "    try:\n"
        "        importlib.import_module(n); out[n]=True\n"
        "    except Exception:\n"
        "        out[n]=False\n"
        "print(json.dumps(out))\n"
    )
    try:
        r = subprocess.run([str(py), "-c", code], capture_output=True, text=True, timeout=90)
        return json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
    except Exception:
        return {}


def main() -> int:
    as_json = "--json" in sys.argv
    names = [n for n, _ in CLI]
    win = {name: (None if name in WIN_FALSE_POSITIVE else _which(name)) for name in names}
    wsl = probe_wsl(names)
    clis = {n: (win[n] or ("(wsl) " + wsl[n] if wsl.get(n) else None)) for n in names}
    venv_ok = VENV_PY.exists()
    libs_venv = probe_py_libs(VENV_PY) if venv_ok else {}
    libs_sys = probe_py_libs(Path(sys.executable))

    missing_key = [n for n in ("python", "curl", "nc") if not clis[n]]
    if not (libs_venv.get("pwn") or libs_sys.get("pwn")):
        missing_key.append("pwntools")
    if not (libs_venv.get("z3") or libs_sys.get("z3")):
        missing_key.append("z3")

    if as_json:
        print(json.dumps({
            "python": sys.version.split()[0],
            "bundle": str(BUNDLE),
            "venv": {"path": str(VENV), "exists": venv_ok, "libs": libs_venv},
            "system_libs": libs_sys,
            "cli": {n: win[n] for n in names},
            "cli_wsl": wsl,
            "missing_key": missing_key,
        }, ensure_ascii=False, indent=1))
        return 1 if missing_key else 0

    print(f"# CTF 预检  python={sys.version.split()[0]}  bundle={BUNDLE}")
    print(f"# venv: {VENV}  {'就绪' if venv_ok else '不存在'}")
    if venv_ok:
        ok = [k for k, v in libs_venv.items() if v]
        no = [k for k, v in libs_venv.items() if not v]
        print(f"  venv 库 ✔ {', '.join(ok) or '-'}")
        print(f"  venv 库 ✘ {', '.join(no) or '-'}")
    ok = [k for k, v in libs_sys.items() if v]
    print(f"  系统 python 库 ✔ {', '.join(ok) or '-'}")
    print("# 工具面（有 = 直接敲；`(wsl)` = 只在 WSL 里，走 `node bin\\wsl.mjs tool <名>`；无 = 走脚本兜底）")
    for name, use in CLI:
        p = win[name]
        tag = "✔" if p else ("✔" if clis[name] else "✘")
        note = p or ("(wsl) " + (wsl.get(name) or "") if clis[name] else "")
        print(f"  {tag} {name:<12} {use:<12} {note}")
    if missing_key:
        print("# ⚠ 关键面缺失：" + ", ".join(missing_key))
        print("#   兜底：pwntools/z3 走 venv（见 ctf-kit），nc 走 `node bin\\wsl.mjs tool nc`，curl 走 python requests")
    else:
        print("# 关键面就绪（python / curl / nc / pwntools / z3）")
    return 1 if missing_key else 0


if __name__ == "__main__":
    sys.exit(main())
