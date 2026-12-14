# -*- coding: utf-8 -*-
"""cli.py — 命令行入口: 一把梭 / 单模块 / --list-modules / --json。"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from . import __version__
from . import router
from .artifacts import ArtifactStore
from .modules import MODULES
from .engine import solve


def _print(msg: str) -> None:
    try:
        print(msg)
    except UnicodeEncodeError:
        print(msg.encode("utf-8", "replace").decode("utf-8", "replace"))


def run_module_single(name: str, path: Path, out_dir: Optional[Path],
                      detect_only: bool = False) -> int:
    """单模块模式: 独立手法工具(不扫 flag, 不管链)。"""
    mod = MODULES[name]()
    if not path.exists():
        _print(f"[!] 文件不存在: {path}")
        return 2
    out = Path(out_dir) if out_dir else path.parent / (path.stem + f"-{name}")
    store = ArtifactStore(out)
    store.register(path, depth=0, source="input")

    if detect_only and hasattr(mod, "detect"):
        v = mod.detect(path)
        if v is None:
            _print(f"[{name}] detect 不适用该输入")
            return 1
    else:
        v = mod.crack(path, store)
    _print(f"[{name}] 手法: {v.technique}")
    _print(f"  存在: {'是' if v.present else '否'} (置信 {v.confidence})")
    for e in v.evidence:
        _print(f"  证据: {e}")
    if v.error:
        _print(f"  错误: {v.error}")
    for k, val in v.notes.items():
        _print(f"  {k}: {val}")
    if v.artifacts:
        _print("  产物:")
        for a in v.artifacts:
            _print(f"    {a}")
    store.save_state({"mode": "single", "module": name, "detect_only": detect_only})
    return 0 if (v.present or not v.error) else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m oneshot_misc",
        description="OneShot-Misc: 附件进 → 手法识别/破解产物树 → flag 出")
    ap.add_argument("-f", "--file", help="输入附件(一把梭或单模块的目标)")
    ap.add_argument("-m", "--module", help="单模块模式: 只跑指定手法模块(独立工具)")
    ap.add_argument("--detect", action="store_true", help="单模块只判定不破解")
    ap.add_argument("-o", "--out", help="产物目录(默认 <输入名>-oneshot/)")
    ap.add_argument("--json", action="store_true", help="一把梭输出结构化 JSON")
    ap.add_argument("--strict", default="normal", choices=["loose", "normal", "strict"])
    ap.add_argument("--flag-head", action="append", default=[],
                    help="私有 flag 头(可多次, 配 --strict 用)")
    ap.add_argument("--watch", action="store_true", default=True,
                    help="逐轮扫 flag 命中即停(默认开)")
    ap.add_argument("--no-watch", dest="watch", action="store_false")
    ap.add_argument("--max-rounds", type=int, default=5)
    ap.add_argument("--only-modules", help="限定模块白名单(逗号分隔)")
    ap.add_argument("--list-modules", action="store_true", help="模块清单+依赖状态")
    a = ap.parse_args(argv)

    if a.list_modules:
        _print(f"OneShot-Misc v{__version__} · {len(MODULES)} 个手法模块")
        for name, cls in MODULES.items():
            mod = cls()
            dep = ""
            if name == "qrdecode":
                try:
                    import pyzbar  # noqa
                    dep = " [pyzbar OK]"
                except Exception:
                    dep = " [pyzbar 缺失]"
            _print(f"  {name:10s} {mod.label}{dep}")
        return 0

    if not a.file:
        ap.print_help()
        return 2
    path = Path(a.file)
    out = Path(a.out) if a.out else None

    if a.module:
        if a.module not in MODULES:
            _print(f"[!] 未知模块: {a.module} (--list-modules 看清单)")
            return 2
        return run_module_single(a.module, path, out, a.detect)

    modules = [m.strip() for m in a.only_modules.split(",")] if a.only_modules else None
    r = solve(path, out_dir=out, strict=a.strict,
              flag_heads=a.flag_head or None, watch=a.watch,
              max_rounds=a.max_rounds, modules=modules,
              sink=lambda lv, tag, msg: _print(f"[{lv}] {tag}: {msg}"))
    if a.json:
        print(r.to_json())
    else:
        _print("=" * 56)
        _print(f"flag 候选 ({len(r.flags)}):")
        for f in r.flags:
            _print(f"  {f}")
        _print(f"产物 {len(r.artifacts)} 个 · verdict {len(r.verdicts)} 条 · "
               f"耗时 {r.duration:.1f}s")
        _print(f"产物树: {r.artifacts[0].rsplit('r0', 1)[0] if r.artifacts else '-'}")
    return 0 if r.ok else 1


if __name__ == "__main__":
    sys.exit(main())
