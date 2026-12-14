# -*- coding: utf-8 -*-
"""api.py — 编程接口(AI/工具接入面)。"""
from __future__ import annotations

from pathlib import Path
from typing import Callable, List, Optional

from .engine import MiscResult, solve


def solve_file(path, out_dir=None, strict: str = "normal",
               flag_heads: Optional[List[str]] = None, watch: bool = True,
               modules: Optional[List[str]] = None,
               sink: Optional[Callable[[str, str, str], None]] = None) -> MiscResult:
    """最简一把梭: 附件进 → 产物树 + flag 出。

    result.flags 非空 = 出旗; result.artifacts = 全部产物(state.json 在
    out_dir 下, agent 冷启动接力用)。
    """
    return solve(Path(path), out_dir=Path(out_dir) if out_dir else None,
                 strict=strict, flag_heads=flag_heads, watch=watch,
                 modules=modules, sink=sink)
