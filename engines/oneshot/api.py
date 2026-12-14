# -*- coding: utf-8 -*-
"""编程接口: 供 AI agent / MCP server / 其他工具 import 使用。

示例::

    from oneshot.api import scan

    # 最简: 全量扫描, 静默, 拿结构化结果
    result = scan("http://target:8080")
    print(result.to_json())

    # 收日志流(AI 想看进度/中间证据时)
    lines = []
    result = scan("http://target:8080", sink=lambda lvl, tag, msg: lines.append(f"{tag} {msg}"))

    # 精细控制
    result = scan("http://target:8080", modules=["read", "sqli"],
                  cookie="PHPSESSID=xxx", proxy="http://127.0.0.1:8080",
                  timeout=5, threads=4, run_all=True)
    if result.flags:
        ...

sink 签名: (level: str, tag: str, msg: str) -> None
  level ∈ {"ok","info","warn","err","dim","raw"}; 观察者异常会被吞掉, 不影响扫描。
"""

from __future__ import annotations

from typing import Callable, List, Optional

from .config import Config
from .engine import Engine
from .log import LogSink
from .report import ScanResult


def scan(url: str,
         modules: Optional[List[str]] = None,
         cookie: str = "",
         headers: Optional[dict] = None,
         proxy: str = "",
         timeout: float = 10.0,
         threads: int = 8,
         delay: float = 0.0,
         run_all: bool = False,
         blind: bool = True,
         time_based: bool = True,
         flag_strict: str = "normal",
         flag_heads: Optional[List[str]] = None,
         output: str = "",
         verbose: bool = False,
         sink: Optional[LogSink] = None) -> ScanResult:
    """同步执行一次扫描, 返回结构化 ScanResult(不发任何终端输出, 除非传 sink)。

    默认静默(verbose=False, 无 sink): 适合被 agent 调用;
    需要进度流时传 sink 或 verbose=True。
    """
    from .config import DEFAULT_MODULES
    cfg = Config(
        url=url,
        modules=list(modules) if modules else list(DEFAULT_MODULES),
        cookie=cookie,
        headers=dict(headers or {}),
        proxy=proxy,
        timeout=timeout,
        threads=threads,
        delay=delay,
        verbose=verbose,
        run_all=run_all,
        blind=blind,
        time_based=time_based,
        flag_strict=flag_strict,
        flag_heads=list(flag_heads or []),
        output=output,
        log_sink=sink,
        log_silent=not verbose,    # 默认零终端输出, 进度只走 sink
    )
    return Engine(cfg).run(render=verbose)


__all__ = ["scan"]
