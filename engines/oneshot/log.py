# -*- coding: utf-8 -*-
"""日志层。

在原版基础上新增 sink 回调: 外部程序(如 AI agent / MCP server)可注册
``sink(level, tag, msg)`` 收走全部日志流, 不依赖解析终端输出。
"""

from __future__ import annotations

import os
import re
import sys
from typing import Callable, Optional

LogSink = Callable[[str, str, str], None]   # (level, tag, msg)


class Log:
    C = {
        "ok": "\033[32m", "info": "\033[36m", "warn": "\033[33m",
        "err": "\033[31m", "dim": "\033[90m", "end": "\033[0m",
    }

    def __init__(self, verbose: bool = True, color: Optional[bool] = None,
                 sink: Optional[LogSink] = None, silent: bool = False,
                 stream=None):
        self.verbose = verbose
        self.stream = stream if stream is not None else sys.stdout
        self.color = self.stream.isatty() if color is None else color
        self.sink = sink
        self.silent = silent     # True 时完全不写终端(纯编程调用), sink 照收
        self._out_dead = False

    def _p(self, tag: str, msg: str, level: str) -> None:
        if self.sink is not None:
            try:
                self.sink(level, tag, msg)
            except Exception:
                pass                       # 观察者异常不影响扫描
        if self._out_dead or self.silent:
            return
        # 控制符净化(保留 \n: 多行提示依赖它), 防裸 \x00 等把日志变二进制
        msg = re.sub(r"[\x00-\x09\x0b-\x1f]", " ", msg)
        color = self.C.get(level, "")
        try:
            if self.color and color:
                print(f"{color}{tag}{self.C['end']} {msg}", file=self.stream, flush=True)
            else:
                print(f"{tag} {msg}", file=self.stream, flush=True)
        except (BrokenPipeError, OSError):
            # 输出管道被关闭(如 | head): 静默继续扫, 报告仍会保存;
            # 把输出流引到 /dev/null, 否则解释器退出时 flush 会带出 exit 120
            self._out_dead = True
            try:
                fd = os.open(os.devnull, os.O_WRONLY)
                os.dup2(fd, self.stream.fileno())
                os.close(fd)
            except OSError:
                pass

    def ok(self, m: str) -> None:
        self._p("[+]", m, "ok")

    def info(self, m: str) -> None:
        # 进度/里程碑行: 受 verbose 抑制(-q 只留 ok/warn/err 的关键结果),
        # 否则逐参数/逐载荷进度会把 -q 的输出淹掉
        if self.verbose:
            self._p("[*]", m, "info")

    def warn(self, m: str) -> None:
        self._p("[!]", m, "warn")

    def err(self, m: str) -> None:
        self._p("[-]", m, "err")

    def detail(self, m: str) -> None:
        if self.verbose:
            self._p("    ", m, "dim")

    def raw(self, m: str) -> None:
        """不走 tag/净化的原始行(横幅、空行分隔)。"""
        if self.sink is not None:
            try:
                self.sink("raw", "", m)
            except Exception:
                pass
        if self._out_dead or self.silent:
            return
        try:
            print(m, file=self.stream, flush=True)
        except (BrokenPipeError, OSError):
            self._out_dead = True
