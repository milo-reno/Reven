# -*- coding: utf-8 -*-
"""OneShot — CTF Web 签到题一把梭工具(模块化版)。

六大模块: read(源码直读) / deser(反序列化) / upload(文件上传) /
sqli(SQL注入) / rce(木马RCE) / logic(业务逻辑)

用法:
  CLI   : python -m oneshot -u http://target [--json]
  编程  : from oneshot.api import scan; result = scan("http://target")

仅用于授权 CTF 比赛 / 教育练习靶场。
"""

from .config import Config
from .report import VERSION, ScanResult

__version__ = VERSION

__all__ = ["Config", "ScanResult", "scan", "Engine", "VERSION"]


def __getattr__(name):   # 延迟导入, 避免 import oneshot 就拉起全部模块
    if name == "scan":
        from .api import scan
        return scan
    if name == "Engine":
        from .engine import Engine
        return Engine
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
