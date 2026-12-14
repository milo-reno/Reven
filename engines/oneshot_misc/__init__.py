# -*- coding: utf-8 -*-
"""OneShot-Misc — CTF MISC 附件一把梭(手法识别/破解模块 + 产物树 + flag 终扫)。

铁律: 模块只判定「手法存不存在」并产出破解产物; flag 识别只在 engine 终扫。
"""
__version__ = "0.1.0"


def __getattr__(name):  # 延迟导入, 保持 import oneshot_misc 轻量
    if name == "solve":
        from .engine import solve
        return solve
    if name == "solve_file":
        from .api import solve_file
        return solve_file
    raise AttributeError(name)
