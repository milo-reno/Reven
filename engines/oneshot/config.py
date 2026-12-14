# -*- coding: utf-8 -*-
"""全局配置（dataclass）。

修复项:
  - flag_policy 原为 __post_init__ 动态挂属性, 现显式声明 field(init=False),
    白盒可静态检查
  - 新增 log_sink: 注入 Log 的外部观察者, 供 AI/程序化接入收日志流
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, TextIO

from .flags import FlagPolicy
from .log import LogSink

# 默认全量序列(唯一权威源): modules/__init__.DEFAULT_ORDER 与 cli.choose_modules
# 的默认列表都从这里派生。新增模块只改这一处, 否则"登记了却不进默认序列"会静默漏跑。
DEFAULT_MODULES = ["auth", "read", "srcsolve", "xxe", "deser", "ssti",
                   "upload", "sqli", "rce", "logic", "shellmine",
                   "headerchain", "ssrf"]


@dataclass
class Config:
    url: str = ""
    modules: List[str] = field(default_factory=lambda: list(DEFAULT_MODULES))
    cookie: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    proxy: str = ""
    timeout: float = 10.0
    threads: int = 8
    delay: float = 0.0
    verbose: bool = True
    run_all: bool = False          # -a: 命中 flag 后继续跑完全部
    blind: bool = True             # 允许布尔盲注提取
    time_based: bool = True        # 允许时间盲注探测
    flag_strict: str = "normal"    # flag 识别严格度: loose/normal/strict
    flag_heads: List[str] = field(default_factory=list)   # 额外信任的 flag 头
    output: str = ""               # 报告输出路径
    log_sink: Optional[LogSink] = None   # 外部日志观察者 (level, tag, msg) -> None
    log_silent: bool = False       # True: 完全不写终端(api 静默模式), sink 照收
    log_stream: Optional[TextIO] = field(default=None, repr=False, compare=False)
    # 日志输出流(None=stdout; --json 时注入 stderr, stdout 只留结果 JSON)
    ua: str = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
    )
    # ── v2 agent 层(默认值=关闭/无副作用, v1 行为不变) ──
    req_budget: int = 0           # >0: 全局请求预算, 耗尽视为取消(优雅收尾)
    backoff_429: float = 45.0     # 429 退避秒数(可被取消打断); 0=收到 429 不退避
    stall_timeout: float = 90.0   # 模块停滞看门狗: 无任何请求进展的超限秒数
                                   # (须 > backoff_429+delay, 否则 429 退避会被误判)

    flag_policy: FlagPolicy = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self.flag_policy = FlagPolicy(self.flag_strict, self.flag_heads)

    @property
    def proxies(self) -> Dict[str, str]:
        if not self.proxy:
            return {}
        return {"http": self.proxy, "https": self.proxy}

    @property
    def cookie_dict(self) -> Dict[str, str]:
        out = {}
        for part in (self.cookie or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out
