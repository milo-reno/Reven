# -*- coding: utf-8 -*-
"""模块注册表。

模块协议(新增模块只需三步):
  1. 在本包下新建 mod.py, 实现 Scanner 类, 满足:
       class attr  name  : 注册键(小写, CLI -m 用它)
       class attr  label : 中文显示名
       __init__(self, ctx: Ctx)
       run(self) -> None          # 全部产出经 ctx.add_finding/add_flag 上报
  2. 在下方 import 并登记进 MODULES 字典
  3. 想进默认全量序列的话, 加进 config.DEFAULT_MODULES(DEFAULT_ORDER 由它派生)

v2 扩展(agent 层, 可选实现; 未实现时 agent.attack 走 run() 全流程):
       probe(self) -> List[Verdict]        # 轻量通道判定(几发/点), 见 events.Verdict
       deep(self, points: Optional[List[str]] = None) -> None
                                            # 原深挖逻辑, 可按点位子串过滤;
                                            # run() 应等价于 deep(None)
  已实现 probe/deep: sqli / ssti / xxe / deser / rce / ssrf

模块间协作(经 Ctx 交接, 不要横向 import 业务模块):
  read   → ctx.lfi_points  → upload (phar 链)
  upload → ctx.shell_points/shell_guesses → rce (优先执行可达 shell)
  read   → ctx.sources     → deser (源码辅助利用)
  read   → ctx.sources     → srcsolve (泄露源码的校验条件绕过)
  read   → ctx.sources     → xxe (XML 解析器吃参数的整参注入)
  auth   → cfg.cookie 回写 → 全模块(认证后攻击面: 个人中心/资料修改等)
"""

from ..config import DEFAULT_MODULES
from .auth import AuthScanner
from .deser import DeserScanner
from .headerchain import HeaderChainScanner
from .logic import LogicScanner
from .read import SourceReader
from .rce import RceScanner
from .shellmine import ShellMineScanner
from .sqli import SqliScanner
from .srcsolve import SrcSolveScanner
from .ssti import SstiScanner
from .upload import UploadScanner
from .xxe import XxeScanner
from .ssrf import SsrfScanner

MODULES = {
    "read": SourceReader,
    "upload": UploadScanner,
    "sqli": SqliScanner,
    "rce": RceScanner,
    "logic": LogicScanner,
    "deser": DeserScanner,
    "ssti": SstiScanner,
    "srcsolve": SrcSolveScanner,
    "auth": AuthScanner,
    "xxe": XxeScanner,
    "shellmine": ShellMineScanner,
    "headerchain": HeaderChainScanner,
    "ssrf": SsrfScanner,
}
MODULE_LABELS = {"read": "源码直读", "upload": "文件上传", "sqli": "SQL注入",
                 "rce": "木马RCE", "logic": "业务逻辑", "deser": "反序列化",
                 "ssti": "模板注入", "srcsolve": "源码求解",
                 "auth": "认证流", "xxe": "XXE注入", "shellmine": "源码shell挖掘", "headerchain": "请求头链",
                 "ssrf": "SSRF"}
# 执行优先序 = 默认全量序列(唯一权威源在 config.DEFAULT_MODULES, 这里派生)
DEFAULT_ORDER = list(DEFAULT_MODULES)

__all__ = ["MODULES", "MODULE_LABELS", "DEFAULT_ORDER",
           "SourceReader", "UploadScanner", "SqliScanner",
           "RceScanner", "LogicScanner", "DeserScanner", "SstiScanner",
           "SrcSolveScanner", "AuthScanner", "XxeScanner",
           "ShellMineScanner", "HeaderChainScanner", "SsrfScanner"]
