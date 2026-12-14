# -*- coding: utf-8 -*-
"""双轨版本号。

  - 人类手搓工具(v1): `python -m oneshot` 默认行为冻结, 面向人在终端用。
  - agent 工具层(v2): 事件流/预算/取消/recon/attack 等新接口 + Pi 魔改包,
    面向主控 agent(Pi)调用; 默认关闭时 v1 行为完全不变。
"""

HUMAN_VERSION = "1.0.1"
AGENT_VERSION = "2.0.0"
