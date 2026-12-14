# -*- coding: utf-8 -*-
"""事件总线(v2 agent 层): 扫描过程的结构化事件流。

事件产生于引擎线程/模块线程(含 parallel_get 的线程池 worker),
订阅者(solve 链/编程调用方/测试)实时消费。

事件类型(type 字段):
  module_start / module_done   模块开始/结束(带耗时)
  finding                      新发现(ctx.add_finding 未被去重时)
  flag                         flag 命中(halt 标记是否截停)
  state                        状态交接(lfi_point / source 入库)
  cancel / budget              取消与预算耗尽(Http 咽喉通告)
  done                         整轮扫描结束(带结果摘要)

实现纪律(防死锁, 必须遵守):
  Ctx.add_finding / add_flag 等方法在 self._lock 内**只采集**,
  退出锁块之后再 emit —— 订阅者回调里可能回调任何 Ctx 方法,
  若在锁内发事件会重入死锁。总线自身只持独立小锁, 订阅者回调
  异常一律吞掉(沿用 Log.sink 的防御风格)。
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

Subscriber = Callable[["Event"], None]


@dataclass
class Event:
    type: str
    module: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {"type": self.type, "module": self.module,
                "data": self.data, "ts": round(self.ts, 3)}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)


class EventBus:
    """极简发布订阅: subscribe 注册回调, emit 广播(异常吞掉)。"""

    def __init__(self) -> None:
        self._subs: List[Subscriber] = []
        self._lock = threading.Lock()

    def subscribe(self, cb: Subscriber) -> None:
        with self._lock:
            self._subs.append(cb)

    def emit(self, type: str, module: str = "", **data: Any) -> None:
        ev = Event(type=type, module=module, data=dict(data))
        with self._lock:
            subs = list(self._subs)
        for cb in subs:
            try:
                cb(ev)
            except Exception:
                pass


# ── v2 模块协议类型: probe 早期判定 / 定点过滤 ──────────────────────

@dataclass
class Verdict:
    """模块 probe() 的早期判定: 某攻击点某通道的死活。

    alive: True=通道实证存活 / False=probe 未命中(不代表深挖必死,
    时间盲注/无空格/堆叠等通道只有 deep 才覆盖) / None=静态指认未验证。
    """

    module: str
    point: str
    channel: str = ""
    alive: Optional[bool] = None
    evidence: str = ""
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"module": self.module, "point": self.point,
                "channel": self.channel, "alive": self.alive,
                "evidence": self.evidence[:200], "note": self.note}


def point_match(points: Optional[List[str]], where: str) -> bool:
    """定点打击过滤: points 为空不过滤; 否则任一子串命中(大小写不敏感)才保留。"""
    if not points:
        return True
    low = where.lower()
    return any(str(p).lower() in low for p in points)
