"""异步事件总线：编排层各关键点 emit，Web 控制台 WebSocket 订阅。"""
import asyncio
import json
import time
from collections import deque


class EventBus:
    def __init__(self, history: int = 500):
        self._subscribers: set[asyncio.Queue] = set()
        self._history: deque = deque(maxlen=history)
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """绑定事件循环，让任意线程的 emit 都能投递（solver 子进程回调在线程侧）。"""
        self._loop = loop

    def emit(self, kind: str, **data) -> None:
        evt = {"ts": time.strftime("%H:%M:%S"), "kind": kind, **data}
        self._history.append(evt)
        if self._loop is None or self._loop.is_closed():
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is self._loop:
            for q in list(self._subscribers):
                q.put_nowait(evt)
        else:
            self._loop.call_soon_threadsafe(self._dispatch, evt)

    def _dispatch(self, evt: dict) -> None:
        for q in list(self._subscribers):
            q.put_nowait(evt)

    async def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subscribers.discard(q)

    def replay(self) -> list[dict]:
        return list(self._history)


def to_json(evt: dict) -> str:
    return json.dumps(evt, ensure_ascii=False, default=str)
