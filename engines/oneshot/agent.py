# -*- coding: utf-8 -*-
"""v2 agent 层编程接口: 异步扫描句柄(流式事件 + 随时取消)。

主要给程序化主循环(tools/solve.py / 未来 MCP 化)用; 魔改 Pi agent 走
CLI(--events/--budget), 进程级取消交给终止进程即可, 不需要本模块。

    from oneshot.agent import scan_async

    handle = scan_async("http://target", on_event=lambda ev: print(ev.to_json()))
    ...
    handle.cancel("方向不对, 换模块")     # 任意时刻可调, 扫描优雅收尾
    result = handle.result()             # 阻塞取 ScanResult

scan() 的同步语义与参数完全保留(api.py); 这里只是把它放进工作线程,
把 Http 取消事件与事件总线暴露成句柄。
"""

from __future__ import annotations

import threading
from typing import Callable, List, Optional

from .config import DEFAULT_MODULES, Config
from .events import Event, EventBus
from .log import LogSink
from .report import ScanResult

EventCb = Callable[[Event], None]


class ScanHandle:
    """scan_async 的返回句柄: cancel 可从任意线程调, result 阻塞收尾。"""

    def __init__(self, thread: threading.Thread, bus: EventBus,
                 cancel_setter: Callable[[str], None],
                 result_slot: dict) -> None:
        self._thread = thread
        self._bus = bus
        self._cancel_setter = cancel_setter
        self._slot = result_slot

    @property
    def done(self) -> bool:
        return not self._thread.is_alive()

    def cancel(self, reason: str = "") -> None:
        """置位取消: 后续请求立即返回 None, 扫描模块自然收尾。"""
        self._cancel_setter(reason)

    def result(self) -> ScanResult:
        """阻塞等待扫描结束, 返回 ScanResult(引擎异常在此重抛)。"""
        self._thread.join()
        if self._slot.get("error") is not None:
            raise self._slot["error"]
        return self._slot["result"]


def scan_async(url: str,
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
               req_budget: int = 0,
               backoff_429: float = 45.0,
               on_event: Optional[EventCb] = None,
               sink: Optional[LogSink] = None) -> ScanHandle:
    """异步版 scan(): 参数语义与 api.scan 一致, 返回 ScanHandle。

    req_budget > 0 时全局请求预算生效, 耗尽自动按取消收尾;
    on_event 实时收结构化事件(见 events.py 的事件类型表)。
    """
    from .engine import Engine

    cfg = Config(
        url=url if url.startswith("http") else "http://" + url,
        modules=list(modules) if modules else list(DEFAULT_MODULES),
        cookie=cookie,
        headers=dict(headers or {}),
        proxy=proxy,
        timeout=timeout,
        threads=threads,
        delay=delay,
        verbose=False,
        run_all=run_all,
        blind=blind,
        time_based=time_based,
        flag_strict=flag_strict,
        flag_heads=list(flag_heads or []),
        req_budget=req_budget,
        backoff_429=backoff_429,
        log_sink=sink,
        log_silent=True,           # agent 模式零终端输出, 进度只走事件流
    )
    engine = Engine(cfg)           # Ctx/Http 在此创建(线程无关, Session 惰性)
    if on_event is not None:
        engine.ctx.bus.subscribe(on_event)

    slot: dict = {}

    def _cancel(reason: str) -> None:
        engine.ctx.http.cancel(reason)
        engine.ctx.bus.emit("cancel", reason=reason)

    def _worker() -> None:
        try:
            slot["result"] = engine.run(render=False)
        except Exception as e:      # 引擎致命异常带到 result() 重抛
            slot["error"] = e

    t = threading.Thread(target=_worker, name="oneshot-scan", daemon=True)
    t.start()
    return ScanHandle(t, engine.ctx.bus, _cancel, slot)


def _emit_verdict(bus, v) -> None:
    """verdict 事件: module 走事件形参, 数据里去掉同名字段防撞。"""
    d = v.to_dict()
    mod = d.pop("module", "")
    bus.emit("verdict", mod, **d)


# ── v2 定点打击: attack / probe_sweep ─────────────────────────────

def attack(url: str,
           module: str,
           point: Optional[str] = None,
           cookie: str = "",
           headers: Optional[dict] = None,
           proxy: str = "",
           timeout: float = 10.0,
           threads: int = 4,
           delay: float = 0.0,
           blind: bool = True,
           time_based: bool = True,
           flag_strict: str = "normal",
           flag_heads: Optional[List[str]] = None,
           req_budget: int = 400,
           probe_only: bool = False,
           skip_probe: bool = False,
           dump: str = "",
           on_event: Optional[EventCb] = None,
           sink: Optional[LogSink] = None) -> ScanResult:
    """单模块定点打击: probe(早期判定流式推送) → 活通道才 deep。

    决策规则:
      - 模块实现了 probe() 且判定非空: 全死自动跳过 deep(省预算),
        有一处活才深挖; agent 认为判定不可信时 skip_probe=True 强制深挖
      - 模块未实现 probe()(M2b 桩模块): 直接 run() 全流程
      - point 非空: 传给模块 deep() 做点位子串过滤(已支持: sqli/ssti/
        xxe/deser/rce; 其余模块忽略并照跑全量)
    返回 ScanResult, verdicts 字段带全部早期判定(alive/evidence/note)。
    """
    import time as _time

    from .ctx import Ctx
    from .modules import MODULES
    from .report import build_result

    cls = MODULES.get(module)
    if cls is None:
        raise ValueError(f"未知模块: {module}; 可选: {', '.join(MODULES)}")

    cfg = Config(
        url=url if url.startswith("http") else "http://" + url,
        modules=[module], cookie=cookie, headers=dict(headers or {}),
        proxy=proxy, timeout=timeout, threads=threads, delay=delay,
        blind=blind, time_based=time_based,
        flag_strict=flag_strict, flag_heads=list(flag_heads or []),
        req_budget=req_budget,
        verbose=False, log_silent=sink is None, log_sink=sink,
    )
    ctx = Ctx(cfg)
    if on_event is not None:
        ctx.bus.subscribe(on_event)

    t0 = _time.time()
    verdicts = []
    ran: List[str] = []
    home = ctx.cached(cfg.url)
    ok = home is not None
    if not ok:
        ctx.log.err("目标不可达")
    else:
        ctx.feed(home.text or "", "首页")
        scanner = cls(ctx)
        ctx.bus.emit("module_start", module)
        t_mod = _time.time()
        if not skip_probe and hasattr(scanner, "probe"):
            try:
                verdicts = list(scanner.probe() or [])
            except Exception as e:            # probe 失败不挡 deep
                ctx.log.err(f"probe 异常(降级直跑 deep): {type(e).__name__}: {e}")
                verdicts = []
            for v in verdicts:
                _emit_verdict(ctx.bus, v)
        alive = [v for v in verdicts if v.alive]
        go_deep = (not probe_only
                   and (skip_probe or not verdicts or bool(alive)))
        if go_deep:
            if point is not None:
                deep_fn = getattr(scanner, "deep", None)
                if deep_fn is not None:
                    ctx.log.info(f"定点打击: {module} @ {point}")
                    deep_fn(points=[point])
                else:
                    ctx.log.warn(f"模块 {module} 暂不支持 point 过滤, 照跑全流程")
                    scanner.run()
            else:
                deep_fn = getattr(scanner, "deep", None)
                if deep_fn is not None:
                    deep_fn()
                else:
                    scanner.run()
            ran = [module]
        elif probe_only:
            ctx.log.info("probe-only: 跳过深挖")
        else:
            ctx.log.warn("probe 全死, 自动跳过 deep(要强制深挖加 skip_probe)")
        ctx.bus.emit("module_done", module, seconds=round(_time.time() - t_mod, 3))

    result = build_result(ctx, cfg.url, ok, _time.time() - t0, ran,
                          ctx.stopped, error="" if ok else "目标不可达")
    result.verdicts = [v.to_dict() for v in verdicts]
    if dump:
        result.dump(dump, sources=ctx.sources)
        ctx.log.ok(f"接管包已落盘: {dump}")
    return result


def probe_sweep(url: str,
                modules: Optional[List[str]] = None,
                cookie: str = "",
                headers: Optional[dict] = None,
                proxy: str = "",
                timeout: float = 10.0,
                req_budget: int = 300,
                flag_strict: str = "normal",
                flag_heads: Optional[List[str]] = None,
                on_event: Optional[EventCb] = None,
                sink: Optional[LogSink] = None) -> List[dict]:
    """兜底探针扫: 全部(或指定)模块只跑 probe 段, 聚合早期判定。

    未实现 probe() 的模块自动跳过(auth/headerchain 等廉价全流程模块)。
    返回 Verdict.to_dict() 列表; 每个 verdict 同时经事件流推送。
    """
    from .ctx import Ctx
    from .modules import MODULES

    cfg = Config(
        url=url if url.startswith("http") else "http://" + url,
        modules=[], cookie=cookie, headers=dict(headers or {}),
        proxy=proxy, timeout=timeout,
        flag_strict=flag_strict, flag_heads=list(flag_heads or []),
        req_budget=req_budget,
        verbose=False, log_silent=sink is None, log_sink=sink,
    )
    ctx = Ctx(cfg)
    if on_event is not None:
        ctx.bus.subscribe(on_event)
    home = ctx.cached(cfg.url)
    if home is None:
        return []
    ctx.feed(home.text or "", "首页")

    order = modules or [m for m in DEFAULT_MODULES if m != "auth"]
    out: List[dict] = []
    for m in order:
        cls = MODULES.get(m)
        if cls is None or not hasattr(cls, "probe"):
            continue
        if ctx.http.cancel_event.is_set():
            break
        ctx.bus.emit("module_start", m)
        try:
            verdicts = list(cls(ctx).probe() or [])
        except Exception as e:
            ctx.log.err(f"probe_sweep {m} 异常: {type(e).__name__}: {e}")
            continue
        for v in verdicts:
            out.append(v.to_dict())
            _emit_verdict(ctx.bus, v)
        ctx.bus.emit("module_done", m)
    return out


# v2 编程面统一出口: scan_async/ScanHandle 之外再暴露 recon(见 recon.py)
from .recon import ReconReport, recon  # noqa: E402,F401
