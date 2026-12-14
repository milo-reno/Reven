# -*- coding: utf-8 -*-
"""HTTP 层: 线程安全的 requests 封装(线程局部 Session) + URL/查询工具。"""

from __future__ import annotations

import threading
import time
from typing import Callable, Dict, Iterator, List, Optional, Tuple
from urllib.parse import parse_qsl, quote, urlparse, urlunparse

import requests

from .config import Config

_MAX_BODY_BYTES = 8 << 20   # 响应体字节封顶(8MB): 覆盖常见源码包, 挡住视频类无关大文件


class Http:
    """线程安全的 requests 封装(线程局部 Session)。

    v2 agent 层: 全部请求(含 parallel_get 线程池 worker)的唯一咽喉在
    request(), 取消事件/请求预算/429 退避都做在这一层 —— 模块代码零感知:
    取消与预算耗尽都表现为"请求返回 None", 模块本来就处理 None 收尾。
    """

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self._tls = threading.local()
        self.cancel_event = threading.Event()
        self._spent = 0
        self._ctl_lock = threading.Lock()
        self._notified: set = set()      # 取消/预算 只通告一次
        self._log = None                 # Ctx 构造后 attach 接线
        self._emitter = None             # 通告同时发 cancel/budget 事件

    def attach(self, log=None, emitter=None) -> None:
        """Ctx 构造后接线: log 用于通告行, emitter(type, **data) 发事件。"""
        if log is not None:
            self._log = log
        if emitter is not None:
            self._emitter = emitter

    def cancel(self, reason: str = "") -> None:
        """外部取消: 置位后所有后续请求立即返回 None。"""
        self.cancel_event.set()

    def spent(self) -> int:
        """已发出的请求计数(预算监控用)。"""
        with self._ctl_lock:
            return self._spent

    def budget_left(self) -> bool:
        """预算是否还有余量(无预算限制视为 True)。"""
        with self._ctl_lock:
            return self.cfg.req_budget <= 0 or self._spent < self.cfg.req_budget

    def _notify_once(self, kind: str, level: str, msg: str, **ev: object) -> None:
        with self._ctl_lock:
            if kind in self._notified:
                return
            self._notified.add(kind)
        if self._log is not None:
            try:
                getattr(self._log, level)(msg)
            except Exception:
                pass
        if self._emitter is not None:
            try:
                self._emitter(kind, **ev)
            except Exception:
                pass

    def _gate(self) -> bool:
        """发送前闸门: 已取消 / 预算耗尽 → False(调用方直接返回 None)。"""
        if self.cancel_event.is_set():
            self._notify_once("cancel", "warn", "已取消: 跳过后续请求", reason="")
            return False
        over = False
        with self._ctl_lock:
            if self.cfg.req_budget > 0 and self._spent >= self.cfg.req_budget:
                over = True
            else:
                self._spent += 1
        if over:
            self.cancel_event.set()   # 并行 worker 一起收尾
            self._notify_once("budget", "err",
                              f"请求预算 {self.cfg.req_budget} 耗尽, 剩余请求按取消收尾",
                              budget=self.cfg.req_budget)
            return False
        return True

    def _session(self) -> requests.Session:
        s = getattr(self._tls, "sess", None)
        if s is None:
            s = requests.Session()
            s.verify = False
            # 必须 Connection: close: 对 Python http.server 这类分段写响应的靶机,
            # keep-alive 会踩 Nagle+延迟 ACK(实测 loopback 24 req/s vs close 437 req/s),
            # 比新建连接慢一个量级; 也顺带避开长爆破里复用旧连接的抖动
            s.headers.update({"User-Agent": self.cfg.ua, "Connection": "close"})
            if self.cfg.headers:
                s.headers.update(self.cfg.headers)
            if self.cfg.cookie_dict:
                s.cookies.update(self.cfg.cookie_dict)
            if self.cfg.proxies:
                s.proxies.update(self.cfg.proxies)
            self._tls.sess = s
        return s

    def request(self, method: str, url: str, **kw) -> Optional[requests.Response]:
        if not self._gate():
            return None
        kw.setdefault("timeout", self.cfg.timeout)
        if self.cfg.delay:
            # 可中断等待: cancel 到位立刻醒, 不吃满 delay
            if self.cancel_event.wait(self.cfg.delay):
                self._notify_once("cancel", "warn", "已取消: 跳过后续请求", reason="")
                return None
        resp = None
        for attempt in (0, 1):      # 429 退避后最多重试一次
            try:
                resp = self._session().request(method, url, stream=True, **kw)
            except requests.RequestException:
                return None
            if (getattr(resp, "status_code", 0) == 429 and attempt == 0
                    and self.cfg.backoff_429 > 0):
                resp.close()
                if self.cancel_event.wait(self.cfg.backoff_429):
                    self._notify_once("cancel", "warn", "已取消: 429 退避中被中断",
                                      reason="")
                    return None
                continue
            break
        return self._bounded_body(resp) if resp is not None else resp

    def _bounded_body(self, resp: requests.Response) -> requests.Response:
        """有界读体: 服务器滴流(每几秒一个字节)时 read-timeout(字节间隔)
        永不触发, 线程会挂在 urllib3 _fp.read 循环里数十分钟(CTF² 49276/
        49279 实案: GET 怪路径被平台边缘 tarpit)。这里字节与墙钟双封顶,
        到顶断流收尾——扫描器只需要头部与前段正文。"""
        body, got = [], 0
        t_cap = time.monotonic() + max(30.0, 3 * self.cfg.timeout)
        try:
            for chunk in resp.iter_content(65536):
                body.append(chunk)
                got += len(chunk)
                if got >= _MAX_BODY_BYTES or time.monotonic() > t_cap:
                    break
        except requests.RequestException:
            pass                      # 已读部分保留, 中断视为该响应的边界
        finally:
            resp.close()
        resp._content = b"".join(body)
        resp._content_consumed = True
        return resp

    def clear_cookies(self) -> None:
        """清空当前线程会话的 cookie(登录绕过载荷要"全新会话"发送:
        探测流量的会话状态会污染应用的登录判定, 同载荷带旧 cookie 会失败)。"""
        try:
            self._session().cookies.clear()
        except Exception:
            pass

    def set_cookie(self, name: str, value: str) -> None:
        """改写当前线程会话的 cookie(身份提权回放用)。
        requests 的 cookies= 参数不会覆盖会话 jar 里的同名 cookie;
        直接 set 又会因域不同叠出同名双份, 必须先清后设。"""
        try:
            jar = self._session().cookies
            for c in list(jar):
                if c.name == name:
                    jar.clear(c.domain, c.path, c.name)
            jar.set(name, value)
        except Exception:
            pass

    def jar(self) -> Dict[str, str]:
        """当前线程会话的 cookie 快照(auth 模块回写 cfg.cookie 用:
        回写后所有新线程的 Session 初始化都会带上这份会话)。"""
        try:
            return requests.utils.dict_from_cookiejar(self._session().cookies)
        except Exception:
            return {}

    def get(self, url: str, **kw) -> Optional[requests.Response]:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw) -> Optional[requests.Response]:
        return self.request("POST", url, **kw)

    def run_batch(self, jobs: List[Callable[[], None]], workers: int = 0,
                  deadline_s: float = 60.0, tag: str = "") -> bool:
        """守护线程并发批 + 相位看门狗。

        背景(2026-10-30 CTF² 实案): 平台连接黑洞(accept 后不 ACK 不响应)把
        requests 的单请求 timeout 绕过过一次(线程永挂 20+ 分钟); 而
        ThreadPoolExecutor 的非守护线程连进程退出/SIGTERM 都会堵死。
        这里: ①守护线程, 悬停不挡退出; ②相位级 deadline 兜底, 到点
        cancel()+放弃悬停任务; ③预算未耗尽则复位取消位, 只废当前相位。
        deadline 由调用方按"完整超时波次"计算(见 parallel_get/上传矩阵),
        保证合法慢路径(全部请求吃满 timeout)绝不被误杀, 只有真悬停才触发。
        """
        workers = workers or self.cfg.threads
        jobs = list(jobs)
        total = len(jobs)
        if total == 0:
            return True
        sem = threading.Semaphore(workers)
        lock = threading.Lock()
        state = {"done": 0, "abandoned": False}
        all_done = threading.Event()

        def _wrap(job: Callable[[], None]) -> None:
            with sem:
                try:
                    if not self.cancel_event.is_set():
                        job()
                except Exception:
                    pass
                finally:
                    with lock:
                        state["done"] += 1
                        fin, abandoned = state["done"], state["abandoned"]
                    if fin >= total:
                        all_done.set()

        for j in jobs:
            threading.Thread(target=_wrap, args=(j,), daemon=True,
                             name=f"oneshot-batch-{tag}").start()
        if all_done.wait(deadline_s):
            return True
        with lock:
            state["abandoned"] = True      # 悬停线程醒后不再打进度日志
            stuck = total - state["done"]
        if self._log is not None:
            try:
                self._log.warn(f"相位看门狗: {tag} {deadline_s:.0f}s 到点, "
                               f"{stuck}/{total} 个悬停任务放弃(疑似连接黑洞)")
            except Exception:
                pass
        self.cancel()
        if self.budget_left():
            time.sleep(0.2)               # 让未悬停的尾随任务看到取消位
            self.cancel_event.clear()     # 预算还在 → 只废本相位
        return False

    def parallel_get(self, urls: List[str], workers: int = 8
                     ) -> "Iterator[Tuple[str, Optional[requests.Response]]]":
        """并发 GET, yield (url, response)。走 run_batch(守护线程+相位看门狗)。

        deadline 按"完整超时波次"兜: n 个 URL / workers 并发, 每个都吃满
        单请求 timeout(靶机半死但 accept)属合法慢路径, 不能当悬停砍。"""
        urls = list(urls)
        out: List[Tuple[str, Optional[requests.Response]]] = []
        lock = threading.Lock()

        def _one(u: str) -> None:
            try:
                r: Optional[requests.Response] = self.get(u)
            except Exception:
                r = None
            with lock:
                out.append((u, r))

        waves = -(-len(urls) // max(1, workers))
        deadline = 15.0 + waves * float(self.cfg.timeout)
        self.run_batch([lambda u=u: _one(u) for u in urls], workers=workers,
                       deadline_s=deadline, tag="parallel_get")
        missing = set(urls) - {u for u, _ in out}
        out.extend((u, None) for u in urls if u in missing)
        yield from out


def enc_val(v: str) -> str:
    """query 值编码: 保留已有 %XX 双编码 payload, 转义 # & 空格等。"""
    return quote(str(v), safe="%")


def make_query(base_url: str, param: str, value: str) -> str:
    """把 url 的某个 query 参数替换为 value(其余参数保留)。"""
    p = urlparse(base_url)
    pairs = parse_qsl(p.query, keep_blank_values=True)
    if not pairs:
        pairs = [(param, value)]
    else:
        pairs = [(k, value if k == param else v) for k, v in pairs]
        if not any(k == param for k, _ in pairs):
            pairs.append((param, value))
    q = "&".join(f"{k}={enc_val(v)}" for k, v in pairs)
    return urlunparse(p._replace(query=q))
