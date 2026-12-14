# -*- coding: utf-8 -*-
"""共享上下文 Ctx: 六大模块间的状态总线。

设计:
  - 所有模块经 Ctx 共享: HTTP 封装 / 日志 / findings / flags /
    LFI 可疑点(→上传模块 phar 链) / shell 交接(→rce 模块) / 源码语料(→deser)
  - 全部状态公开可观测(白盒): 外部程序可随时读取 ctx.findings/ctx.flags
  - 盲注提取缓存挂在实例上(而非类属性): 交互模式多目标跑时
    不能把上个目标的提取值带给下个目标
"""

from __future__ import annotations

import re
import threading
from typing import Dict, List, Optional, Tuple

import requests

from .config import Config
from .events import EventBus
from .flags import (find_flag_fragments, find_flags, frag_middles,
                     join_fragments, join_three_part)
from .http import Http
from .log import Log


class Ctx:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.log = Log(cfg.verbose, sink=cfg.log_sink, silent=cfg.log_silent,
                       stream=cfg.log_stream)
        self.http = Http(cfg)
        # v2 事件总线: 取消/预算通告也走它(Http 只持弱引用式 emitter)
        self.bus = EventBus()
        self.http.attach(self.log,
                         emitter=lambda t, **d: self.bus.emit(t, **d))
        self.findings: List[Dict[str, str]] = []
        self.flags: List[Tuple[str, str]] = []
        self.lfi_points: List[Tuple[str, str]] = []   # (param, sample) LFI 可疑/可控点
        self.shell_points: List[str] = []   # 上传交接的疑似 shell URL(响应证实可达), rce 优先执行
        self.shell_guesses: List[str] = []  # 同批交接里未经证实的位置猜测, 排在 shell_points 之后
        self._stop = False
        self._lock = threading.Lock()
        self._cache: Dict[str, Optional[requests.Response]] = {}
        self._finding_keys: set = set()   # add_finding(key=..) 去重表: 同一事实只留首条
        # 盲注提取的跨注入点共享: 表达式→提取值缓存 + 串行锁。
        # 不加这两个, username/password 多点并行会对同一表达式各爆破一遍
        # (请求数翻倍、进度行交错)。
        self.blind_cache: Dict[str, str] = {}
        self.blind_lock = threading.Lock()
        # 源码语料(备份包/泄露文件/LFI 读到的代码): 反序列化等模块做源码辅助利用
        self.sources: Dict[str, str] = {}
        # 条件参数总线: srcsolve 解出的"同 URL 前置参数"(如 data:// 过内容校验)
        # → 后续模块(deser 的 unserialize 点)回放时自动带上, 单一交接点
        self.cond_params: Dict[str, Dict[str, str]] = {}
        # flag 拆半收集(泄漏题常把 flag 拆在两个文件里): 攒齐开半+闭半即拼合
        self._frag_opens: List[Tuple[str, str]] = []
        self._frag_closes: List[str] = []
        # 三段式 flag 的中段(Part_two 型裸体, 带}的首尾两半之外)
        self._frag_mids: List[str] = []

    @property
    def stopped(self) -> bool:
        return self._stop and not self.cfg.run_all

    def get(self, url: str, **kw) -> Optional[requests.Response]:
        return self.http.get(url, **kw)

    def post(self, url: str, **kw) -> Optional[requests.Response]:
        return self.http.post(url, **kw)

    def cached(self, url: str) -> Optional[requests.Response]:
        if url in self._cache:
            return self._cache[url]
        r = self.http.get(url)
        self._cache[url] = r
        return r

    def feed(self, text: str, where: str, halt: bool = True) -> None:
        for f in find_flags(text, self.cfg.flag_policy):
            self.add_flag(f, where, halt=halt)
        self.note_fragments(text, where)

    def note_fragments(self, text: str, where: str) -> None:
        """收集 flag 半截(有头无}/有}无头), 开半×闭半能拼出像样 flag 时上报。

        泄漏题常见形态: robots.txt 里 flag{aaa... 无闭括号, 备份包源码里
        ...bbb} 无头——完整形态正则两边都漏, 只有攒两半拼合才拿得到。"""
        opens, closes = find_flag_fragments(text, self.cfg.flag_policy)
        with self._lock:
            for item in opens:
                if item not in self._frag_opens:
                    self._frag_opens.append(item)
            for b in closes:
                if b not in self._frag_closes:
                    self._frag_closes.append(b)
            # 中段: 行里有 part/段 标记 + 引号包裹的 flag 体样 token
            for m in frag_middles(text):
                if m not in self._frag_mids:
                    self._frag_mids.append(m)
            # 有中段先试三段拼(Part_two 型), 两段拼会吞掉中段拼错
            joined = []
            if self._frag_mids:
                joined = join_three_part(self._frag_opens, self._frag_mids,
                                         self._frag_closes,
                                         self.cfg.flag_policy)
            if not joined:
                joined = join_fragments(self._frag_opens, self._frag_closes,
                                        self.cfg.flag_policy)
        for j in joined:
            # 拼合 flag 不截停: 三段式(Part 型)的后段可能还没扫到,
            # 过早 halt 会掐死中段收集; 扫完自然由完整形态截停
            self.add_flag(j, f"flag 片段拼合 @ {where}", halt=False)

    def add_flag(self, flag: str, where: str, halt: bool = True) -> None:
        """halt=False: 静态源码里的 flag 线索(常见样例/占位 flag 随源码分发,
        真 flag 部署时才注入)——照常记录但不截停扫描, 免得假胜利短路后续利用。"""
        with self._lock:
            if any(flag == f for f, _ in self.flags):
                return
            self.flags.append((flag, where))
        self.log.ok(f"FLAG 命中: {flag}")
        self.log.detail(f"来源: {where}")
        if halt:
            self._stop = True
        else:
            self.log.detail("源码体内的 flag 线索(可能是样例/占位), 继续扫描")
        # 事件在锁外发: 订阅者回调可能重入 Ctx 方法, 锁内发会死锁
        self.bus.emit("flag", flag=flag, where=where, halt=halt)

    def add_finding(self, module: str, kind: str, detail: str,
                    payload: str = "", evidence: str = "", key: str = "") -> bool:
        """key 非空时按 key 去重: 同一事实的多载荷变体(价格操纵矩阵/多处可用 shell)
        只留首条, 免报告被 28 条"价格操纵成功"这类重复项灌满。
        返回 True=新记录, False=已去重(调用方可自行降级成 detail 行)。"""
        # 载荷/证据里可能带裸控制符(上传文件名含 \x00/\n 的载荷),
        # 原样落日志/报告会把输出变成"二进制"文件, 报告行结构也被换行打破
        payload = re.sub(r"[\x00-\x1f]", " ", payload)
        evidence = re.sub(r"[\x00-\x1f]", " ", evidence)
        with self._lock:
            if key and key in self._finding_keys:
                return False
            if key:
                self._finding_keys.add(key)
            item = {
                "module": module, "kind": kind, "detail": detail,
                "payload": payload, "evidence": evidence[:300],
            }
            self.findings.append(item)
        self.log.ok(f"[{module}] {detail}")
        if payload:
            self.log.detail(f"payload: {payload}")
        if evidence:
            self.log.detail(f"evidence: {evidence.strip()[:160]}")
        self.bus.emit("finding", module=module, finding=dict(item))
        return True

    def add_lfi_point(self, param: str, sample: str) -> None:
        """记录 LFI 可疑/可控参数, 供上传模块做 phar:// 链式利用。"""
        added = False
        with self._lock:
            if (param, sample) not in self.lfi_points and len(self.lfi_points) < 8:
                self.lfi_points.append((param, sample))
                added = True
        if added:
            self.bus.emit("state", state="lfi_point", param=param, sample=sample)

    def set_cond_params(self, url: str, params: Dict[str, str]) -> None:
        """登记某 URL 的前置条件参数(合并覆盖), 供后续模块回放时带上。

        键统一去尾部 '/': srcsolve 的活页 URL 常带尾杠而 deser 的 sink
        样本沿用原始 URL 不带, 不归一就互相查不到。"""
        if not url or not params:
            return
        base = url.split("?")[0].rstrip("/")
        if not base:
            return
        with self._lock:
            self.cond_params.setdefault(base, {}).update(params)

    def cond_for(self, url: str) -> Dict[str, str]:
        """取某 URL 的前置条件参数(无则空 dict, 调用方直接 ** 合并)。"""
        if not url:
            return {}
        base = url.split("?")[0].rstrip("/")
        with self._lock:
            return dict(self.cond_params.get(base, {}))

    def add_source(self, name: str, text: str) -> None:
        """登记源码文本(备份包/泄露文件/LFI 读到的代码), 供反序列化等模块取用。
        只收"像代码"的文本(多语言特征), 避免 HTML 页面灌满语料;
        highlight_file 之类"着色源码视图"归一化成纯源码再收。"""
        if not text or len(text) > 200000:
            return
        code_rx = re.compile(
            r"<\?php|<\?=|\$\w+\s*=|class\s+\w+|function\s*[\w$]+\s*\("
            r"|def\s+\w+\s*\(|import\s+\w+|require\(|module\.exports"
            r"|package\s+[\w.]+;|using\s+[\w.]+;", re.I)
        src = text
        if not code_rx.search(src):
            from .sourceutils import normalize_source   # 延迟导入避免环
            src = normalize_source(text)
            if not code_rx.search(src):
                return
        with self._lock:
            fresh = name not in self.sources
            self.sources.setdefault(name, src)
        if fresh:
            self.bus.emit("state", state="source", name=name, chars=len(src))
