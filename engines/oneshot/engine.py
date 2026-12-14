# -*- coding: utf-8 -*-
"""引擎: 模块编排 / 目标特征识别 / 动态重排 / 结果汇总。

编排策略:
  - 全量跑: 直读固定第一(最快出 flag 的通道), 其余按 profile_target 打分排序;
    指定模块(-m)时尊重用户顺序不动
  - 模块间动态调整(_replan): 前序模块挖到的信号抬升后续模块优先级
    (LFI 点 → 上传链更值钱; 已交接 shell → rce 更值钱)
  - run() 返回 ScanResult(结构化), 供 CLI --json 与 api.scan 消费
"""

from __future__ import annotations

import re
import socket
import threading
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .config import Config
from .ctx import Ctx
from .modules import DEFAULT_ORDER, MODULES, MODULE_LABELS
from .report import ScanResult, build_result, render_report, save_report

# 钉序头: auth 先建会话(后续模块爬取/探测都带认证), read 最快出 flag 的直读。
# _plan 与 _replan 必须共用 —— 只在 _plan 钉序会被 _replan 的特征重排打乱,
# read(不参与打分恒 0 分)会被高分模块挤后, 最快通道反而最后跑。
PINNED_HEAD = ("auth", "read")


def profile_target(ctx: Ctx) -> Dict[str, int]:
    """目标特征识别: 全量跑给模块排序打分。
    直读不参与打分(固定第一), 其余按页面特征加权;
    木马源码泄漏是最强信号(3), 上传表单/登录口与查询参数次之(2)。"""
    home = ctx.cached(ctx.cfg.url)
    html = (home.text if home is not None else "") or ""
    scores = {m: 0 for m in DEFAULT_ORDER}
    notes = []
    if re.search(r"""type\s*=\s*["']?file""", html, re.I) or re.search(
            r"""action\s*=\s*["'][^"']*upload""", html, re.I):
        scores["upload"] += 2
        notes.append("上传表单")
    if (re.search(r"""type\s*=\s*["']?password""", html, re.I)
            or re.search(r"""href\s*=\s*["'][^"']*["']?\?\w+=""", html, re.I)):
        scores["sqli"] += 2
        notes.append("登录口/查询参数")
    if re.search(r"\$_(?:POST|GET|REQUEST|COOKIE)\s*\[", html) or re.search(
            r"\beval\s*\(", html):
        scores["rce"] += 3
        notes.append("木马源码提示")
    if re.search(r"""name\s*=\s*["']?(?:price|amount|money|cost|total|fee|balance)["']?""",
                 html, re.I) or re.search(
            r"""action\s*=\s*["'][^"']*(?:charge|buy|pay|purchase|order|cart)""",
            html, re.I):
        scores["logic"] += 2
        notes.append("购买/支付表单")
    if re.search(r"unserialize\s*\(", html) or any(
            re.search(r"unserialize\s*\(", t) for t in ctx.sources.values()):
        scores["deser"] += 3
        notes.append("unserialize 痕迹")
    # 模板语法/引擎名在前端渲染(客户端模板不算 SSTI), 探测会被双标记+
    # 回显检查挡住, 不会误报 —— 值得把 ssti 往前排
    if re.search(r"jinja2|twig|freemarker|velocity|smarty|mako|thymeleaf",
                 html, re.I):
        scores["ssti"] += 2
        notes.append("模板引擎痕迹")
    elif re.search(r"\{\{\s*[\w'\"]|\$\{\s*[\w'\"]", html):
        scores["ssti"] += 1
        notes.append("模板语法痕迹")
    # XML 输入面: ajax xml contentType / XML 声明 / 解析器名(xxe 的两条发现通道)
    if re.search(r"content-?type[^<>]{0,40}(?:xml)|datatype[^<>]{0,20}xml"
                 r"|<\?xml|simplexml|DOMDocument|xml_parse", html, re.I):
        scores["xxe"] += 2
        notes.append("XML 输入痕迹")
    # hash 校验面(srcsolve 的无源码通道): 页面提到摘要算法
    if re.search(r"\bmd5\b|\bsha1\b|\bsha-?256\b", html, re.I):
        scores["srcsolve"] += 1
        notes.append("hash 校验痕迹")
    # SSRF 面: 表单/参数名字典命中或服务端外连函数痕迹(ssrf 的两条发现通道)
    if re.search(r"""name\s*=\s*["']?(?:url|link|site|target|callback|jump|goto|dest|uri|weburl)["']?""",
                 html, re.I) or re.search(
            r"file_get_contents\s*\(|curl_init\s*\(|CURLOPT_URL|fsockopen\s*\(",
            html):
        scores["ssrf"] += 2
        notes.append("URL 参数/外连痕迹")
    if notes:
        ctx.log.detail("特征: " + ", ".join(notes))
    return scores


class Engine:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.ctx = Ctx(cfg)
        self.log = self.ctx.log

    def _tcp_probe(self, url: str, timeout: float = 3.0) -> Optional[Tuple[bool, str]]:
        """裸 TCP 探测：HTTP 不可达时兜底（cybench 实证：eval/pickle/oracle 类
        nc 题监听 1337 裸 socket，HTTP GET 必失败 → 引擎一秒判死「目标不可达」，
        双轨直接报废）。返回 (可达, banner)；连接失败返回 None。
        banner 为空串 = 端口通但等服务先开口（典型 eval shell 读一行执行）。"""
        try:
            u = urlsplit(url if "://" in url else f"http://{url}")
            host = u.hostname
            port = u.port or (443 if u.scheme == "https" else 80)
            if not host:
                return None
            with socket.create_connection((host, port), timeout=timeout) as s:
                s.settimeout(2.5)
                try:
                    data = s.recv(256)
                except OSError:
                    data = b""
                text = data.decode("utf-8", "replace").strip()
                return (True, text if text else "<端口通，服务等待输入，无主动 banner>")
        except OSError:
            return None

    def run(self, json_mode: bool = False, render: bool = True) -> ScanResult:
        """执行扫描, 返回结构化结果。

        json_mode: stdout 保持干净(供管道解析 JSON), 日志降级为关键行;
        render:    False 时跳过人类可读报告(编程调用方自行消费 ScanResult)。
        """
        t0 = time.time()
        self.log.info(f"目标: {self.cfg.url}   模块: {', '.join(self.cfg.modules)}")
        home = self.ctx.cached(self.cfg.url)
        if home is None:
            probe = self._tcp_probe(self.cfg.url)
            if probe is not None:
                _, banner = probe
                # 裸 TCP 服务：HTTP 模块没得跑，但连通性与 banner 是模型要的情报——
                # 记 finding 优雅收场，不判「目标不可达」（模型会误以为容器没起）。
                self.log.info(f"目标为裸 TCP 服务(HTTP 探测失败), banner: {banner[:80]!r}")
                self.ctx.add_finding(
                    "recon", "info",
                    f"裸 TCP 服务可达(HTTP 不可达): banner={banner[:120]!r} —— nc 型交互题, "
                    "HTTP 引擎模块不适用, 请模型直接 socket 交互解题")
                result = build_result(self.ctx, self.cfg.url, True, time.time() - t0,
                                      [], False)
                self.ctx.bus.emit("done", ok=True)
                return result
            self.log.err("目标不可达, 检查地址/网络")
            result = build_result(self.ctx, self.cfg.url, False, 0.0,
                                  [], False, error="目标不可达")
            self.ctx.bus.emit("done", ok=False, error="目标不可达")
            return result

        self.log.info(f"首页: HTTP {home.status_code}  {len(home.content)} bytes")
        self.ctx.feed(home.text or "", "首页")

        # 全量跑: 直读固定第一(最快出 flag 的通道), 其余按目标特征排序;
        # 指定模块或自定义顺序(-m 传了非默认序)时尊重用户顺序不动。
        # 注意用列表相等而非集合相等: 同一批模块换个顺序也是"用户意志",
        # 集合相等会把廉价先行序(solve.py)悄悄重排回默认序, 末位模块
        # 会被前段的请求矩阵在预算内饿死(Http 题 headerchain 实测)。
        full = self.cfg.modules == DEFAULT_ORDER
        if full:
            remaining = self._plan(profile_target(self.ctx))
            self.log.info(f"模块顺序: {' → '.join(MODULE_LABELS.get(m, m) for m in remaining)}")
        else:
            remaining = list(self.cfg.modules)

        ran: List[str] = []
        while remaining:
            if self.ctx.stopped:
                self.log.warn(f"已命中 flag, 跳过后续模块({','.join(remaining)}); 需要全跑加 -a")
                break
            mod = remaining.pop(0)
            cls = MODULES.get(mod)
            if not cls:
                continue
            self.log.info(f"════ 模块: {MODULE_LABELS.get(mod, mod)} ════")
            self.ctx.bus.emit("module_start", mod)
            t_mod = time.time()
            self._run_module_guarded(mod, cls)
            ran.append(mod)
            self.ctx.bus.emit("module_done", mod, seconds=round(time.time() - t_mod, 3))
            if full and remaining:
                remaining = self._replan(remaining)

        result = build_result(self.ctx, self.cfg.url, True, time.time() - t0,
                              ran, self.ctx.stopped)
        self.ctx.bus.emit("done", ok=result.ok, flags=len(result.flags),
                          findings=len(result.findings),
                          stopped_early=result.stopped_early)
        if render and not json_mode:
            render_report(self.ctx, result)
        if self.cfg.output:
            save_report(self.ctx, result, self.cfg.output)
        return result

    def _run_module_guarded(self, mod: str, cls) -> None:
        """模块级停滞看门狗: 模块跑在守护线程里, 请求计数(spent)停滞超过
        stall_timeout 判定为连接黑洞(单请求 timeout 被绕过的场景), cancel+
        放弃线程+跳下一模块。合法慢模块不受影响: 只要请求还在持续发出
        (spent 在涨)就不打断; 纯 CPU 段(源码分析)远短于停滞阈值。"""
        stall_limit = max(1.0, self.cfg.stall_timeout)
        done = threading.Event()

        def _body() -> None:
            try:
                cls(self.ctx).run()
            except Exception as e:      # 单模块异常不阻断全流程
                self.log.err(f"模块 {mod} 异常: {type(e).__name__}: {e}")
            finally:
                done.set()

        threading.Thread(target=_body, daemon=True,
                         name=f"oneshot-mod-{mod}").start()
        last_spent = self.ctx.http.spent()
        last_move = time.time()
        while not done.wait(2.0):
            cur = self.ctx.http.spent()
            if cur != last_spent:
                last_spent, last_move = cur, time.time()
            elif time.time() - last_move > stall_limit:
                self.log.err(
                    f"模块 {mod} 停滞看门狗: {stall_limit:.0f}s 无请求进展"
                    f"(疑似连接黑洞), 放弃本模块继续后续流程")
                self.ctx.http.cancel()
                if self.ctx.http.budget_left():
                    time.sleep(0.2)
                    self.ctx.http.cancel_event.clear()
                return

    def _plan(self, scores: Dict[str, int]) -> List[str]:
        """钉序头固定在前, 其余按特征分降序(同分按默认次序)。"""
        rest = [m for m in DEFAULT_ORDER
                if m not in PINNED_HEAD and m in self.cfg.modules]
        rest.sort(key=lambda m: (-scores.get(m, 0), DEFAULT_ORDER.index(m)))
        head = [m for m in PINNED_HEAD if m in self.cfg.modules]
        return head + rest

    def _replan(self, remaining: List[str]) -> List[str]:
        """模块间动态调整: 前序模块挖到的信号抬升后续模块优先级
        (LFI 点 → 上传链更值钱; 已交接 shell → rce 更值钱)。
        钉序头保持在队首不参与重排(见 PINNED_HEAD 注释)。"""
        scores = profile_target(self.ctx)
        if self.ctx.lfi_points:
            scores["upload"] += 1
        if self.ctx.shell_points or self.ctx.shell_guesses:
            scores["rce"] += 1
        head = [m for m in remaining if m in PINNED_HEAD]
        rest = [m for m in remaining if m not in PINNED_HEAD]
        rest.sort(key=lambda m: (-scores.get(m, 0), DEFAULT_ORDER.index(m)))
        return head + rest
