# -*- coding: utf-8 -*-
"""报告层: 结构化结果(ScanResult) + 文本/JSON 双格式输出。

新增(AI 接入面):
  - ScanResult dataclass: 一次扫描的全部产出, to_dict()/to_json() 可直接
    序列化, 供外部程序消费(--json 或 api.scan 返回值)
  - render_report: 原版 Engine.report 的人类可读渲染, 从引擎剥出
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from .ctx import Ctx

VERSION = "1.0.1"


@dataclass
class ScanResult:
    """一次扫描的完整产出(结构化, 机器可读)。"""
    target: str
    ok: bool                                  # 目标是否可达
    duration: float = 0.0                     # 耗时秒
    flags: List[Tuple[str, str]] = field(default_factory=list)      # (flag, 来源)
    findings: List[Dict[str, str]] = field(default_factory=list)    # ctx.findings 快照
    modules_run: List[str] = field(default_factory=list)            # 实际执行的模块
    stopped_early: bool = False               # 命中 flag 截停
    error: str = ""                           # 目标不可达/致命错误描述
    verdicts: List[Dict] = field(default_factory=list)   # v2: probe 早期判定(attack 填充)
    cookie: str = ""                          # v2: 会话快照(cfg.cookie + jar 合并)
    state: Dict = field(default_factory=dict)  # v2: 已建立状态(手搓交接包)

    def to_dict(self) -> Dict:
        return {
            "version": VERSION,
            "target": self.target,
            "ok": self.ok,
            "duration": round(self.duration, 3),
            "flags": [{"flag": f, "where": w} for f, w in self.flags],
            "findings": self.findings,
            "modules_run": self.modules_run,
            "stopped_early": self.stopped_early,
            "error": self.error,
            "verdicts": self.verdicts,
            "cookie": self.cookie,
            "state": self.state,
            "dead_causes": [f"{v.get('module')}@{v.get('point')}: {v.get('note')}"
                            for v in self.verdicts
                            if v.get("alive") is False and v.get("note")],
        }

    def dump(self, dir_path: str, sources: Dict[str, str] = None) -> str:
        """v2 接管包落盘: <dir>/report.json + <dir>/state.json + <dir>/sources/。

        手搓(agent 写 PoC)从这份包冷启动: cookie 带会话, state 带已建立的
        oracle/上传/路径状态, sources 带泄露源码全文。
        """
        import io
        import json as _json
        import os
        import re as _re
        os.makedirs(dir_path, exist_ok=True)
        with io.open(os.path.join(dir_path, "report.json"), "w",
                     encoding="utf-8") as fp:
            fp.write(self.to_json())
        with io.open(os.path.join(dir_path, "state.json"), "w",
                     encoding="utf-8") as fp:
            _json.dump({"cookie": self.cookie, "state": self.state,
                        "verdicts": self.verdicts}, fp,
                       ensure_ascii=False, indent=2)
        if sources:
            src_dir = os.path.join(dir_path, "sources")
            os.makedirs(src_dir, exist_ok=True)
            for name, text in sources.items():
                safe = _re.sub(r"[^\w.\-/]", "_", name).lstrip("/") or "src"
                path = os.path.join(src_dir, safe)
                parent = os.path.dirname(path)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with io.open(path, "w", encoding="utf-8") as fp:
                    fp.write(text)
        return dir_path

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)


def build_result(ctx: Ctx, target: str, ok: bool, duration: float,
                 modules_run: List[str], stopped_early: bool, error: str = "") -> ScanResult:
    """从 Ctx 快照出 ScanResult(深拷 findings, 免后续变异影响报告)。

    v2: 同时快照会话 cookie(cfg.cookie 与当前 jar 合并)与已建立状态
    (lfi/shell 交接点、源码清单、盲注 oracle 缓存键、前置参数)——
    手搓接力只靠这份快照, 不再依赖活着的 Ctx。"""
    import copy
    cookie = dict(ctx.cfg.cookie_dict)
    try:
        cookie.update(ctx.http.jar())
    except Exception:
        pass
    state = {
        "lfi_points": [list(x) for x in ctx.lfi_points],
        "shell_points": list(ctx.shell_points),
        "shell_guesses": list(ctx.shell_guesses),
        "sources": {k: len(v) for k, v in ctx.sources.items()},
        "blind_cache_keys": list(ctx.blind_cache)[:80],
        "cond_params": copy.deepcopy(ctx.cond_params),
    }
    return ScanResult(
        target=target, ok=ok, duration=duration,
        flags=list(ctx.flags), findings=copy.deepcopy(ctx.findings),
        modules_run=list(modules_run), stopped_early=stopped_early,
        error=error,
        cookie="; ".join(f"{k}={v}" for k, v in cookie.items()),
        state=state)


def render_report(ctx: Ctx, result: ScanResult) -> None:
    """人类可读报告(原版 Engine.report 逻辑, print 收敛到 Log)。"""
    ctx.log.raw("")
    ctx.log.info(f"════════ 扫描完成 ({result.duration:.1f}s) ════════")
    if ctx.findings:
        ctx.log.info(f"发现 {len(ctx.findings)} 条:")
        for f in ctx.findings:
            ctx.log.detail(f"[{f['module']}] {f['kind']}: {f['detail']}")
            if f["payload"]:
                ctx.log.detail(f"    payload: {f['payload']}")
    if ctx.flags:
        ctx.log.raw("")
        for flag, where in ctx.flags:
            ctx.log.ok(f"★ FLAG: {flag}")
            ctx.log.detail(f"  来源: {where}")
    else:
        ctx.log.warn("未捕获 flag —— 查看上面的注入/上传 payload, 手工跟进")


def save_report(ctx: Ctx, result: ScanResult, path: str) -> None:
    """落盘报告: .json 扩展名存 ScanResult JSON, 其余存原版文本格式。"""
    try:
        if path.lower().endswith(".json"):
            with open(path, "w", encoding="utf-8") as fp:
                fp.write(result.to_json())
        else:
            with open(path, "w", encoding="utf-8") as fp:
                fp.write(f"OneShot v{VERSION} 报告\ntarget: {result.target}\n"
                         f"cost: {result.duration:.1f}s\n\n== findings ==\n")
                for f in ctx.findings:
                    fp.write(f"[{f['module']}] {f['kind']}: {f['detail']}\n")
                    if f["payload"]:
                        fp.write(f"    payload: {f['payload']}\n")
                    if f["evidence"]:
                        fp.write(f"    evidence: {f['evidence']}\n")
                fp.write("\n== flags ==\n")
                for flag, where in ctx.flags:
                    fp.write(f"{flag}\t<- {where}\n")
        ctx.log.ok(f"报告已保存: {path}")
    except OSError as e:
        ctx.log.err(f"报告保存失败: {e}")
