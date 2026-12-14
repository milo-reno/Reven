"""赛跑编排：每题 N 个 solver 并发，先出合法 flag 者胜；失败题带已证伪清单续派。"""
from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path

from .config import Config, Provider
from .events import EventBus
from .flags import extract_candidates, looks_like_flag
from .mode import ModeAssets
from .platforms.base import Challenge, PlatformAdapter, safe_workdir
from .solver import SolverResult, run_solver
from .state import State

log = logging.getLogger("ctfa")


class Orchestrator:
    def __init__(self, cfg: Config, assets: ModeAssets, platform: PlatformAdapter, state: State,
                 bus: EventBus | None = None):
        self.cfg = cfg
        self.assets = assets
        self.platform = platform
        self.state = state
        self.bus = bus or EventBus()
        self._chal_semaphore = asyncio.Semaphore(cfg.limits.challenges_parallel)
        self._flagcheck_lock = asyncio.Lock()  # flagcheck_runner 子进程别并发炸

    # ---------- 单题赛跑 ----------
    async def solve_challenge(self, chal: Challenge, prior_falsified: list[dict] | None = None) -> SolverResult | None:
        """一轮 lineup 赛跑；返回胜出结果或 None（全败）。"""
        workspace = self.cfg.workspace_root
        brief = self.platform.challenge_brief(chal)
        pending: dict[asyncio.Task, str] = {}
        race_models: list[str] = []
        results: list[SolverResult] = []

        for entry in self.cfg.lineup:
            provider = self._resolve_provider(entry)
            if provider is None:
                log.warning("provider %s 缺 key 或不存在，跳过", entry.get("provider"))
                continue
            model_label = entry.get("model", "sonnet")
            qid = str(chal.qid)
            model_name = provider.model or model_label
            race_models.append(model_name)

            def _log_cb(mtype: str, text: str, _m=model_name, _q=qid):
                self.bus.emit("solver_msg", qid=_q, model=_m, mtype=mtype, text=text[-2000:])

            t = asyncio.create_task(
                run_solver(self.cfg, self.assets, provider, chal.qid, brief, workspace,
                           model_label=model_label,
                           prior_falsified=prior_falsified,
                           log_cb=_log_cb)
            )
            pending[t] = provider.name

        if not pending:
            return None

        log.info("[%s] 赛跑开始：%d 个 solver", chal.qid, len(pending))
        self.bus.emit("race_start", qid=str(chal.qid), models=",".join(race_models), n=len(pending))
        try:
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                for t in done:
                    res: SolverResult = t.result()
                    results.append(res)
                    self.state.record_attempt(chal.qid, res.model, res.status, res.flag, res.cost_usd, res.summary)
                    log.info("[%s/%s] %s flag=%s cost=$%.4f turns=%d",
                             chal.qid, res.model, res.status, (res.flag or "-")[:48], res.cost_usd, res.num_turns)
                    self.bus.emit("solver_done", qid=str(chal.qid), model=res.model, status=res.status,
                                  flag=res.flag, cost_usd=res.cost_usd, turns=res.num_turns)
                    if res.status == "solved" and await self._flag_ok(chal, res):
                        # 赛跑命中：取消其余
                        for p in pending:
                            p.cancel()
                        if pending:
                            await asyncio.wait(pending, return_when=asyncio.ALL_COMPLETED)
                        log.info("[%s] ★ %s 拿旗（其余 solver 已停）", chal.qid, res.model)
                        self.bus.emit("solved", qid=str(chal.qid), model=res.model, flag=res.flag,
                                      cost_usd=res.cost_usd)
                        return res
        except Exception:
            for p in pending:
                p.cancel()
            raise

        # 本轮全败：聚合已证伪清单
        return self._aggregate(results)

    def _aggregate(self, results: list[SolverResult]) -> SolverResult | None:
        if not results:
            return None
        falsified = [f for r in results for f in r.falsified_new]
        best = max(results, key=lambda r: (r.status == "exhausted", -r.cost_usd))
        merged = SolverResult(
            provider="*", model=",".join(r.model for r in results),
            status="exhausted" if any(r.status == "exhausted" for r in results) else "blocked",
            flag=None, summary="; ".join(filter(None, (r.summary for r in results)))[:600],
            falsified_new=falsified, evidence_paths=[p for r in results for p in r.evidence_paths],
            handoff=next((r.handoff for r in results if r.handoff), None),
            cost_usd=sum(r.cost_usd for r in results),
            num_turns=sum(r.num_turns for r in results),
        )
        _ = best
        return merged

    def _resolve_provider(self, entry: dict) -> Provider | None:
        name = entry.get("provider", "")
        p = self.cfg.providers.get(name)
        if p is None:
            return None
        # 校验 key：非默认端点必须有 key_env 可读
        if p.key_env and p.base_url:
            import os
            if not os.environ.get(p.key_env):
                return None
        return p

    async def _flag_ok(self, chal: Challenge, res: SolverResult) -> bool:
        """编排层终检：形似 + flagcheck_runner 五检（solver 自己也检过，双保险防幻觉）。"""
        if not looks_like_flag(res.flag):
            log.warning("[%s] flag 不成形似特征，拒绝提交：%r", chal.qid, (res.flag or "")[:40])
            return False
        evidence = next((p for p in res.evidence_paths if Path(p).exists()), None)
        async with self._flagcheck_lock:
            ok, detail = await asyncio.to_thread(self.assets.flagcheck, res.flag, evidence)
        if not ok:
            log.warning("[%s] flagcheck 未过（%s）；按原始输出重新提取候选", chal.qid, detail[:120])
            # 从证据文件再捞一次候选
            if evidence:
                cands = extract_candidates(Path(evidence).read_text(encoding="utf-8", errors="replace")[:200000])
                if cands:
                    res.flag = cands[0]
                    res.flag_verified = False
                    return True
            return False
        res.flag_verified = True
        return True

    # ---------- 提交 ----------
    async def submit(self, chal: Challenge, res: SolverResult) -> bool:
        try:
            accepted, detail = await self.platform.submit_flag(chal, res.flag)
        except Exception as e:
            accepted, detail = False, f"submit error: {e}"
        log.info("[%s] 提交 %s：%s", chal.qid, "✓" if accepted else "✗", detail[:160])
        self.bus.emit("submitted", qid=str(chal.qid), accepted=accepted, flag=res.flag, detail=detail[:300])
        if accepted:
            self.state.mark(chal.qid, "submitted")
        else:
            self.state.mark(chal.qid, "submitted_failed")
        return accepted

    # ---------- 单题完整流程（赛跑 + 多轮续派 + 提交） ----------
    async def handle_challenge(self, chal: Challenge) -> bool:
        async with self._chal_semaphore:
            qid = str(chal.qid)
            if self.state.is_done(qid):
                log.info("[%s] 已完成，跳过", qid)
                return True
            log.info("=== 开始 %s (%s) ===", qid, chal.title or chal.category)
            self.bus.emit("challenge_start", qid=qid, title=chal.title, category=chal.category,
                          container=chal.container, points=chal.points)
            falsified: list[dict] = []
            solved = False
            for round_no in range(1, self.cfg.limits.round_max + 1):
                res = await self.solve_challenge(chal, prior_falsified=falsified or None)
                if res and res.status == "solved":
                    if await self.submit(chal, res):
                        solved = True
                        break
                    # 平台拒收：进下一轮（flag 可能是形似但错的）
                    falsified = [{"claim": f"flag={res.flag} 平台拒收", "method": "submit 判定"}]
                    continue
                if res is None:
                    break
                falsified = res.falsified_new or falsified
                log.info("[%s] 第 %d 轮未出旗，进入下一轮（已证伪 %d 条）", qid, round_no, len(falsified))
            self.state.mark(qid, "submitted" if solved else "failed")
            self.bus.emit("challenge_done", qid=qid, status="submitted" if solved else "failed")
            return solved

    # ---------- 全场 ----------
    async def run_all(self, only: list[str] | None = None) -> dict:
        try:
            chals = await self.platform.list_challenges()
        except Exception as e:
            hint = str(e)
            if "Chrome 不在线" in hint or "9222" in hint or "9335" in hint or "fetch" in hint.lower():
                hint += " —— 受控浏览器不在线或被占用：点「自检」看详情；登录平台后重试。"
            if "没抓到题号" in hint or "列表页" in hint:
                hint += " —— 平台可能未登录，或适配器不识别：先在受控浏览器里登录该平台；必要时 `ctf probe <url>` 写自定义适配器。"
            log.error("拉题失败: %s", hint)
            self.bus.emit("error", scope="pull", message=hint[:500])
            return {"total": 0, "solved": 0, "errors": 1}
        if not chals:
            self.bus.emit("error", scope="pull",
                          message="race 成功但 0 题：多半是平台未登录（题库列表为空），先在受控浏览器登录目标平台再跑一次。")
        if only:
            chals = [c for c in chals if str(c.qid) in only]
        log.info("拉到 %d 题（附件 %d / 靶机 %d）", len(chals),
                 sum(1 for c in chals if c.attachments or not c.container),
                 sum(1 for c in chals if c.container))
        self.bus.emit("challenges_loaded", total=len(chals),
                      titles={str(c.qid): c.title for c in chals})
        t0 = time.time()
        outcomes = await asyncio.gather(*[self.handle_challenge(c) for c in chals], return_exceptions=True)
        ok = sum(1 for o in outcomes if o is True)
        err = sum(1 for o in outcomes if isinstance(o, Exception))
        for c, o in zip(chals, outcomes):
            if isinstance(o, Exception):
                log.error("[%s] 编排异常: %r", c.qid, o)
        log.info("收工：%d/%d 解出，%d 题异常，耗时 %.1f 分钟",
                 ok, len(chals), err, (time.time() - t0) / 60)
        self.bus.emit("all_done", solved=ok, total=len(chals), errors=err)
        return {"total": len(chals), "solved": ok, "errors": err}
