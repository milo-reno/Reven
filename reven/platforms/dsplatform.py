"""真实平台：包装宿主 ctf.mjs（nssctf/ctfd/gzctf/generic 四适配器 + probe）。"""
from __future__ import annotations

import json
from pathlib import Path

from ..config import Config
from ..mode import ModeAssets
from .base import Challenge, PlatformAdapter, safe_workdir


class DsPlatform(PlatformAdapter):
    """通过 node ctf.mjs 对接任意内置/自定义适配器平台。"""

    def __init__(self, cfg: Config, assets: ModeAssets, url: str, workspace: Path,
                 adapter: str | None = None, browser=None):
        self.cfg = cfg
        self.assets = assets
        self.url = url
        self.workspace = workspace
        self.adapter = adapter  # None = 让 ctf.mjs 自动选
        self.browser = browser  # BrowserManager，用于登录预检
        self._submit_lock = None

    async def _race(self) -> dict:
        # 登录预检：未登录时 race 会逐题磨登录页（实测半小时级白等），先拦下
        if self.browser is not None:
            probe = await asyncio.to_thread(self.browser.login_probe, self.url)
            if probe.get("on_login_page"):
                raise RuntimeError(
                    f"平台未登录：{probe.get('url', '')[:80]} 被重定向到登录页。"
                    "点「🌐 浏览器」在受控窗口登录平台后重试。"
                )
        args = ["race", "--url", self.url, "--brief", str(self.workspace / "exp")]
        if self.adapter:
            args += ["--adapter", self.adapter]
        return await self.assets.ctf_mjs(args, timeout=3600)

    async def list_challenges(self) -> list[Challenge]:
        data = await self._race()
        out: list[Challenge] = []
        for bucket, is_container in (("attachment", False), ("container", True)):
            for item in data.get(bucket) or []:
                if not isinstance(item, dict):
                    item = {"id": str(item)}
                qid = str(item.get("id") or item.get("qid") or item.get("name") or "")
                if not qid:
                    continue
                desc = str(item.get("desc") or item.get("description") or item.get("content") or "")
                attachments = [
                    p for p in (item.get("files") or item.get("attachments") or [])
                    if p and Path(str(p)).exists()
                ]
                # ctf.mjs 可能已把附件下到 exp 目录：兜底扫安全工作目录
                wd = safe_workdir(self.workspace, qid)
                if not attachments and wd.exists():
                    attachments = [str(p) for p in wd.rglob("*") if p.is_file() and p.name not in ("RESULT.json", "STATUS.md")]
                out.append(Challenge(
                    qid=qid,
                    title=str(item.get("title") or item.get("name") or qid),
                    category=str(item.get("cat") or item.get("category") or item.get("type") or ""),
                    points=int(item.get("score") or item.get("points") or 0),
                    description=desc,
                    attachments=attachments,
                    container=is_container,
                    url=self.url,
                    raw=item,
                ))
        # 后置登录检测：未登录时 race 逐题磨登录页，title 会带"登录"特征
        if out:
            login_like = sum(1 for c in out if "登录" in (c.title or "") or "login" in (c.title or "").lower())
            if login_like >= max(3, len(out) // 2):
                raise RuntimeError(
                    f"race 返回的 {login_like}/{len(out)} 道题 title 都是登录页特征——平台未登录。"
                    "点「🌐 浏览器」在受控窗口登录平台后重试。"
                )
        return out

    async def submit_flag(self, chal: Challenge, flag: str) -> tuple[bool, str]:
        import asyncio

        if self._submit_lock is None:
            self._submit_lock = asyncio.Lock()
        async with self._submit_lock:  # 串行提交，尊重平台限速
            await asyncio.sleep(self.cfg.limits.submit_cooldown_s)
            # adapter 由 ctf.mjs 从会话/URL 记忆，提交不带 adapter 参数
            code, out, err = await self.assets.run_node(self.cfg.ctf_mjs, ["submit", str(chal.qid), flag], timeout=300)
            detail = (out + err).strip()[-400:]
            accepted = code == 0 and _looks_accepted(out)
            return accepted, detail

    def challenge_brief(self, chal: Challenge) -> str:
        return chal.brief(self.workspace)


def _looks_accepted(stdout: str) -> bool:
    """ctf.mjs submit 返回 JSON 带 solved 布尔；宽松解析。"""
    try:
        from ..mode import extract_json
        obj = extract_json(stdout)
    except Exception:
        return False
    return bool(obj.get("solved"))
