"""reven Web 控制台：FastAPI + WebSocket 实时推送。与 orchestrator 共享同一 asyncio 循环。

  python -m reven.cli serve --port 8600  →  http://127.0.0.1:8600
"""
from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse

from .browser import BrowserManager
from .config import Config, load_dotenv
from .events import EventBus, to_json
from .mode import ModeAssets
from .orchestrator import Orchestrator
from .platforms.dsplatform import DsPlatform
from .platforms.local import LocalPlatform
from .state import State

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STATIC = PROJECT_ROOT / "static"


def create_app() -> FastAPI:
    load_dotenv(PROJECT_ROOT)
    cfg = Config.load(PROJECT_ROOT / "config.yaml")
    assets = ModeAssets(cfg)
    cfg.workspace_root.mkdir(parents=True, exist_ok=True)
    state = State(cfg.workspace_root)
    bus = EventBus()
    browser = BrowserManager(cfg)
    orch = Orchestrator(cfg, assets, None, state, bus=bus)  # platform 在 run 时注入

    app = FastAPI(title="reven console")
    run_task: asyncio.Task | None = None

    def set_platform(url: str | None, local_dir: str | None, adapter: str | None = None):
        if local_dir:
            orch.platform = LocalPlatform(cfg, assets, Path(local_dir).resolve(), cfg.workspace_root)
        elif url:
            orch.platform = DsPlatform(cfg, assets, url, cfg.workspace_root, adapter=adapter, browser=browser)
        else:
            raise ValueError("need --url or --dir")

    # ---------- 静态页 ----------
    @app.get("/")
    async def index():
        return FileResponse(STATIC / "index.html")

    # ---------- API ----------
    @app.get("/api/overview")
    async def overview():
        return JSONResponse({
            "lineup": cfg.lineup,
            "limits": vars(cfg.limits),
            "workspace": str(cfg.workspace_root),
            "cdp_port": cfg.cdp_port,
            "running": bool(run_task and not run_task.done()),
            "state": state.data,
        })

    @app.get("/api/history")
    async def history():
        return JSONResponse(bus.replay())

    @app.post("/api/run")
    async def api_run(url: str | None = None, dir: str | None = None, adapter: str | None = None,
                      only: str | None = None):
        nonlocal run_task
        if run_task and not run_task.done():
            return JSONResponse({"ok": False, "error": "已有任务在跑"}, status_code=409)
        try:
            set_platform(url, dir, adapter)
        except Exception as e:
            return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
        # 平台模式需要受控浏览器（CDP）：自动拉起
        if url:
            try:
                b = await asyncio.to_thread(browser.ensure)
                bus.emit("browser_ready", **b)
            except Exception as e:
                bus.emit("error", scope="browser", message=f"{e}（可设 CTF_BROWSER_PATH 指向浏览器 exe）")
                return JSONResponse({"ok": False, "error": str(e)}, status_code=500)
        only_list = [x.strip() for x in only.split(",") if x.strip()] if only else None
        bus.emit("run_started", target=url or dir)
        run_task = asyncio.create_task(orch.run_all(only_list))
        return {"ok": True}

    @app.get("/api/doctor")
    async def api_doctor():
        return JSONResponse({"checks": await asyncio.to_thread(browser.doctor),
                             "hint": browser.login_hint()})

    @app.post("/api/open_browser")
    async def api_open_browser(url: str | None = None):
        """打开受控浏览器（可带平台 URL），供用户登录平台。"""
        try:
            r = await asyncio.to_thread(browser.open_url, url)
            bus.emit("browser_ready", **r, browser="user opened")
            return {"ok": True, **r, "hint": browser.login_hint()}
        except Exception as e:
            bus.emit("error", scope="browser", message=f"{e}（可设 CTF_BROWSER_PATH 指向浏览器 exe）")
            return JSONResponse({"ok": False, "error": str(e)}, status_code=500)

    @app.post("/api/check_login")
    async def api_check_login(url: str | None = None):
        """导航到平台 + 通用登录判定（页面是否被重定向到登录页）+ 截图。"""
        try:
            if not url:
                return JSONResponse({"ok_request": False, "error": "先在平台 URL 输入框填目标平台"}, status_code=400)
            r = await asyncio.to_thread(browser.login_probe, url)
            shot = ""
            try:
                b64 = await asyncio.to_thread(browser.shot_b64)
                shot = "data:image/png;base64," + b64
            except Exception:
                pass
            return JSONResponse({**r, "img": shot, "ok_request": True})
        except Exception as e:
            return JSONResponse({"ok_request": False, "error": str(e)}, status_code=500)

    @app.get("/api/browser_shot")
    async def api_browser_shot():
        """受控浏览器当前画面截图（data URL）。"""
        try:
            b64 = await asyncio.to_thread(browser.shot_b64)
            return JSONResponse({"ok": True, "img": "data:image/png;base64," + b64})
        except Exception as e:
            return JSONResponse({"ok": False, "error": str(e)}, status_code=500)

    @app.post("/api/stop")
    async def api_stop():
        nonlocal run_task
        if run_task and not run_task.done():
            run_task.cancel()
            return {"ok": True, "detail": "已请求取消（状态已落盘）"}
        return {"ok": False, "detail": "没有在跑的任务"}

    # ---------- WebSocket ----------
    @app.websocket("/ws")
    async def ws(sock: WebSocket):
        await sock.accept()
        q = await bus.subscribe()
        try:
            for evt in bus.replay():
                await sock.send_text(to_json(evt))
            while True:
                evt = await q.get()
                await sock.send_text(to_json(evt))
        except WebSocketDisconnect:
            pass
        finally:
            bus.unsubscribe(q)

    # 绑定事件循环（emit 线程安全投递用）
    @app.on_event("startup")
    async def _bind():
        bus.bind_loop(asyncio.get_running_loop())

    return app


def serve(host: str, port: int) -> None:
    import uvicorn
    app = create_app()
    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    serve("127.0.0.1", 8600)
