"""reven 命令行入口。

  reven run  --url <平台> [--adapter nssctf|ctfd|gzctf|generic] [--only id1,id2]  打一场比赛
  reven solve --dir <题目目录> [--desc "题面"]                                    本地单题/多题
  reven status                                                                   查看状态与成本
"""
import argparse
import asyncio
import logging
import sys
from pathlib import Path

from .config import Config, load_dotenv
from .mode import ModeAssets
from .orchestrator import Orchestrator
from .platforms.dsplatform import DsPlatform
from .platforms.local import LocalPlatform
from .state import State

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _setup(verbose: bool) -> Config:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%H:%M:%S",
    )
    load_dotenv(PROJECT_ROOT)
    cfg = Config.load(PROJECT_ROOT / "config.yaml")
    if not cfg.mode_root.exists():
        sys.exit(f"[reven] mode_root 不存在: {cfg.mode_root}")
    return cfg


def cmd_run(args: argparse.Namespace) -> int:
    cfg = _setup(args.verbose)
    assets = ModeAssets(cfg)
    workspace = cfg.workspace_root
    workspace.mkdir(parents=True, exist_ok=True)
    platform = DsPlatform(cfg, assets, args.url, workspace, adapter=args.adapter)
    state = State(workspace)
    orch = Orchestrator(cfg, assets, platform, state)
    only = [x.strip() for x in args.only.split(",") if x.strip()] if args.only else None
    result = asyncio.run(orch.run_all(only))
    print(state.summary())
    return 0 if result["errors"] == 0 else 1


def cmd_solve(args: argparse.Namespace) -> int:
    cfg = _setup(args.verbose)
    assets = ModeAssets(cfg)
    workspace = cfg.workspace_root
    workspace.mkdir(parents=True, exist_ok=True)
    platform = LocalPlatform(cfg, assets, Path(args.dir).resolve(), workspace, description=args.desc)
    state = State(workspace)
    orch = Orchestrator(cfg, assets, platform, state)
    result = asyncio.run(orch.run_all())
    print(state.summary())
    return 0 if result["errors"] == 0 else 1


def cmd_status(args: argparse.Namespace) -> int:
    cfg = _setup(args.verbose)
    state = State(cfg.workspace_root)
    print(state.summary())
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    cfg = _setup(args.verbose)
    from .web import serve
    print(f"[reven] 控制台: http://{args.host}:{args.port}")
    serve(args.host, args.port)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="reven", description="CTF 一把梭编排层（Claude Code 为底座）")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-v", "--verbose", action="store_true", help="DEBUG 日志")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", parents=[common], help="打平台比赛（ctf.mjs 适配器）")
    p_run.add_argument("--url", required=True, help="平台 URL")
    p_run.add_argument("--adapter", choices=["nssctf", "ctfd", "gzctf", "generic"], help="指定适配器（默认自动）")
    p_run.add_argument("--only", help="只打指定题号，逗号分隔")
    p_run.set_defaults(func=cmd_run)

    p_solve = sub.add_parser("solve", parents=[common], help="本地题目目录")
    p_solve.add_argument("--dir", required=True, help="题目目录（多题=每题一个子目录）")
    p_solve.add_argument("--desc", help="补充题面文字")
    p_solve.set_defaults(func=cmd_solve)

    p_status = sub.add_parser("status", parents=[common], help="查看状态与成本")
    p_status.set_defaults(func=cmd_status)

    p_serve = sub.add_parser("serve", parents=[common], help="启动 Web 控制台")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8600)
    p_serve.set_defaults(func=cmd_serve)

    args = ap.parse_args()
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\n[reven] 中断（状态已落盘，重跑会跳过已解题）")
        return 130


if __name__ == "__main__":
    sys.exit(main())
