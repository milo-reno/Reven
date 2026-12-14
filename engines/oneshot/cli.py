# -*- coding: utf-8 -*-
"""CLI 入口: argparse / 交互模式 / --json 机器可读输出。

用法:
  python -m oneshot                          # 交互模式
  python -m oneshot -u http://target         # 全量(命中 flag 即停)
  python -m oneshot -u http://t -m sqli,read # 特定模块
  python -m oneshot -u http://t --json       # stdout 输出 ScanResult JSON
  python -m oneshot -u http://t -a -v        # 全跑 + 详细输出
"""

from __future__ import annotations

import argparse
import re
import sys
from typing import List, Optional

from .config import Config
from .engine import Engine
from .report import VERSION

BANNER = r"""
   ____            _____ __          __
  / __ \____  ___ / ___// /_  ____  / /_
 / / / / __ \/ _ \\__ \/ __ \/ __ \/ __/
/ /_/ / / / /  __/__/ / / / / /_/ / /_
\____/_/ /_/\___/____/_/ /_/\____/\__/   v%s
""" % VERSION


def norm_url(url: str) -> str:
    url = url.strip()
    if not re.match(r"^https?://", url, re.I):
        url = "http://" + url
    return url.rstrip("/") or url


def parse_headers(items: list) -> dict:
    out = {}
    for it in items or []:
        if ":" in it:
            k, v = it.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def parse_flag_heads(items: list) -> list:
    out = []
    for it in items or []:
        for part in re.split(r"[,\s]+", (it or "").strip()):
            if part:
                out.append(part)
    return out


def build_cfg(args: argparse.Namespace, url: str, modules: list) -> Config:
    machine = getattr(args, "json", False) or getattr(args, "events", False)
    return Config(
        url=norm_url(url),
        modules=modules,
        cookie=args.cookie or "",
        headers=parse_headers(args.header),
        proxy=args.proxy or "",
        timeout=args.timeout,
        threads=args.threads,
        delay=args.delay,
        verbose=not args.quiet and not machine,
        run_all=args.all,
        blind=not args.no_blind,
        time_based=not args.no_time,
        flag_strict=args.flag_strict or "normal",
        flag_heads=parse_flag_heads(args.flag_head),
        output=args.output or "",
        req_budget=getattr(args, "budget", 0) or 0,
        backoff_429=getattr(args, "backoff_429", 45.0),
        # --json/--events: 日志走 stderr, stdout 只留机器可读输出(管道可直接解析)
        log_stream=sys.stderr if machine else None,
    )


def choose_modules(text: str) -> list:
    from .config import DEFAULT_MODULES
    from .modules import MODULES
    text = (text or "0").strip()
    if text in ("", "0", "all", "全量"):
        return list(DEFAULT_MODULES)
    out = []
    for part in re.split(r"[,\s]+", text):
        part = part.strip().lower()
        if part in ("1", "read", "源码", "lfi"):
            out.append("read")
        elif part in ("2", "upload", "上传"):
            out.append("upload")
        elif part in ("3", "sqli", "sql", "注入"):
            out.append("sqli")
        elif part in ("4", "rce", "shell", "木马"):
            out.append("rce")
        elif part in ("5", "logic", "业务", "逻辑", "buy", "pay"):
            out.append("logic")
        elif part in ("6", "deser", "反序列化", "unserialize", "ser", "phpser"):
            out.append("deser")
        elif part in ("7", "ssti", "模板", "template", "tpl"):
            out.append("ssti")
        elif part in ("8", "srcsolve", "求解", "条件"):
            out.append("srcsolve")
        elif part in ("9", "auth", "认证", "登录", "注册"):
            out.append("auth")
        elif part in ("10", "xxe", "实体"):
            out.append("xxe")
        elif part in ("11", "shellmine", "shell", "挖shell"):
            out.append("shellmine")
        elif part in ("12", "headerchain", "头链"):
            out.append("headerchain")
        elif part in ("13", "ssrf"):
            out.append("ssrf")
        elif part in MODULES:
            # 注册表直通: 新模块登记后 -m 立即可用, 不必回来补别名分支
            out.append(part)
    return out or list(DEFAULT_MODULES)


def interactive(args: argparse.Namespace) -> None:
    print(BANNER)
    print("交互模式: 输入靶机地址开始;  q 退出")
    while True:
        try:
            url = input("target> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not url:
            continue
        if url.lower() in ("q", "quit", "exit"):
            return
        try:
            mode = input(
                "mode [0]全量  [1]源码直读  [2]文件上传  [3]SQL注入  "
                "[4]木马RCE  [5]业务逻辑  [6]反序列化  [7]模板注入  "
                "[8]源码求解  [9]认证流  [10]XXE  [11]源码shell挖掘  [12]请求头链 (默认0)> "
            ).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        modules = choose_modules(mode or "0")
        cfg = build_cfg(args, url, modules)
        cfg.verbose = True       # 交互模式强制可读输出
        try:
            Engine(cfg).run()
        except KeyboardInterrupt:
            print()
            print("[!] 用户中断")
        print()


def main(argv: Optional[List[str]] = None) -> None:
    try:
        import signal
        # 忽略 SIGPIPE: 输出管道被关闭(如 | head)时写入报 EPIPE,
        # 由 Log 捕获后静默继续扫描, 不让整个进程被信号杀掉
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    except (ImportError, AttributeError, ValueError):
        pass
    ap = argparse.ArgumentParser(
        prog="oneshot",
        description="OneShot (认证流 / 源码直读 / 源码求解 / XXE / 反序列化 / 模板注入 / 文件上传 / SQL注入 / 木马RCE / 业务逻辑 / 源码shell挖掘 / 请求头链)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  python -m oneshot                          # 交互模式\n"
               "  python -m oneshot http://1.2.3.4:8080      # 全量(位置参数)\n"
               "  python -m oneshot -u http://x -m read,sqli # 特定模块\n"
               "  python -m oneshot -u http://x --json       # JSON 结果(接 AI/脚本)\n"
               "  python -m oneshot -u http://x --flag-head CTF2 --flag-strict strict\n",
    )
    ap.add_argument("url_pos", nargs="?", metavar="URL",
                    help="靶机地址(等价 -u, 位置参数)")
    ap.add_argument("-u", "--url", help="靶机地址")
    ap.add_argument("-m", "--modules", default="",
                    help="模块: auth,read,srcsolve,xxe,deser,ssti,upload,sqli,rce,logic,shellmine,headerchain (默认全量)")
    ap.add_argument("-c", "--cookie", help='Cookie, 如 "PHPSESSID=xxx"')
    ap.add_argument("-H", "--header", action="append", default=[],
                    help='自定义头, 如 "X-Forwarded-For: 127.0.0.1"')
    ap.add_argument("-x", "--proxy", help="代理, 如 http://127.0.0.1:8080")
    ap.add_argument("-t", "--timeout", type=float, default=10.0)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--delay", type=float, default=0.0, help="每请求间隔秒数")
    ap.add_argument("-a", "--all", action="store_true",
                    help="命中 flag 后继续跑完全部模块/载荷")
    ap.add_argument("--flag-strict", default="normal",
                    help="flag 识别严格度: loose/normal(默认)/strict, 0/1/2 同义")
    ap.add_argument("--flag-head", action="append", default=[],
                    help='额外信任的 flag 头, 可重复或逗号分隔, 如 "CTF2,nssctf"')
    ap.add_argument("--no-blind", action="store_true", help="关闭布尔盲注提取")
    ap.add_argument("--no-time", action="store_true", help="关闭时间盲注探测")
    ap.add_argument("--json", action="store_true",
                    help="stdout 输出 ScanResult JSON(机器可读); 日志降为关键行")
    ap.add_argument("--events", action="store_true",
                    help="stdout 逐行输出 NDJSON 事件流(模块/发现/flag/取消/预算),"
                         " 末行 type=result 带完整结果; 供 agent/管道实时消费")
    ap.add_argument("--budget", type=int, default=0, metavar="N",
                    help="全局请求预算(v2): 耗尽自动按取消优雅收尾; 0=不限制")
    ap.add_argument("--backoff-429", type=float, default=45.0, metavar="SEC",
                    help="收到 429 后的退避秒数(可被取消打断), 默认 45; 0=不退避")
    ap.add_argument("--recon", action="store_true",
                    help="v2: 零 payload 轻量侦查, stdout 输出 ReconReport JSON"
                         "(攻击面地图, 供 agent 路由; 秒级/≤几十请求)")
    ap.add_argument("--dump", metavar="DIR",
                    help="v2: 配合 --recon 把侦查产物落盘(recon.json + sources/)")
    ap.add_argument("--point", metavar="P",
                    help="v2: 定点打击(配 -m 单模块), 如 --point \"GET /id 参数 id\";"
                         " 按子串过滤模块的注入点/候选(sqli/ssti/xxe/deser/rce 支持)")
    ap.add_argument("--probe-only", action="store_true",
                    help="v2: 只跑模块 probe 早期判定不发深挖载荷;"
                         " 不带 -m 时对全部模块做兜底探针扫(probe_sweep)")
    ap.add_argument("--force-deep", action="store_true",
                    help="v2: 跳过 probe 直接深挖(probe 判死但怀疑盲注/堆叠类通道时用)")
    ap.add_argument("-o", "--output", help="报告输出路径(.json 存结构化, 其余文本)")
    ap.add_argument("-q", "--quiet", action="store_true", help="只输出关键结果")
    args = ap.parse_args(argv)

    url = args.url or args.url_pos
    if url:
        modules = choose_modules(args.modules or "0")
        cfg = build_cfg(args, url, modules)
        try:
            if args.recon:
                from .recon import recon
                report = recon(url=cfg.url, cookie=cfg.cookie,
                               headers=cfg.headers, proxy=cfg.proxy,
                               timeout=cfg.timeout, threads=cfg.threads,
                               flag_strict=cfg.flag_strict,
                               flag_heads=cfg.flag_heads,
                               req_budget=args.budget or 80,
                               dump=args.dump or "")
                print(report.to_json())
            elif args.point or args.probe_only:
                from .agent import attack, probe_sweep
                if args.point and len(modules) != 1:
                    ap.error("--point 需要正好一个 -m 模块(定点打击)")
                if args.probe_only and not args.point and len(modules) != 1:
                    import json as _json2
                    verdicts = probe_sweep(
                        url=cfg.url, modules=modules if len(modules) < 12 else None,
                        cookie=cfg.cookie, headers=cfg.headers, proxy=cfg.proxy,
                        timeout=cfg.timeout, req_budget=args.budget or 300,
                        flag_strict=cfg.flag_strict, flag_heads=cfg.flag_heads)
                    print(_json2.dumps({"kind": "probe_sweep", "verdicts": verdicts},
                                       ensure_ascii=False, indent=2))
                else:
                    result = attack(
                        url=cfg.url, module=modules[0], point=args.point,
                        cookie=cfg.cookie, headers=cfg.headers, proxy=cfg.proxy,
                        timeout=cfg.timeout, threads=cfg.threads, delay=cfg.delay,
                        blind=cfg.blind, time_based=cfg.time_based,
                        flag_strict=cfg.flag_strict, flag_heads=cfg.flag_heads,
                        req_budget=args.budget or 400,
                        probe_only=args.probe_only,
                        skip_probe=args.force_deep,
                        dump=args.dump or "")
                    print(result.to_json())
            elif args.events:
                eng = Engine(cfg)
                eng.ctx.bus.subscribe(
                    lambda ev: print(ev.to_json(), flush=True))
                result = eng.run(json_mode=True)
                # 末行 result 事件: 完整 ScanResult, 供流式消费方一次收全
                import json as _json
                import time as _time
                print(_json.dumps(
                    {"type": "result", "module": "",
                     "data": result.to_dict(), "ts": round(_time.time(), 3)},
                    ensure_ascii=False), flush=True)
            else:
                result = Engine(cfg).run(json_mode=args.json)
                if args.json:
                    print(result.to_json())
        except KeyboardInterrupt:
            print("\n[!] 用户中断")
            sys.exit(130)
    else:
        interactive(args)
