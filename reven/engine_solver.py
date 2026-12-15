"""引擎轨：把 OneShot（Web）/ oneshot_misc（附件题）作为零 LLM 成本的 solver 接入赛跑。

路由：
  - Web 题（题面含 http(s) URL）→ engines/oneshot（13 模块：auth/read/srcsolve/xxe/deser/
    ssti/upload/sqli/rce/logic/shellmine/headerchain/ssrf）
  - misc/crypto/forensics 附件题 → engines/oneshot_misc（zipfake/zipcrack/encchain/qrdecode/
    imgmeta/lsb/carve/pcap）

引擎输出统一经 reven.flags 质量门二次过滤，防引擎误报。
"""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

from .config import Config
from .flags import FlagPolicy
from .mode import ModeAssets
from .platforms.base import Challenge, safe_workdir
from .solver import SolverResult

URL_RX = re.compile(r"https?://[^\s\"'<>）)\]}]+")

_MISC_CATS = {"misc", "crypto", "forensics", "取证", "杂项", "密码"}


def engine_dir(cfg: Config) -> Path:
    return Path(__file__).resolve().parent.parent / "engines"


def route(chal: Challenge) -> str | None:
    """给题选引擎：web / misc / None（不路由）。"""
    cat = (chal.category or "").lower()
    desc = chal.description or ""
    if URL_RX.search(desc) and (not cat or "web" in cat or "pwn" not in cat and "reverse" not in cat):
        return "web"
    if chal.attachments and (not cat or cat in _MISC_CATS or any(k in cat for k in _MISC_CATS)):
        return "misc"
    return None


def _decode(b: bytes) -> str:
    return b.decode("utf-8", errors="replace")


_EVENT_LABEL = {
    "module_start": "▶ 模块开始",
    "module_done": "✓ 模块完成",
    "finding": "★ 发现",
    "flag": "⚑ FLAG 命中",
    "state": "◆ 状态交接",
    "cancel": "⏹ 取消",
    "budget": "⛔ 预算耗尽",
    "done": "■ 扫描结束",
}


def _fmt_event(evt: dict) -> str:
    """把引擎 NDJSON 事件格式化成人读一行（推给控制台事件流）。"""
    t = evt.get("type", "?")
    mod = evt.get("module", "")
    label = _EVENT_LABEL.get(t, t)
    data = evt.get("data") or {}
    bits: list[str] = []
    for k, v in data.items():
        s = str(v)
        if len(s) > 120:
            s = s[:120] + "…"
        bits.append(f"{k}={s}")
    head = f"[{label}{('·' + mod) if mod else ''}]"
    return head + (" " + " ".join(bits) if bits else "")


async def _run_stream(argv: list[str], cwd: Path, timeout: int,
                      log_cb=None, tag: str = "engine") -> tuple[int, str, dict | None]:
    """流式执行引擎：逐行读 stdout；NDJSON 事件转 log_cb，末行 type=result 收集为结果。"""
    proc = await asyncio.create_subprocess_exec(
        *argv, cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    raw: list[str] = []
    result: dict | None = None
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    try:
        while True:
            remain = deadline - loop.time()
            if remain <= 0:
                raise asyncio.TimeoutError
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=remain)
            if not line:
                break
            text = _decode(line).rstrip("\r\n")
            if not text.strip():
                continue
            raw.append(text)
            evt = None
            if text.lstrip().startswith("{"):
                try:
                    evt = json.loads(text)
                except json.JSONDecodeError:
                    evt = None
            if isinstance(evt, dict) and evt.get("type"):
                if evt["type"] == "result":
                    result = evt.get("data") or evt
                    if log_cb:
                        log_cb("tool", f"[{tag}] 扫描完成")
                elif log_cb:
                    log_cb("tool", f"[{tag}] {_fmt_event(evt)}")
            elif log_cb:
                log_cb("tool", f"[{tag}] {text[:400]}")
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return 124, "\n".join(raw), result
    await proc.wait()
    return proc.returncode or 0, "\n".join(raw), result


async def _run(argv: list[str], cwd: Path, timeout: int, log_cb=None, tag: str = "engine") -> tuple[int, str]:
    """一次性执行（无事件流协议的引擎用）。"""
    proc = await asyncio.create_subprocess_exec(
        *argv, cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    buf: list[str] = []
    try:
        while True:
            chunk = await asyncio.wait_for(proc.stdout.read(4096), timeout=timeout)
            if not chunk:
                break
            text = _decode(chunk)
            buf.append(text)
            for ln in text.splitlines():
                if ln.strip() and log_cb:
                    log_cb("tool", f"[{tag}] {ln.strip()[:400]}")
    except asyncio.TimeoutError:
        proc.kill()
        return 124, "".join(buf)
    await proc.wait()
    return proc.returncode or 0, "".join(buf)


def _find_json(out: str) -> dict:
    """从混合输出里取最大的完整 JSON 对象（引擎会先打日志再吐 JSON）。"""
    dec = json.JSONDecoder()
    best: dict = {}
    i = 0
    while i < len(out):
        if out[i] == "{":
            try:
                obj, end = dec.raw_decode(out, i)
                if isinstance(obj, dict) and len(str(obj)) > len(str(best)):
                    best = obj
                i = end
                continue
            except json.JSONDecodeError:
                pass
        i += 1
    return best


def _common_result(provider: str, status: str, flag, summary: str, raw_tail: str) -> SolverResult:
    # model 统一为 "engine"：与 race_start/solver_msg 的事件键一致（前端按 model 索引卡片），
    # provider 保留 engine:oneshot / engine:oneshot_misc 区分来源
    return SolverResult(provider=provider, model="engine", status=status,
                        flag=flag, flag_verified=False, summary=summary[:400],
                        cost_usd=0.0, num_turns=0, raw_tail=raw_tail[-2000:])


async def run_engine(cfg: Config, assets: ModeAssets, chal: Challenge,
                      workspace: Path, log_cb=None) -> SolverResult | None:
    """跑引擎轨。不路由/未启用时返回 None。"""
    kind = route(chal)
    if kind is None:
        return None
    edir = engine_dir(cfg)
    if not (edir / "oneshot").exists() and not (edir / "oneshot_misc").exists():
        return None
    timeout = cfg.engines.timeout_min * 60
    wd = safe_workdir(workspace, chal.qid)
    pol = FlagPolicy("normal")

    if kind == "web":
        m = URL_RX.search(chal.description or "")
        if not m:
            return None
        url = m.group(0).rstrip(".,;；。，")
        # --events：stdout 逐行 NDJSON 事件流（module/finding/flag/…），末行 type=result
        argv = ["python", "-m", "oneshot", "-u", url,
                "--budget", str(cfg.engines.oneshot_budget), "--events",
                "--dump", str(wd / "engine")]
        code, out, evt = await _run_stream(argv, edir, timeout, log_cb, tag="oneshot")
        # evt 即末行 type=result 的 data（ScanResult.to_dict()）；兜底从原始输出里捞
        data = evt or _find_json(out)
        flags = [f.get("flag", "") for f in (data.get("flags") or []) if isinstance(f, dict)]
        flags = [f for f in flags if pol.looks_like(f)]
        summary = (f"oneshot: modules={','.join(data.get('modules_run') or [])[:200]} "
                   f"ok={data.get('ok')} err={str(data.get('error'))[:100]}")
        if flags:
            return _common_result("engine:oneshot", "solved", flags[0], summary, out)
        return _common_result("engine:oneshot", "blocked", None, summary, out)

    # misc
    files = [Path(p) for p in chal.attachments if Path(p).is_file()]
    if not files:
        return None
    best: SolverResult | None = None
    for f in files[:2]:  # 最多两个附件，避免大包拖时
        argv = ["python", "-m", "oneshot_misc", "-f", str(f), "--json"]
        code, out = await _run(argv, edir, timeout // max(len(files[:2]), 1), log_cb, tag="oneshot_misc")
        data = _find_json(out)
        flags = [x for x in (data.get("flags") or []) if isinstance(x, str) and pol.looks_like(x)]
        techniques = [v.get("technique") for v in (data.get("verdicts") or [])
                      if isinstance(v, dict) and v.get("present")]
        summary = f"oneshot_misc[{f.name}]: {','.join(t for t in techniques if t)[:200]}"
        r = (_common_result("engine:oneshot_misc", "solved", flags[0], summary, out) if flags
             else _common_result("engine:oneshot_misc", "blocked", None, summary, out))
        if r.status == "solved":
            return r
        if best is None:
            best = r
    return best
