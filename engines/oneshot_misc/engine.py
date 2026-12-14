# -*- coding: utf-8 -*-
"""engine.py — 装配主循环: 队列 → 模块候选 → crack → 产物入队 → flag 终扫。

flag 识别只发生在两处(DESIGN.md §5): watch 模式逐轮扫 + 全部跑完终扫。
模块本身永不调 flags.py —— 那是模块铁律。
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional

from . import router
from .artifacts import ArtifactStore
from .flags import find_flags, scan_paths
from .modules import MODULES
from .unpack import maybe_unpack
from .verdict import Verdict


@dataclass
class MiscResult:
    target: str
    ok: bool
    flags: List[str]
    verdicts: list          # 平铺 verdict 摘要
    artifacts: List[str]
    stopped_early: bool
    duration: float
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "target": self.target, "ok": self.ok, "flags": self.flags,
            "verdicts": self.verdicts, "artifacts": self.artifacts,
            "stopped_early": self.stopped_early, "duration": round(self.duration, 3),
            "error": self.error,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=1)


def solve(path: Path, out_dir: Optional[Path] = None, strict: str = "normal",
          flag_heads: Optional[List[str]] = None, watch: bool = False,
          max_rounds: int = 5, max_artifacts: int = 64,
          modules: Optional[List[str]] = None,
          sink: Optional[Callable[[str, str, str], None]] = None,
          ) -> MiscResult:
    """一把梭入口(api 层直接转发到这里)。

    sink(level, tag, msg): 观察者回调, 异常自动吞掉不影响扫描。
    watch=True: 每轮产物一出就扫 flag, 命中即停(默认全跑完再终扫)。
    modules: 限定只跑这些模块(白名单); None=router 全序。
    """
    t0 = time.time()
    path = Path(path)
    if not path.exists():
        return MiscResult(str(path), False, [], [], [], False,
                          time.time() - t0, error="目标文件不存在")
    out = Path(out_dir) if out_dir else path.parent / (path.stem + "-oneshot")
    store = ArtifactStore(out, max_rounds=max_rounds, max_artifacts=max_artifacts)

    def log(level: str, tag: str, msg: str) -> None:
        if sink:
            try:
                sink(level, tag, msg)
            except Exception:
                pass

    store.register(path, depth=0, source="input")

    queue: List[Path] = [path]
    stopped = False
    all_verdicts: List[dict] = []

    def _flags_in(paths: List[Path]) -> List[str]:
        return scan_paths(paths, strict=strict, heads=flag_heads)

    while queue and not stopped:
        cur = queue.pop(0)
        depth = store.depth_of(cur)
        if depth >= max_rounds:
            continue
        kind = router.kind_of(cur)
        log("info", "engine", f"[r{depth}] {cur.name} ({kind or 'unknown'})")

        cands = router.match(cur)
        if modules:
            cands = [m for m in cands if m in modules]
        for mod_name in cands:
            mod_cls = MODULES.get(mod_name)
            if mod_cls is None:
                continue
            if mod_name in store.ran_modules(cur):
                continue  # 同内容不重复跑同模块
            mod = mod_cls()
            try:
                if mod_name == "zipcrack":
                    v: Verdict = mod.crack(cur, store)
                else:
                    v = mod.crack(cur, store)
            except Exception as ex:  # 单模块崩不拖垮整链
                v = Verdict(technique=mod_name, present=False, confidence=0.0,
                            error=f"模块异常: {ex!r}")
            store.record(v, cur, mod_name)
            all_verdicts.append({"target": cur.name, "module": mod_name, **v.to_dict()})
            mark = "+" if v.present else ("!" if v.error else "-")
            log("ok" if v.present else "dim", mod_name,
                f"{mark} {v.technique}" + (f" ({v.evidence[0]})" if v.evidence else ""))
            for a in v.artifacts:
                queue.append(Path(a))

        # 归档解包(unpack 原语, 非模块; 损坏流不拖垮整链)
        try:
            for child in maybe_unpack(cur, store):
                queue.append(child)
                log("info", "unpack", f"r{depth+1} ← {child.name}")
        except Exception as ex:
            log("warn", "unpack", f"解包失败 {cur.name}: {ex!r}")

        if watch:
            hits = _flags_in(store.all_paths())
            if hits:
                stopped = True
                log("ok", "flag", f"watch 命中: {hits[0]}")

    flags = _flags_in(store.all_paths())
    report = store.report()
    report_path = out / "report.json"
    out.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps({**report, "flags": flags}, ensure_ascii=False, indent=1),
        encoding="utf-8")
    store.save_state({"target": str(path), "duration": round(time.time() - t0, 3),
                      "modules_whitelist": modules})
    return MiscResult(
        target=str(path), ok=True, flags=flags, verdicts=all_verdicts,
        artifacts=[str(p) for p in store.all_paths()],
        stopped_early=stopped, duration=time.time() - t0)
