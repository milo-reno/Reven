# -*- coding: utf-8 -*-
"""artifacts.py — ArtifactStore: 产物树 + sha256 内容寻址去重 + 防环 + state.json。

设计(DESIGN.md §4):
- 产物按轮次落盘 r0/r1/..., engine 每轮把新产物入队, 内容变了类型可能变(zip→png)
- 内容寻址去重: 同 sha256 的产物只入队一次 → base64↔data 自激振荡天然断掉
- 每个内容记录已跑模块集合, 同内容不重复跑同模块
- 双上限(轮次/产物数)防爆仓; state.json = 接管包(agent 冷启动看这份就够)
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Set

from .verdict import Verdict


def _safe_name(name: str) -> str:
    r"""产物文件名白名单化: 非 [A-Za-z0-9_.\-\u4e00-\u9fff] 一律换 _。"""
    return re.sub(r"[^A-Za-z0-9_.\-\u4e00-\u9fff]", "_", name)[:80] or "artifact"


class _Entry:
    __slots__ = ("sha", "path", "depth", "modules", "source", "verdicts")

    def __init__(self, sha: str, path: Path, depth: int, source: str):
        self.sha = sha
        self.path = path
        self.depth = depth
        self.modules: Set[str] = set()
        self.source = source            # 产出它的模块("input"=原始输入)
        self.verdicts: List[dict] = []  # 针对该产物跑出的 verdict 摘要


class ArtifactStore:
    def __init__(self, root: Path, max_rounds: int = 5, max_artifacts: int = 64):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_rounds = max_rounds
        self.max_artifacts = max_artifacts
        self._by_sha: Dict[str, _Entry] = {}
        self._order: List[str] = []           # sha 首次出现序, all_paths 按此序
        self._counter = 0

    # ---------- 产物落盘 ----------

    def round_dir(self, depth: int) -> Path:
        d = self.root / f"r{max(0, depth)}"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def allocate(self, depth: int, name: str) -> Path:
        """在指定轮次目录下分配一个不冲突的产物路径。"""
        self._counter += 1
        base = _safe_name(name)
        p = self.round_dir(depth) / f"{self._counter:03d}-{base}"
        while p.exists():
            self._counter += 1
            p = self.round_dir(depth) / f"{self._counter:03d}-{base}"
        return p

    def register(self, path: Path, depth: int, source: str) -> bool:
        """登记产物。内容已见过(同 sha)返回 False → engine 不入队(防环核心)。
        超产物数上限也返回 False 并记录 error 说明。"""
        if len(self._by_sha) >= self.max_artifacts:
            return False
        sha = self._sha256(path)
        if sha in self._by_sha:
            return False
        self._by_sha[sha] = _Entry(sha, Path(path), depth, source)
        self._order.append(sha)
        return True

    # ---------- 查询 ----------

    @staticmethod
    def _sha256(path: Path) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    def entry(self, path: Path) -> Optional[_Entry]:
        """O(1) 查内容条目; 产物未登记(如原始输入)返回 None。"""
        return self._by_sha.get(self._sha256(Path(path)))

    def ran_modules(self, path: Path) -> Set[str]:
        e = self.entry(path)
        return set(e.modules) if e else set()

    def mark_ran(self, path: Path, module: str) -> None:
        e = self.entry(path)
        if e is not None:
            e.modules.add(module)

    def depth_of(self, path: Path) -> Optional[int]:
        e = self.entry(path)
        return e.depth if e else 0

    def all_paths(self) -> List[Path]:
        return [self._by_sha[s].path for s in self._order]

    def record(self, v: Verdict, target: Path, module: str) -> None:
        """把针对 target 跑出的 verdict 挂到其内容条目上(原始输入无条目则挂到哨兵)。"""
        e = self.entry(target)
        if e is None:
            # 原始输入文件: 建一个 depth=0 的条目, 让 state.json 能带上它
            sha = self._sha256(Path(target))
            if sha not in self._by_sha:
                self._by_sha[sha] = _Entry(sha, Path(target), 0, "input")
                self._order.append(sha)
            e = self._by_sha[sha]
        e.modules.add(module)
        e.verdicts.append({"module": module, **v.to_dict()})

    # ---------- 接管包 ----------

    def save_state(self, meta: Optional[dict] = None) -> Path:
        state = {
            "meta": meta or {},
            "artifacts": [
                {
                    "path": str(self._by_sha[s].path),
                    "sha256": s,
                    "depth": self._by_sha[s].depth,
                    "source": self._by_sha[s].source,
                    "modules_ran": sorted(self._by_sha[s].modules),
                    "verdicts": self._by_sha[s].verdicts,
                }
                for s in self._order
            ],
        }
        p = self.root / "state.json"
        p.write_text(json.dumps(state, ensure_ascii=False, indent=1), encoding="utf-8")
        return p

    def report(self) -> dict:
        """人读摘要: 手法链(每产物的 verdicts 平铺)。"""
        rows = []
        for s in self._order:
            e = self._by_sha[s]
            for v in e.verdicts:
                rows.append({
                    "target": e.path.name, "depth": e.depth,
                    "module": v["module"], "technique": v["technique"],
                    "present": v["present"], "confidence": v["confidence"],
                    "evidence": v["evidence"][:4], "artifacts": v["artifacts"],
                    "error": v["error"],
                })
        return {"verdicts": rows, "artifact_count": len(self._order)}
