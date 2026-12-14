# -*- coding: utf-8 -*-
"""verdict.py — 模块输出契约。

铁律(见 DESIGN.md §0): 模块的职责是证明「手法存不存在」并产出破解产物;
flag 识别只发生在 engine 顶层终扫。任何模块不得 import flags.py。

语义约定:
- present=True 但 artifacts=[] 合法: 识别到手法但没破开(如字典爆破未命中)。
- error 与 present=False 严格区分: 缺依赖/格式不支持 ≠ 手法不存在。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class Verdict:
    technique: str                    # 手法标识, 如 "zip-fake-encryption"
    present: bool                     # 手法存在与否(模块核心职责)
    confidence: float = 1.0           # 0.0-1.0; 确定性证据=1.0, 启发式如实标低
    evidence: List[str] = field(default_factory=list)   # 精确到偏移/位号的人类可读证据
    artifacts: List[Path] = field(default_factory=list) # 破解产物(修复文件/提取数据/内层文件)
    notes: Dict[str, Any] = field(default_factory=dict) # 密码/通道号/编码参数等
    error: Optional[str] = None       # 依赖缺失/解析失败; 与 present=False 语义不同

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique": self.technique,
            "present": self.present,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "artifacts": [str(a) for a in self.artifacts],
            "notes": self.notes,
            "error": self.error,
        }


def err(technique: str, message: str) -> Verdict:
    """构造 error 型判定(缺依赖/不支持), 不与「手法不存在」混淆。"""
    return Verdict(technique=technique, present=False, confidence=0.0,
                   evidence=[], artifacts=[], error=message)
