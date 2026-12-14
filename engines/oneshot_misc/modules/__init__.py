# -*- coding: utf-8 -*-
"""modules/__init__.py — 模块注册表。

模块协议(DESIGN.md §3):
    name / label / accepts 类属性 + detect(path)->Verdict|None + crack(path, store)->Verdict
铁律: 模块只判定手法并产出破解产物, 不 import flags.py, 不扫 flag。
新增模块: 实现类 → 注册进 MODULES → router.py 加路由。
"""
from __future__ import annotations

from typing import Dict, Type

from .zipfake import ZipFakeModule
from .zipcrack import ZipCrackModule
from .encchain import EncChainModule
from .qrdecode import QrDecodeModule
from .imgmeta import ImgMetaModule
from .lsb import LsbModule
from .carve import CarveModule
from .pcap import PcapModule
from .rarfake import RarFakeModule
from .audmorse import AudMorseModule
from .steghide_x import StegHideModule

MODULES: Dict[str, Type] = {
    m.name: m for m in (
        ZipFakeModule, ZipCrackModule, EncChainModule, QrDecodeModule,
        ImgMetaModule, LsbModule, CarveModule, PcapModule,
        RarFakeModule, AudMorseModule, StegHideModule,
    )
}

__all__ = ["MODULES"]
