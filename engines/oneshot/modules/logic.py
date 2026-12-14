# -*- coding: utf-8 -*-
"""模块五: 业务逻辑 (LogicScanner)。

签到题购买/支付面: 购买类表单识别 → 价格操纵矩阵。
数值变形(0/负数/科学计数) + 单字符 Unicode 数字计价
(一个字符被解析成多少钱那一类题), 每个响应都过 flag 识别。
"""

from __future__ import annotations

import re
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional
from urllib.parse import urljoin

import requests

from ..ctx import Ctx
from ..htmlparse import Form, parse_forms

BUY_WORDS = re.compile(
    r"charge|buy|pay|purchase|order|cart|shop|exchange|redeem|trade|coin", re.I)
PRICE_FIELD_RE = re.compile(
    r"^(?:price|amount|money|cost|pay|payment|value|total|fee|sum|coin|credit|"
    r"balance|gold|point|points|score)$", re.I)
ITEM_FIELD_RE = re.compile(
    r"^(?:id|item|item_id|itemid|goods|product|pid|gid|no|sku|tid|num)$", re.I)

# 价格操纵矩阵: 数值变形(0/负数/科学计数/前导零) + 单字符 Unicode 数字。
# 后者覆盖"单字符计价"类题(unicodedata.numeric/宽字符数字): 万/億 一发顶千百。
PRICE_VALUES = [
    "0", "-1", "-0.01", "0.01", "1", "1.0", "2", "1337", "99999",
    "1e9", "0x1", "00", "-1.0", "0.0", "99999999",
]
PRICE_CHARS = [
    "万", "億", "亿", "兆", "千", "百", "皕",           # CJK 数值(万=10000)
    "ⅳ", "Ⅳ", "ⅱ", "Ⅷ", "Ⅿ", "ⅿ",                   # 罗马数字
    "½", "¼", "²", "³", "①", "②", "③", "④", "⑤",       # 分数/上标/带圈
    "０", "１", "２", "５", "９", "𝟚", "𝟡",             # 全角/数学数字
    "0", "1", "2", "5", "9",
]
SUCCESS_WORDS = ["操作成功", "购买成功", "兑换成功", "购买完成", "恭喜",
                 "congratulations", "success", "you win"]


class LogicScanner:
    name = "logic"
    label = "业务逻辑"

    def __init__(self, ctx: Ctx):
        self.ctx = ctx
        self.log = ctx.log
        self.cfg = ctx.cfg

    def run(self) -> None:
        home = self.ctx.cached(self.cfg.url)
        forms = parse_forms((home.text if home is not None else "") or "", self.cfg.url)
        cands = [f for f in forms
                 if BUY_WORDS.search(f.action or "")
                 or any(PRICE_FIELD_RE.match(k) for k in f.fields)]
        if not cands:
            self.log.detail("未发现购买/支付类表单")
            return
        for form in cands:
            if self.ctx.stopped:
                return
            self._probe_form(form)

    def _send(self, action: str, method: str, data: Dict[str, str]):
        data = {k: (v if v not in (None, "") else "1") for k, v in data.items()}
        try:
            if (method or "GET").upper() == "GET":
                return self.ctx.get(action, params=data)
            return self.ctx.post(action, data=data)
        except requests.RequestException:
            return None

    def _probe_form(self, form: Form) -> None:
        action = urljoin(form.page_url or self.cfg.url, form.action or "")
        price_fields = [k for k in form.fields if PRICE_FIELD_RE.match(k)]
        item_fields = [k for k in form.fields if ITEM_FIELD_RE.match(k)]
        self.log.info(f"购买/支付探测: {form.method} {action} "
                      f"(计价字段 {','.join(price_fields) or '-'})")
        base = dict(form.fields)
        # 商品/数量字段取值: 表单默认值 + 常见 1..5(表格类商品列表的行号)
        item_vals: List[Optional[str]] = [None]
        if item_fields:
            item_vals = list(dict.fromkeys(
                [base.get(k, "") for k in item_fields] + ["1", "2", "3", "4", "5"]))
        payloads = ([(p, "数值变形") for p in PRICE_VALUES]
                    + [(p, "单字符数字") for p in PRICE_CHARS])
        jobs = [(iv, p, kind) for iv in item_vals for p, kind in payloads]
        total = len(jobs)
        reported: set = set()           # 同载荷多商品命中只报一次
        rlock = threading.Lock()

        def job(tup):
            i, (iv, p, kind) = tup
            if self.ctx.stopped:
                return
            data = dict(base)
            if iv is not None:
                for k in item_fields:
                    data[k] = iv
            for k in price_fields:
                data[k] = p
            r = self._send(action, form.method, data)
            if r is None:
                return
            where = f"{form.method} {action} {kind}={p!r}"
            if iv is not None:
                where += f" id={iv}"
            self.ctx.feed(r.text or "", where)
            # 关键词匹配先剥 style/script 与标签: "alert-success" 这类 CSS class/
            # 样式表里的 .success{} 都会假匹配 success
            plain = re.sub(r"<(style|script)\b[^>]*>.*?</\1\s*>", " ", r.text or "",
                           flags=re.S | re.I)
            plain = re.sub(r"<[^>]+>", " ", plain).lower()
            if any(w.lower() in plain for w in SUCCESS_WORDS):
                with rlock:
                    first = (kind, p) not in reported
                    reported.add((kind, p))
                if first:
                    # 同一表单的整个操纵矩阵都是"这一个洞"的佐证: 按 表单+手法
                    # 去重只报首条, 否则 15 个数值变体 × 33 个单字符各自报一条
                    key = f"{self.label}:{action}:{kind}"
                    if not self.ctx.add_finding(
                            self.label, "logic",
                            f"价格操纵成功({kind}): {p!r}", payload=where, key=key):
                        self.log.detail(f"同类载荷也可通过: {where}")
            if i % 25 == 0 or i == total:
                self.log.info(f"购买逻辑进度: {i}/{total}")

        with ThreadPoolExecutor(max_workers=self.cfg.threads) as ex:
            list(ex.map(job, enumerate(jobs, 1)))
