#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""wp-package.py —— CTF 赛后 WP 打包器（md -> docx + 代码 + MANIFEST + README + zip）

用法
----
    python wp-package.py --root <比赛工作区> [--team 队名] --out <输出目录> \\
        [--only 383,384] [--code-dir <代码目录>]

输入约定（与 bin/race.mjs 一致）
------------------------------
    flag : <root>\\exp\\_browser\\flags\\<qid>.txt
    WP   : <root>\\exp\\_browser\\wps\\<qid>.md
    题名 : <root>\\exp\\_browser\\hands_on_latest.json
           （缺则 <root>\\exp\\_browser\\hands_on_questions.json）
           questions[].question_id / question_name，取不到就用题号

输出
----
    <out>\\<team>\\WP\\<qid>_<题名>.docx     python-docx：#/##/### -> 标题，
                                              | 表格 -> Word 表格，``` 围栏 -> 等宽代码块
    <out>\\<team>\\代码\\*                   从 --code-dir 递归复制（逐段净化文件名）
    <out>\\<team>\\MANIFEST.md               题号 / 题名 / flag 对照表
    <out>\\<team>\\README.txt                提交说明
    <out>\\<team>.zip                       整个 <team> 目录

硬性要求
--------
  * Windows 非法文件名字符 ? * : < > | " \\ / 一律替换为 _（含全角同形字符）,
    并处理结尾的点/空格与保留设备名 —— 今天踩过 ? 和 ：把打包炸掉。
  * 所有输出文件 UTF-8 无 BOM。
  * 依赖 python-docx；缺了就报错退出（退出码 2）。

退出码：0 成功；1 部分/全部失败（无 WP 可打、单个 docx 出错）；2 参数或依赖错误。
"""

import argparse
import json
import os
import re
import shutil
import sys
import zipfile
from datetime import datetime
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass

# --------------------------------------------------------------------------- #
# 文件名净化
# --------------------------------------------------------------------------- #

ILLEGAL_CHARS = '?*:<>|"\\/'
# 全角/同形字符一并净化：今天 WP 标题里的 "：" 也炸过
LOOKALIKE = {
    "\uff1a": "_",  # ：
    "\uff1f": "_",  # ？
    "\uff0a": "_",  # ＊
    "\uff1c": "_",  # ＜
    "\uff1e": "_",  # ＞
    "\uff5c": "_",  # ｜
    "\uff02": "_",  # ＂
    "\uff0f": "_",  # ／
    "\uff3c": "_",  # ＼
    "\u3000": " ",  # 全角空格
}
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
NUMERIC_RE = re.compile(r"^[0-9]+$")
_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def sanitize_filename(name, fallback="untitled", maxlen=120):
    """把任意字符串净化为 Windows 可用的文件名（不含路径分隔符）。"""
    s = "" if name is None else str(name)
    for ch in ILLEGAL_CHARS:
        s = s.replace(ch, "_")
    for k, v in LOOKALIKE.items():
        s = s.replace(k, v)
    s = _CONTROL_RE.sub("_", s)
    s = re.sub(r"\s+", " ", s).strip()
    s = s.rstrip(" .")  # Windows 不允许结尾的点或空格
    if len(s) > maxlen:
        s = s[:maxlen].rstrip(" .")
    if not s:
        s = fallback
    stem = s.split(".")[0].upper()
    if stem in _RESERVED_NAMES:
        s = "_" + s
    return s


def sanitize_relpath(rel, fallback="file"):
    """逐段净化相对路径，保留目录层级。"""
    parts = []
    for part in Path(rel).parts:
        if part in (".", ""):
            continue
        if part == "..":  # 防目录穿越
            parts.append("_")
            continue
        parts.append(sanitize_filename(part, fallback=fallback))
    return Path(*parts) if parts else Path(fallback)


# --------------------------------------------------------------------------- #
# 题单解析
# --------------------------------------------------------------------------- #

def _pick_questions(obj):
    """从各种可能的题单 JSON 结构里挖出 questions 列表。"""
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        for key in ("questions", "question_list", "list", "items", "data"):
            v = obj.get(key)
            if isinstance(v, list):
                return v
            if isinstance(v, dict):
                got = _pick_questions(v)
                if got:
                    return got
    return []


def load_question_names(root: Path):
    """返回 {qid_str: question_name}。读不到就返回空 dict（题名回退成题号）。"""
    base = root / "exp" / "_browser"
    for fn in ("hands_on_latest.json", "hands_on_questions.json"):
        p = base / fn
        if not p.is_file():
            continue
        try:
            obj = json.loads(p.read_text(encoding="utf-8-sig"))
        except Exception as e:  # 坏 JSON 不该让打包失败
            print(f"  [!] 题单解析失败 {p}: {e}", file=sys.stderr)
            continue
        names = {}
        for item in _pick_questions(obj):
            if not isinstance(item, dict):
                continue
            # 严格按 question_id 精确匹配；禁止任何下标/顺序推断（曾误判"题名错位"）
            qid = item.get("question_id")
            alt = item.get("id")
            if qid is None:
                qid = alt
            elif alt is not None and str(alt).strip() != str(qid).strip():
                print(f"  [!] 题单条目 question_id={qid!r} 与 id={alt!r} 不一致 —— 一律按 question_id 匹配",
                      file=sys.stderr)
            if qid is None:
                continue
            key = str(qid).strip()
            name = item.get("question_name") or item.get("name") or item.get("title")
            nm = str(name).strip() if name else ""
            if key in names and names[key] != nm:
                if not names[key] and nm:
                    names[key] = nm
                    continue
                print(f"  [!] 题单里 question_id={key} 重复且题名不一致"
                      f"（{names[key]!r} vs {nm!r}）—— 保留第一条", file=sys.stderr)
                continue
            names[key] = nm
        if names:
            print(f"  [i] 题单：{p.name} -> {len(names)} 题")
            if len(names) <= 15:  # 题少时把 qid -> 题名 对照打出来，错位问题一眼可见
                for k, v in sorted(names.items(), key=lambda kv: (len(kv[0]), kv[0])):
                    print(f"        题名 {k} -> {v or '(空，回退用题号)'}")
            return names
    print("  [!] 没找到 hands_on_latest.json / hands_on_questions.json，题名回退为题号")
    return {}


def display_name(qid: str, names) -> str:
    nm = (names or {}).get(str(qid), "")
    return nm.strip() or str(qid)


# --------------------------------------------------------------------------- #
# Markdown 解析（块级）
# --------------------------------------------------------------------------- #

_HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})\s*([\w +\-.#]*)\s*$")
_UL_RE = re.compile(r"^(\s*)([-*+])\s+(.*)$")
_OL_RE = re.compile(r"^(\s*)(\d{1,3})[.)]\s+(.*)$")
_QUOTE_RE = re.compile(r"^\s{0,3}>\s?(.*)$")
_HR_RE = re.compile(r"^\s{0,3}([-*_])(\s*\1){2,}\s*$")
_IMG_RE = re.compile(r"^\s*!\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)\s*$")
_TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$")


def _split_row(line):
    raw = line.strip()
    if raw.startswith("|"):
        raw = raw[1:]
    if raw.endswith("|"):
        raw = raw[:-1]
    raw = raw.replace("\\|", "\x00")
    cells = [c.replace("\x00", "|").strip() for c in raw.split("|")]
    return cells


def iter_blocks(md_text):
    """把 markdown 拆成块级事件。"""
    text = md_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    i, n = 0, len(lines)
    while i < n:
        line = lines[i]

        m = _FENCE_RE.match(line)
        if m:
            fence = m.group(1)[0]
            lang = (m.group(2) or "").strip()
            buf, i = [], i + 1
            close = re.compile(r"^\s*" + re.escape(fence) + r"{3,}\s*$")
            while i < n and not close.match(lines[i]):
                buf.append(lines[i])
                i += 1
            i += 1  # 吃掉收尾围栏
            yield ("code", lang, buf)
            continue

        m = _HEADING_RE.match(line)
        if m:
            yield ("heading", len(m.group(1)), m.group(2).strip())
            i += 1
            continue

        if _HR_RE.match(line):
            yield ("hr",)
            i += 1
            continue

        if "|" in line and i + 1 < n and _TABLE_SEP_RE.match(lines[i + 1]) and "|" in lines[i + 1]:
            raw = [line]
            i += 2  # 跳过表头分隔行
            while i < n and "|" in lines[i] and lines[i].strip():
                raw.append(lines[i])
                i += 1
            rows = [_split_row(r) for r in raw]
            yield ("table", rows)
            continue

        m = _IMG_RE.match(line)
        if m:
            yield ("img", m.group(1), m.group(2))
            i += 1
            continue

        m = _QUOTE_RE.match(line)
        if m:
            buf = [m.group(1)]
            i += 1
            while i < n and _QUOTE_RE.match(lines[i]):
                buf.append(_QUOTE_RE.match(lines[i]).group(1))
                i += 1
            yield ("quote", " ".join(x for x in buf if x.strip()))
            continue

        m = _UL_RE.match(line)
        if m:
            yield ("ul", len(m.group(1)) // 2, m.group(3).strip())
            i += 1
            continue

        m = _OL_RE.match(line)
        if m:
            yield ("ol", len(m.group(1)) // 2, m.group(3).strip())
            i += 1
            continue

        if not line.strip():
            i += 1
            continue

        # 段落：吸到空行 / 下一个块级起始
        buf = [line.strip()]
        i += 1
        while i < n and lines[i].strip() and not (
            _HEADING_RE.match(lines[i])
            or _FENCE_RE.match(lines[i])
            or _UL_RE.match(lines[i])
            or _OL_RE.match(lines[i])
            or _QUOTE_RE.match(lines[i])
            or _HR_RE.match(lines[i])
            or _IMG_RE.match(lines[i])
        ):
            buf.append(lines[i].strip())
            i += 1
        yield ("para", " ".join(buf))


# --------------------------------------------------------------------------- #
# docx 渲染
# --------------------------------------------------------------------------- #

_INLINE_RE = re.compile(
    r"(\*\*.+?\*\*|__.+?__|\*[^*\n]+?\*|`[^`\n]+?`"
    r"|!\[[^\]]*\]\([^)\s]+\)|\[[^\]]*\]\([^)\s]+\))"
)
MONO_FONT = "Consolas"


def _set_mono(run, size=None):
    run.font.name = MONO_FONT
    try:
        from docx.oxml.ns import qn
        from docx.oxml import OxmlElement
        rpr = run._element.get_or_add_rPr()
        rf = rpr.find(qn("w:rFonts"))
        if rf is None:
            rf = OxmlElement("w:rFonts")
            rpr.append(rf)
        for attr in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
            rf.set(qn(attr), MONO_FONT)
    except Exception:
        pass
    if size is not None:
        from docx.shared import Pt
        run.font.size = Pt(size)


def _shade(par, fill="F2F2F2"):
    try:
        from docx.oxml.ns import qn
        from docx.oxml import OxmlElement
        pPr = par._p.get_or_add_pPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"), fill)
        pPr.append(shd)
    except Exception:
        pass


def _hrule(par):
    try:
        from docx.oxml.ns import qn
        from docx.oxml import OxmlElement
        pPr = par._p.get_or_add_pPr()
        pbdr = OxmlElement("w:pBdr")
        bottom = OxmlElement("w:bottom")
        bottom.set(qn("w:val"), "single")
        bottom.set(qn("w:sz"), "6")
        bottom.set(qn("w:space"), "1")
        bottom.set(qn("w:color"), "999999")
        pbdr.append(bottom)
        pPr.append(pbdr)
    except Exception:
        pass


def add_runs(par, text):
    """把一段 markdown 行内语法写成 Word runs。"""
    from docx.shared import Pt
    for tok in _INLINE_RE.split(text):
        if not tok:
            continue
        if tok.startswith("**") and tok.endswith("**") and len(tok) > 4:
            par.add_run(tok[2:-2]).bold = True
        elif tok.startswith("__") and tok.endswith("__") and len(tok) > 4:
            par.add_run(tok[2:-2]).bold = True
        elif tok.startswith("`") and tok.endswith("`") and len(tok) > 2:
            _set_mono(par.add_run(tok[1:-1]))
        elif tok.startswith("*") and tok.endswith("*") and len(tok) > 2:
            par.add_run(tok[1:-1]).italic = True
        elif tok.startswith("!["):
            alt = tok[2:tok.index("]")]
            par.add_run(f"[图片：{alt or '无描述'}]").italic = True
        elif tok.startswith("["):
            label, _, rest = tok[1:].partition("](")
            url = rest.rstrip(")")
            par.add_run(label)
            par.add_run(f" ({url})").font.size = Pt(9)
        else:
            par.add_run(tok)


def set_base_font(doc, name="Microsoft YaHei", size=10.5):
    try:
        from docx.shared import Pt
        from docx.oxml.ns import qn
        from docx.oxml import OxmlElement
        st = doc.styles["Normal"]
        st.font.name = name
        st.font.size = Pt(size)
        rpr = st.element.get_or_add_rPr()
        rf = rpr.find(qn("w:rFonts"))
        if rf is None:
            rf = OxmlElement("w:rFonts")
            rpr.append(rf)
        for attr in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
            rf.set(qn(attr), name)
    except Exception:
        pass


def render_markdown_to_docx(md_text, docx_path: Path, title=None):
    from docx import Document
    from docx.shared import Pt, Inches

    doc = Document()
    set_base_font(doc)
    if title:
        doc.add_heading(str(title), level=0)

    for blk in iter_blocks(md_text):
        kind = blk[0]

        if kind == "heading":
            _, level, text = blk
            h = doc.add_heading(level=min(level, 6))
            add_runs(h, text)

        elif kind == "code":
            _, lang, body = blk
            lines = body or [""]
            for idx, cl in enumerate(lines):
                p = doc.add_paragraph()
                pf = p.paragraph_format
                pf.space_before = Pt(3 if idx == 0 else 0)
                pf.space_after = Pt(3 if idx == len(lines) - 1 else 0)
                pf.line_spacing = 1.0
                pf.left_indent = Inches(0.15)
                if idx < len(lines) - 1:
                    pf.keep_with_next = True
                r = p.add_run(cl if cl else " ")
                _set_mono(r, size=9)
                _shade(p)
            if lang:
                cap = doc.add_paragraph()
                cap.paragraph_format.space_after = Pt(6)
                cr = cap.add_run(f"（{lang}）")
                cr.font.size = Pt(8)
                cr.italic = True

        elif kind == "table":
            _, rows = blk
            if not rows:
                continue
            ncol = max(len(r) for r in rows)
            table = doc.add_table(rows=len(rows), cols=ncol)
            try:
                table.style = "Table Grid"
            except Exception:
                pass
            for ri, row in enumerate(rows):
                for ci in range(ncol):
                    cell = table.cell(ri, ci)
                    cell.text = ""
                    p = cell.paragraphs[0]
                    add_runs(p, row[ci] if ci < len(row) else "")
                    if ri == 0:
                        for run in p.runs:
                            run.bold = True
            doc.add_paragraph()

        elif kind == "quote":
            _, text = blk
            try:
                p = doc.add_paragraph(style="Quote")
            except Exception:
                p = doc.add_paragraph()
            add_runs(p, text)

        elif kind in ("ul", "ol"):
            _, lvl, text = blk
            style = "List Bullet" if kind == "ul" else "List Number"
            if lvl > 0:
                style = f"{style} {min(lvl + 1, 3)}"
            try:
                p = doc.add_paragraph(style=style)
            except Exception:
                p = doc.add_paragraph(style="List Bullet" if kind == "ul" else "List Number")
            add_runs(p, text)

        elif kind == "hr":
            _hrule(doc.add_paragraph())

        elif kind == "img":
            _, alt, src = blk
            local = src
            if src.startswith("file:///"):
                local = src[8:]
            p = doc.add_paragraph()
            inserted = False
            try:
                cand = Path(local)
                if cand.is_file() and cand.stat().st_size < 30 * 1024 * 1024:
                    run = p.add_run()
                    run.add_picture(str(cand), width=Inches(6))
                    inserted = True
            except Exception:
                inserted = False
            if not inserted:
                r = p.add_run(f"[图片：{alt or src}]（未内嵌：{src}）")
                r.italic = True

        else:  # para
            _, text = blk
            p = doc.add_paragraph()
            add_runs(p, text)

    docx_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(docx_path))
    return docx_path


# --------------------------------------------------------------------------- #
# 打包
# --------------------------------------------------------------------------- #

def copy_code_dir(src: Path, dst: Path):
    """递归复制代码目录，逐段净化文件名。返回 (文件数, 跳过数)。"""
    if not src.is_dir():
        print(f"  [!] --code-dir 不存在，跳过：{src}", file=sys.stderr)
        return 0, 0
    copied = skipped = 0
    for p in sorted(src.rglob("*")):
        try:
            rel = p.relative_to(src)
        except ValueError:
            continue
        target_rel = sanitize_relpath(rel, fallback="file")
        dst_path = dst / target_rel
        if p.is_dir():
            dst_path.mkdir(parents=True, exist_ok=True)
            continue
        if not p.is_file():
            skipped += 1
            continue
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copy2(p, dst_path)
            copied += 1
        except Exception as e:
            print(f"  [!] 复制失败 {p}: {e}", file=sys.stderr)
            skipped += 1
    return copied, skipped


def read_flag(flags_dir: Path, qid: str) -> str:
    p = flags_dir / f"{qid}.txt"
    if not p.is_file():
        return ""
    try:
        return p.read_text(encoding="utf-8-sig", errors="replace").strip()
    except Exception:
        return ""


def md_escape_cell(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ").strip()


def write_manifest(path: Path, team, root, records, counts):
    lines = [
        f"# {team} 提交包清单",
        "",
        f"- 生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- 比赛工作区：{root}",
        f"- 打包工具：{Path(__file__).name}",
        f"- 统计：WP {counts['wp']} 篇 ｜ flag {counts['flags']} 个 ｜ "
        f"代码 {counts['code']} 个文件 ｜ 失败 {counts['fail']}",
        "",
        "| 题号 | 题名 | Flag | WP 文件 | 备注 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in records:
        lines.append(
            "| {} | {} | {} | {} | {} |".format(
                md_escape_cell(r["qid"]),
                md_escape_cell(r["name"]),
                md_escape_cell(r["flag"] or "（缺）"),
                md_escape_cell(r["docx"] or "（缺）"),
                md_escape_cell(r["note"]),
            )
        )
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return path


def write_readme(path: Path, team, root, counts, zip_name):
    txt = f"""CTF WP 提交包 —— {team}
生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
比赛工作区：{root}

目录结构
  {team}/
    WP/          每题一份 docx（题号_题名.docx）
    代码/        解题脚本与 PoC（来自 --code-dir）
    MANIFEST.md  题号 / 题名 / flag 对照表
    README.txt   本文件
  {zip_name}     以上内容的 zip 压缩包（解压后第一层即 {team}/）

统计
  WP {counts['wp']} 篇 ｜ flag {counts['flags']} 个 ｜ 代码 {counts['code']} 个文件 ｜ 失败 {counts['fail']}

提交前自检
  1. 打开 MANIFEST.md，确认每题 flag 与平台提交记录一致（flag 逐字核对，勿手抄）。
  2. 打开任意一个 docx，确认标题层级 / 表格 / 代码块渲染正常。
  3. 确认 代码/ 里没有多余的临时大文件（附件样本请勿打包）。
  4. 命名规则：文件名中的 Windows 非法字符（? * : < > | " \\ /）已统一替换为 _。
  5. 按赛事要求改名后投递（如 队名-学校-联系方式.docx）。

工具
  打包：python bin/wp-package.py --root <工作区> --team {team} --out <输出目录>
        （可选 --only 383,384 只打部分题；--code-dir <目录> 附加代码）
  PDF ：python bin/wp-pdf.py --root <工作区> --out <输出目录>
        （可选 --pick 383,384 只转部分题；自动跳过非纯数字的 md 文件名）
  两个脚本都在模式目录 D:\\AI\\dsh\\dsh-ctf-mode\\bin\\，随模式保留，不会随工作区清空丢失。
"""
    path.write_text(txt, encoding="utf-8", newline="\n")
    return path


def make_zip(out_root: Path, team_dir: Path, zip_name: str):
    zpath = out_root / zip_name
    if zpath.exists():
        zpath.unlink()
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(team_dir.rglob("*")):
            if p.is_file():
                z.write(str(p), p.relative_to(out_root).as_posix())
    return zpath


def parse_only(value):
    if not value:
        return None
    ids = {x.strip() for x in re.split(r"[,\s]+", str(value)) if x.strip()}
    return ids or None


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="CTF WP 打包器：md -> docx + 代码 + MANIFEST + README + zip",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--root", required=True, help="比赛工作区（含 exp/_browser）")
    ap.add_argument("--out", required=True, help="输出目录")
    ap.add_argument("--team", default=os.environ.get("WP_TEAM") or "team", help="队名（默认 team）")
    ap.add_argument("--only", default=None, help="只打这些题号，逗号分隔，如 383,384")
    ap.add_argument("--code-dir", default=None, help="要一起打包的代码目录")
    ap.add_argument("--all-md", action="store_true",
                    help="连非数字命名（如 394_申诉材料.md）的 md 也一起打，"
                         "默认只打纯数字题号的 md")
    args = ap.parse_args(argv)

    try:
        import docx  # noqa: F401
    except Exception as e:
        print(f"[X] 缺少 python-docx：{e}", file=sys.stderr)
        print("    用带 python-docx 的解释器："
              r"C:\Users\12464\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe",
              file=sys.stderr)
        return 2

    root = Path(args.root).expanduser().resolve()
    out_root = Path(args.out).expanduser().resolve()
    only = parse_only(args.only)
    team = sanitize_filename(args.team, fallback="team")

    if not root.is_dir():
        print(f"[X] --root 不是目录：{root}", file=sys.stderr)
        return 2

    flags_dir = root / "exp" / "_browser" / "flags"
    wps_dir = root / "exp" / "_browser" / "wps"
    print(f"[i] root  = {root}")
    print(f"[i] out   = {out_root}")
    print(f"[i] team  = {team}" + (f"   only={sorted(only, key=str)}" if only else ""))

    names = load_question_names(root)

    if not wps_dir.is_dir():
        print(f"[X] 找不到 WP 目录：{wps_dir}", file=sys.stderr)
        return 1

    # 收集要打包的 md（题号 = 纯数字文件名；--only 显式指定的名字一律照打）
    md_list, skipped_md = [], []
    for p in sorted(wps_dir.glob("*.md")):
        qid = p.stem.strip()
        if only is not None and qid not in only:
            continue
        if not NUMERIC_RE.match(qid) and not args.all_md and only is None:
            skipped_md.append(p.name)  # 394_申诉材料.md 这类不是题目
            continue
        md_list.append((qid, p))
    md_list.sort(key=lambda t: (len(t[0]), t[0]))

    if skipped_md:
        print(f"  [i] 跳过 {len(skipped_md)} 个非数字命名的 md（不是题目，--all-md 可强行打包）："
              + "、".join(skipped_md))

    if only:
        have = {q for q, _ in md_list}
        for miss in sorted(only - have):
            print(f"  [!] --only 指定的 {miss} 没有对应 WP：{wps_dir / (miss + '.md')}", file=sys.stderr)

    if not md_list:
        print(f"[X] 没有可打包的 md：{wps_dir} (--only={args.only})", file=sys.stderr)
        return 1

    team_dir = out_root / team
    wp_out = team_dir / "WP"
    code_out = team_dir / "代码"
    for d in (team_dir, wp_out, code_out):
        d.mkdir(parents=True, exist_ok=True)

    counts = {"wp": 0, "flags": 0, "code": 0, "fail": 0}
    records = []

    for qid, md_path in md_list:
        name = display_name(qid, names)
        safe_name = sanitize_filename(name, fallback=qid)
        # 题名取不到（回退成了题号）时不要再拼一遍题号：<qid>.docx
        if name and name != qid:
            docx_name = sanitize_filename(f"{qid}_{safe_name}", fallback=qid) + ".docx"
        else:
            docx_name = sanitize_filename(qid, fallback="question") + ".docx"
        docx_path = wp_out / docx_name
        note = []
        try:
            md_text = md_path.read_text(encoding="utf-8-sig", errors="replace")
        except Exception as e:
            print(f"  [X] {qid} 读取失败：{e}", file=sys.stderr)
            counts["fail"] += 1
            records.append({"qid": qid, "name": name, "flag": read_flag(flags_dir, qid),
                            "docx": "", "note": f"读取 md 失败：{e}"})
            continue
        title = f"{qid} {name}" if name and name != qid else f"{qid}"
        try:
            render_markdown_to_docx(md_text, docx_path, title=title)
            counts["wp"] += 1
            print(f"  [OK] {qid} -> {docx_name}")
        except Exception as e:
            counts["fail"] += 1
            note.append(f"生成 docx 失败：{e}")
            print(f"  [X] {qid} docx 生成失败：{e}", file=sys.stderr)
            docx_name = ""

        flag = read_flag(flags_dir, qid)
        if flag:
            counts["flags"] += 1
        else:
            note.append("没有 flag 文件")
        if safe_name != name and name:
            note.append(f"题名已净化：{name!r} -> {safe_name!r}")
        records.append({"qid": qid, "name": name, "flag": flag,
                        "docx": f"WP/{docx_name}" if docx_name else "", "note": "；".join(note)})

    if args.code_dir:
        n, sk = copy_code_dir(Path(args.code_dir).expanduser().resolve(), code_out)
        counts["code"] = n
        print(f"  [OK] 代码复制 {n} 个文件" + (f"（跳过 {sk}）" if sk else ""))
    elif code_out.is_dir() and not any(code_out.iterdir()):
        code_out.rmdir()

    zip_name = sanitize_filename(team, fallback="team") + ".zip"
    write_manifest(team_dir / "MANIFEST.md", team, root, records, counts)
    write_readme(team_dir / "README.txt", team, root, counts, zip_name)
    zpath = make_zip(out_root, team_dir, zip_name)

    print(f"\n[✓] WP {counts['wp']} 篇 ｜ flag {counts['flags']} 个 ｜ 代码 {counts['code']} 个 "
          f"｜ 跳过 {len(skipped_md)} ｜ 失败 {counts['fail']}")
    print(f"    包目录：{team_dir}")
    print(f"    压缩包：{zpath}（{zpath.stat().st_size / 1024:.1f} KB）")
    print(f"    清单  ：{team_dir / 'MANIFEST.md'}")
    return 0 if counts["wp"] > 0 and counts["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
