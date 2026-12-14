#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""wp-pdf.py —— CTF WP 的 PDF 生成器（md -> HTML -> Chrome headless --print-to-pdf）

用法
----
    python wp-pdf.py --root <比赛工作区> --out <输出目录> [--pick 383,384]

输入：<root>\\exp\\_browser\\wps\\<qid>.md
输出：<out>\\<qid>_<题名>.pdf（题名取自 hands_on_latest.json，取不到就只写题号）

硬性要求
--------
  * **跳过非纯数字文件名的 md** —— 今天 `394_申诉材料.md` 把脚本炸了。
    文件名主干的字符必须全部是 0-9 才算一道题，其余一律 skip 并记账。
  * Chrome 路径自动探测（env -> App Paths 注册表 -> 常见安装路径 -> PATH），
    探测不到就报错退出（退出码 3），不做任何静默降级。
  * 支持中文/空格路径（subprocess 传列表，不过 shell）。

退出码：0 全部成功；1 部分失败或没有可转的题；2 参数错误；3 找不到 Chrome。
"""

import argparse
import html as html_mod
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass

# --------------------------------------------------------------------------- #
# 与 wp-package.py 同源的净化 / 题名逻辑（两个脚本都必须能独立运行）
# --------------------------------------------------------------------------- #

ILLEGAL_CHARS = '?*:<>|"\\/'
LOOKALIKE = {
    "\uff1a": "_", "\uff1f": "_", "\uff0a": "_", "\uff1c": "_", "\uff1e": "_",
    "\uff5c": "_", "\uff02": "_", "\uff0f": "_", "\uff3c": "_", "\u3000": " ",
}
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL",
                   *(f"COM{i}" for i in range(1, 10)),
                   *(f"LPT{i}" for i in range(1, 10))}
NUMERIC_RE = re.compile(r"^[0-9]+$")


def sanitize_filename(name, fallback="untitled", maxlen=120):
    s = "" if name is None else str(name)
    for ch in ILLEGAL_CHARS:
        s = s.replace(ch, "_")
    for k, v in LOOKALIKE.items():
        s = s.replace(k, v)
    s = _CONTROL_RE.sub("_", s)
    s = re.sub(r"\s+", " ", s).strip().rstrip(" .")
    if len(s) > maxlen:
        s = s[:maxlen].rstrip(" .")
    if not s:
        s = fallback
    if s.split(".")[0].upper() in _RESERVED_NAMES:
        s = "_" + s
    return s


def _pick_questions(obj):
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
    base = root / "exp" / "_browser"
    for fn in ("hands_on_latest.json", "hands_on_questions.json"):
        p = base / fn
        if not p.is_file():
            continue
        try:
            obj = json.loads(p.read_text(encoding="utf-8-sig"))
        except Exception as e:
            print(f"  [!] 题单解析失败 {p}: {e}", file=sys.stderr)
            continue
        names = {}
        for item in _pick_questions(obj):
            if not isinstance(item, dict):
                continue
            # 严格按 question_id 精确匹配；禁止任何下标/顺序推断（与 wp-package.py 同源逻辑）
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
            nm = item.get("question_name") or item.get("name") or item.get("title")
            nm = str(nm).strip() if nm else ""
            if key in names and names[key] != nm:
                if not names[key] and nm:
                    names[key] = nm
                    continue
                print(f"  [!] 题单里 question_id={key} 重复且题名不一致"
                      f"（{names[key]!r} vs {nm!r}）—— 保留第一条", file=sys.stderr)
                continue
            names[key] = nm
        if names:
            if len(names) <= 15:  # 题少时打印 qid -> 题名 对照
                for k, v in sorted(names.items(), key=lambda kv: (len(kv[0]), kv[0])):
                    print(f"        题名 {k} -> {v or '(空，回退用题号)'}")
            return names
    return {}


# --------------------------------------------------------------------------- #
# markdown -> html（自带极小实现，不依赖第三方库）
# --------------------------------------------------------------------------- #

_HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})\s*([\w +\-.#]*)\s*$")
_UL_RE = re.compile(r"^(\s*)([-*+])\s+(.*)$")
_OL_RE = re.compile(r"^(\s*)(\d{1,3})[.)]\s+(.*)$")
_QUOTE_RE = re.compile(r"^\s{0,3}>\s?(.*)$")
_HR_RE = re.compile(r"^\s{0,3}([-*_])(\s*\1){2,}\s*$")
_IMG_RE = re.compile(r"^\s*!\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)\s*$")
_TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$")
_INLINE_RE = re.compile(
    r"(\*\*.+?\*\*|__.+?__|\*[^*\n]+?\*|`[^`\n]+?`"
    r"|!\[[^\]]*\]\([^)\s]+\)|\[[^\]]*\]\([^)\s]+\))"
)


def _inline(text):
    out = []
    for tok in _INLINE_RE.split(text):
        if not tok:
            continue
        esc = html_mod.escape
        if tok.startswith("**") and tok.endswith("**") and len(tok) > 4:
            out.append(f"<strong>{esc(tok[2:-2])}</strong>")
        elif tok.startswith("__") and tok.endswith("__") and len(tok) > 4:
            out.append(f"<strong>{esc(tok[2:-2])}</strong>")
        elif tok.startswith("`") and tok.endswith("`") and len(tok) > 2:
            out.append(f"<code>{esc(tok[1:-1])}</code>")
        elif tok.startswith("*") and tok.endswith("*") and len(tok) > 2:
            out.append(f"<em>{esc(tok[1:-1])}</em>")
        elif tok.startswith("!["):
            alt = tok[2:tok.index("]")]
            src = tok[tok.index("](") + 2:-1]
            out.append(f'<span class="img-ph">[图片：{esc(alt or src)}]</span>')
        elif tok.startswith("["):
            label, _, rest = tok[1:].partition("](")
            url = rest.rstrip(")")
            out.append(f'<a href="{esc(url)}">{esc(label)}</a>')
        else:
            out.append(esc(tok))
    return "".join(out)


def _split_row(line):
    raw = line.strip()
    if raw.startswith("|"):
        raw = raw[1:]
    if raw.endswith("|"):
        raw = raw[:-1]
    raw = raw.replace("\\|", "\x00")
    return [c.replace("\x00", "|").strip() for c in raw.split("|")]


def markdown_to_html_fragment(md_text):
    text = md_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    out, i, n = [], 0, len(lines)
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
            i += 1
            cls = f' class="lang-{html_mod.escape(lang)}"' if lang else ""
            out.append(f"<pre{cls}><code>{html_mod.escape(chr(10).join(buf))}</code></pre>")
            continue

        m = _HEADING_RE.match(line)
        if m:
            lv = len(m.group(1))
            out.append(f"<h{lv}>{_inline(m.group(2).strip())}</h{lv}>")
            i += 1
            continue

        if _HR_RE.match(line):
            out.append("<hr>")
            i += 1
            continue

        if "|" in line and i + 1 < n and _TABLE_SEP_RE.match(lines[i + 1]) and "|" in lines[i + 1]:
            raw = [line]
            i += 2
            while i < n and "|" in lines[i] and lines[i].strip():
                raw.append(lines[i])
                i += 1
            rows = [_split_row(r) for r in raw]
            ncol = max(len(r) for r in rows)
            t = ["<table>"]
            for ri, row in enumerate(rows):
                tag = "th" if ri == 0 else "td"
                t.append("<tr>" + "".join(
                    f"<{tag}>{_inline(row[ci] if ci < len(row) else '')}</{tag}>"
                    for ci in range(ncol)) + "</tr>")
            t.append("</table>")
            out.append("".join(t))
            continue

        m = _IMG_RE.match(line)
        if m:
            out.append(f'<p class="img-ph">[图片：{html_mod.escape(m.group(1) or m.group(2))}]</p>')
            i += 1
            continue

        m = _QUOTE_RE.match(line)
        if m:
            buf = [m.group(1)]
            i += 1
            while i < n and _QUOTE_RE.match(lines[i]):
                buf.append(_QUOTE_RE.match(lines[i]).group(1))
                i += 1
            out.append("<blockquote>" + _inline(" ".join(x for x in buf if x.strip())) + "</blockquote>")
            continue

        m = _UL_RE.match(line)
        if m:
            out.append(f"<ul><li>{_inline(m.group(3).strip())}</li></ul>")
            i += 1
            continue

        m = _OL_RE.match(line)
        if m:
            out.append(f"<ol><li>{_inline(m.group(3).strip())}</li></ol>")
            i += 1
            continue

        if not line.strip():
            i += 1
            continue

        buf = [line.strip()]
        i += 1
        while i < n and lines[i].strip() and not (
            _HEADING_RE.match(lines[i]) or _FENCE_RE.match(lines[i]) or _UL_RE.match(lines[i])
            or _OL_RE.match(lines[i]) or _QUOTE_RE.match(lines[i]) or _HR_RE.match(lines[i])
            or _IMG_RE.match(lines[i])
        ):
            buf.append(lines[i].strip())
            i += 1
        out.append(f"<p>{_inline(' '.join(buf))}</p>")
    # 注：相邻 <ul>/<ol> 不会合并成一个列表，视觉上等价（每个 li 独立一行）
    return "\n".join(out)


HTML_TEMPLATE = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  @page {{ size: A4; margin: 18mm 15mm 16mm 15mm; }}
  html {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
  body {{ font-family: "Microsoft YaHei", "Segoe UI", "PingFang SC", sans-serif;
         font-size: 10.5pt; line-height: 1.65; color: #111; word-wrap: break-word; }}
  h1 {{ font-size: 19pt; border-bottom: 2px solid #333; padding-bottom: 4px; }}
  h2 {{ font-size: 15pt; border-bottom: 1px solid #bbb; padding-bottom: 2px; margin-top: 1.1em; }}
  h3 {{ font-size: 12.5pt; margin-top: 1em; }}
  h4, h5, h6 {{ font-size: 11pt; }}
  p {{ margin: 0.45em 0; text-align: justify; }}
  code {{ font-family: Consolas, "Courier New", monospace; font-size: 9.5pt;
         background: #f2f2f2; padding: 0 2px; border-radius: 2px; }}
  pre {{ background: #f7f7f7; border: 1px solid #ddd; border-left: 3px solid #888;
        padding: 7px 9px; margin: 0.6em 0; overflow-wrap: anywhere; }}
  pre code {{ background: none; font-size: 9pt; white-space: pre-wrap; word-break: break-all; }}
  table {{ border-collapse: collapse; width: 100%; margin: 0.7em 0; font-size: 9.5pt; }}
  th, td {{ border: 1px solid #999; padding: 3px 6px; text-align: left;
           word-break: break-word; vertical-align: top; }}
  th {{ background: #eee; }}
  blockquote {{ margin: 0.6em 0; padding: 4px 10px; border-left: 3px solid #bbb;
               color: #444; background: #fafafa; }}
  a {{ color: #0645ad; text-decoration: none; overflow-wrap: anywhere; }}
  hr {{ border: none; border-top: 1px solid #bbb; margin: 1em 0; }}
  img {{ max-width: 100%; }}
  .img-ph {{ color: #666; font-style: italic; }}
  ul, ol {{ margin: 0.3em 0 0.3em 1.5em; }}
</style></head>
<body>
{fragment}
</body></html>
"""


# --------------------------------------------------------------------------- #
# Chrome 探测与调用
# --------------------------------------------------------------------------- #

def candidate_chrome_paths():
    cands = []
    for env in ("CHROME_PATH", "CHROME_BIN", "GOOGLE_CHROME_SHIM",
                "PUPPETEER_EXECUTABLE_PATH", "WP_CHROME"):
        v = os.environ.get(env)
        if v:
            cands.append(v)

    # 注册表 App Paths（Windows 上最准）
    if os.name == "nt":
        try:
            import winreg
            for hive, sub in (
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe"),
                (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe"),
                (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe"),
            ):
                try:
                    with winreg.OpenKey(hive, sub) as k:
                        cands.append(winreg.QueryValueEx(k, None)[0])
                except Exception:
                    pass
        except Exception:
            pass

    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    local = os.environ.get("LOCALAPPDATA", "")
    rel = [
        r"Google\Chrome\Application\chrome.exe",
        r"Google\Chrome Beta\Application\chrome.exe",
        r"Google\Chrome Dev\Application\chrome.exe",
        r"Chromium\Application\chrome.exe",
        r"Microsoft\Edge\Application\msedge.exe",
        r"BraveSoftware\Brave-Browser\Application\brave.exe",
        r"Vivaldi\Application\vivaldi.exe",
    ]
    for base in (pf, pf86, local):
        if not base:
            continue
        for r in rel:
            cands.append(os.path.join(base, r))

    # 非 Windows / 兜底
    for exe in ("google-chrome", "google-chrome-stable", "chrome", "chrome.exe",
                "chromium", "chromium-browser", "msedge", "msedge.exe"):
        w = shutil.which(exe)
        if w:
            cands.append(w)
    return cands


def find_chrome():
    tried = []
    for c in candidate_chrome_paths():
        if not c:
            continue
        p = Path(c)
        tried.append(str(p))
        if p.is_file():
            return p, tried
    return None, tried


def chrome_convert(chrome: Path, html_path: Path, pdf_path: Path, timeout=180):
    """跑一次 Chrome headless；返回 (ok, 说明)。先试 --headless=new，失败退 --headless。"""
    udir = tempfile.mkdtemp(prefix="wp-pdf-profile-")
    url = html_path.resolve().as_uri()
    attempts = []
    for headless in ("--headless=new", "--headless"):
        if pdf_path.exists():
            pdf_path.unlink()
        cmd = [
            str(chrome), headless,
            "--disable-gpu", "--no-sandbox", "--disable-extensions",
            "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check",
            "--disable-crash-reporter", "--disable-features=Translate,BackForwardCache",
            "--run-all-compositor-stages-before-draw",
            "--virtual-time-budget=15000",
            "--no-pdf-header-footer",
            f"--user-data-dir={udir}",
            f"--print-to-pdf={pdf_path}",
            url,
        ]
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=timeout)
            rc, err = r.returncode, (r.stderr or b"").decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            rc, err = -1, f"timeout {timeout}s"
        except Exception as e:
            rc, err = -2, str(e)
        ok = pdf_path.is_file() and pdf_path.stat().st_size > 0
        if ok:
            head = pdf_path.read_bytes()[:5]
            ok = head.startswith(b"%PDF")
            if not ok:
                err += f" | 输出不是 PDF（头 {head!r}）"
        attempts.append((headless, rc, err.strip()[-300:]))
        if ok:
            shutil.rmtree(udir, ignore_errors=True)
            return True, attempts
    shutil.rmtree(udir, ignore_errors=True)
    return False, attempts


def parse_ids(value):
    if not value:
        return None
    ids = {x.strip() for x in re.split(r"[,\s]+", str(value)) if x.strip()}
    return ids or None


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="CTF WP 的 PDF 生成器：md -> HTML -> Chrome headless --print-to-pdf")
    ap.add_argument("--root", required=True, help="比赛工作区（含 exp/_browser/wps）")
    ap.add_argument("--out", required=True, help="PDF 输出目录")
    ap.add_argument("--pick", default=None, help="只转这些题号，逗号分隔，如 383,384")
    ap.add_argument("--timeout", type=int, default=180, help="单个 PDF 的超时秒数（默认 180）")
    args = ap.parse_args(argv)

    root = Path(args.root).expanduser().resolve()
    out_dir = Path(args.out).expanduser().resolve()
    pick = parse_ids(args.pick)
    wps_dir = root / "exp" / "_browser" / "wps"

    if not root.is_dir():
        print(f"[X] --root 不是目录：{root}", file=sys.stderr)
        return 2
    if not wps_dir.is_dir():
        print(f"[X] 找不到 WP 目录：{wps_dir}", file=sys.stderr)
        return 2

    print(f"[i] root = {root}")
    print(f"[i] out  = {out_dir}")

    chrome, tried = find_chrome()
    if not chrome:
        print("[X] 探测不到 Chrome/Edge 可执行文件。已尝试：", file=sys.stderr)
        for t in tried:
            print(f"      - {t}", file=sys.stderr)
        print("    请设环境变量 CHROME_PATH=<chrome.exe 全路径> 后重跑。", file=sys.stderr)
        return 3
    print(f"[i] Chrome = {chrome}")

    names = load_question_names(root)
    out_dir.mkdir(parents=True, exist_ok=True)

    md_files = sorted(wps_dir.glob("*.md"), key=lambda p: (len(p.stem), p.stem))
    todo, skipped = [], []
    for p in md_files:
        stem = p.stem.strip()
        if not NUMERIC_RE.match(stem):
            skipped.append(p.name)  # 394_申诉材料.md 这类，直接跳过，绝不尝试解析
            continue
        if pick is not None and stem not in pick:
            continue
        todo.append((stem, p))

    if skipped:
        print(f"[i] 跳过 {len(skipped)} 个非纯数字文件名的 md（不是题目）：")
        for s in skipped:
            print(f"      - {s}")
    if pick:
        have = {q for q, _ in todo}
        for miss in sorted(pick - have):
            print(f"  [!] --pick 里的 {miss} 没有对应 md：{wps_dir / (miss + '.md')}", file=sys.stderr)
    if not todo:
        print(f"[X] 没有可转换的题目 md（数字命名）：{wps_dir}", file=sys.stderr)
        return 1

    ok = fail = 0
    tmp_root = Path(tempfile.mkdtemp(prefix="wp-pdf-html-"))
    try:
        for qid, md_path in todo:
            nm = (names.get(qid) or "").strip()
            pdf_name = sanitize_filename(f"{qid}_{nm}" if nm else qid, fallback=qid) + ".pdf"
            pdf_path = out_dir / pdf_name
            t0 = time.time()
            try:
                md_text = md_path.read_text(encoding="utf-8-sig", errors="replace")
            except Exception as e:
                print(f"  [X] {qid} 读取失败：{e}", file=sys.stderr)
                fail += 1
                continue
            title = f"{qid} {nm}".strip()
            frag = markdown_to_html_fragment(md_text)
            html_path = tmp_root / f"{qid}.html"
            html_path.write_text(
                HTML_TEMPLATE.format(title=html_mod.escape(title), fragment=frag),
                encoding="utf-8", newline="\n")
            good, attempts = chrome_convert(chrome, html_path, pdf_path, timeout=args.timeout)
            dt = time.time() - t0
            if good:
                ok += 1
                print(f"  [OK] {qid} -> {pdf_name}（{pdf_path.stat().st_size / 1024:.0f} KB, {dt:.1f}s）")
            else:
                fail += 1
                print(f"  [X] {qid} PDF 生成失败（{dt:.1f}s）", file=sys.stderr)
                for headless, rc, err in attempts:
                    print(f"        {headless} rc={rc} {err}", file=sys.stderr)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    print(f"\n[✓] PDF 成功 {ok} ｜ 失败 {fail} ｜ 跳过（非数字名）{len(skipped)} ｜ 输出 {out_dir}")
    print(f"    生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    return 0 if ok > 0 and fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
