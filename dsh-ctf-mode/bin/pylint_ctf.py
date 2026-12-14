"""pylint_ctf.py —— 跑脚本前的 5 秒体检（专抓 2026-10-16 那场反复犯的低级错）

抓这几类（都是当场真炸过的）：
  1. `io.path.` / `from io import path` —— 本场犯了 3 次（应为 os.path / pathlib）
  2. 语法错误（compile 直接报）
  3. Windows 控制台中文乱码风险：脚本 print 中文但没设 PYTHONIOENCODING /
     sys.stdout.reconfigure —— 本场见过 GBK 打印崩
  4. 大输出不落盘：脚本里有 print 循环却完全不写文件（提醒，不拦截）
  5. 背靠背写共享内存/文件后立刻读（TOCTOU 载荷的老坑）——只提醒

用法：
    python pylint_ctf.py <脚本.py> [...]
退出码：0 通过（可能有 warning）；1 有 error（ctf-run 会拒绝执行，除非 -Force）
"""
import ast
import io
import re
import sys

ERRORS, WARNS = [], []


def check(path):
    src = open(path, encoding="utf-8-sig", errors="replace").read()
    try:
        tree = ast.parse(src, filename=path)
    except SyntaxError as e:
        ERRORS.append("%s:%s 语法错误: %s" % (path, e.lineno, e.msg))
        return

    # 1) io.path.*
    for m in re.finditer(r"\bio\.path\b", src):
        line = src[:m.start()].count("\n") + 1
        ERRORS.append("%s:%d 用了 io.path（io 模块没有 path）→ 改 os.path 或 pathlib.Path" % (path, line))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "io":
            for a in node.names:
                if a.name == "path":
                    ERRORS.append("%s:%d from io import path → 应为 os.path" % (path, node.lineno))

    # 2) 中文输出没设编码
    has_cjk = re.search(r"[\u4e00-\u9fff]", src) is not None
    prints_cjk = any(isinstance(n, ast.Call) and getattr(n.func, "id", "") == "print" and
                     any(isinstance(a, ast.Constant) and isinstance(a.value, str) and
                         re.search(r"[\u4e00-\u9fff]", a.value) for a in n.args)
                     for n in ast.walk(tree))
    sets_utf8 = ("PYTHONIOENCODING" in src or "reconfigure(encoding" in src
                 or "sys.stdout.reconfigure" in src or "encoding='utf-8'" in src
                 or 'encoding="utf-8"' in src)
    if has_cjk and (
            any(isinstance(n, ast.Call) and getattr(n.func, "id", "") == "print" for n in ast.walk(tree))
            and not sets_utf8):
        WARNS.append("%s 有中文 print 但没设 UTF-8（建议顶部 sys.stdout.reconfigure(encoding='utf-8')）" % path)

    # 3) 完全不落盘
    if "open(" not in src and "write_text" not in src and "json.dump" not in src:
        WARNS.append("%s 不写任何文件（原始回显建议落盘，别只留在终端）" % path)

    # 4) 背靠背写 + 读（TOCTOU 场景）
    if re.search(r"\.write\(|store|memcpy", src) and re.search(r"time\.sleep\(0\)|sleep\(0\.0*[0-9]?\)", src):
        WARNS.append("%s 出现 sleep(0) 之类零延时（TOCTOU 载荷要注意 store buffer 合并）" % path)


def main():
    files = [a for a in sys.argv[1:] if not a.startswith("-")]
    if not files:
        print("用法: python pylint_ctf.py <脚本.py> [...]")
        return 0
    for f in files:
        try:
            check(f)
        except FileNotFoundError:
            ERRORS.append("%s 不存在" % f)
    for e in ERRORS:
        print("[ERROR] " + e)
    for w in WARNS:
        print("[warn ] " + w)
    if not ERRORS:
        print("[ok] %d 个文件体检通过（warning %d 条，不拦）" % (len(files), len(WARNS)))
    return 1 if ERRORS else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())

