#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""sus-chal.py —— SUSCTF 一站式题面/附件/容器/提交工具（团队模式每人都用）

用法:
    python bin/sus-chal.py list                 # 题单 + 已解状态
    python bin/sus-chal.py brief <cid>          # 题面 + 附件清单 + 容器信息
    python bin/sus-chal.py pull <cid> [--dir D] # 下载全部附件到 <D>/<cid>/
    python bin/sus-chal.py env <cid>            # 容器配置（镜像/端口）
    python bin/sus-chal.py solved               # 已解列表
"""
import argparse
import io
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("CTF_ROOT") or os.getcwd()
BASE = "https://ctf.seusus.com"
GAME = 9
C = ssl.create_default_context(); C.check_hostname = False; C.verify_mode = ssl.CERT_NONE

TOKEN_CANDIDATES = [
    os.path.join(ROOT, "exp", "mcp-browser", ".token"),
    os.path.join(HERE, "..", "..", "dsh666", "exp", "mcp-browser", ".token"),
    os.path.join(HERE, "..", "exp", "mcp-browser", ".token"),
]


def tok():
    for p in TOKEN_CANDIDATES:
        p = os.path.abspath(p)
        if os.path.isfile(p):
            return io.open(p, encoding="utf-8").read().strip()
    raise SystemExit("✗ 找不到 token：exp/mcp-browser/.token")


TOK = tok()


def req(path, raw=False):
    r = urllib.request.Request(BASE + path)
    r.add_header("Authorization", "Bearer " + TOK)
    r.add_header("User-Agent", "Mozilla/5.0")
    try:
        with urllib.request.urlopen(r, context=C, timeout=40) as x:
            b = x.read()
            return b if raw else json.loads(b.decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return None
    except Exception:
        return None


def flat(x):
    o = []
    if isinstance(x, list):
        for i in x:
            o += flat(i)
    elif isinstance(x, dict):
        o.append(x)
    return o


def cmd_list():
    chals = flat(req("/api/game/%d/challenge" % GAME) or [])
    solved = {int(x.get("challenge_id") or 0) for x in flat(req("/api/game/%d/solve" % GAME) or [])}
    print("%-5s %-30s %-11s %-6s %s" % ("id", "题名", "模块", "分值", "状态"))
    for c in sorted(chals, key=lambda x: x.get("id", 0)):
        cid = int(c.get("id", 0))
        tags = [t.get("name") for t in (c.get("tag") or [])]
        print("%-5s %-30s %-11s %-6s %s" % (
            cid, (c.get("name") or "")[:28], "/".join(tags[:2]), c.get("score"),
            "已解" if cid in solved else "**未解**"))


def cmd_brief(cid):
    d = req("/api/game/%d/challenge/%d" % (GAME, cid)) or {}
    files = req("/api/game/%d/challenge/%d/file" % (GAME, cid)) or []
    env = req("/api/game/%d/challenge/%d/env" % (GAME, cid))
    print("=" * 70)
    print("cid=%s  name=%s  score=%s" % (cid, d.get("name"), d.get("score")))
    print("模块:", "/".join(t.get("name") for t in (d.get("tag") or [])))
    print("=" * 70)
    print(d.get("content") or "(无题面)")
    print("\n--- 附件 (%d) ---" % len(files))
    for f in files:
        print("  folder=%s  file=%s" % (f.get("folder"), f.get("file")))
    if env:
        print("\n--- 容器 ---")
        for im in (env.get("images") or []):
            print("  image=%s:%s  port=%s  service=%s" % (im.get("name"), im.get("tag"), im.get("port"), im.get("service_type")))
    print("\n提交: python %s/sus-submit.py %s \"<flag>\"" % (HERE.replace("\\", "/"), cid))


def cmd_pull(cid, outdir):
    files = req("/api/game/%d/challenge/%d/file" % (GAME, cid)) or []
    dst = os.path.join(outdir, str(cid))
    os.makedirs(dst, exist_ok=True)
    for f in files:
        folder, name = f.get("folder"), f.get("file")
        q = urllib.parse.urlencode({"folder": folder, "file": name})
        data = req("/api/game/%d/challenge/%d/file?%s" % (GAME, cid, q), raw=True)
        if not data:
            print("  ✗ 下载失败:", name); continue
        p = os.path.join(dst, os.path.basename(name))
        io.open(p, "wb").write(data)
        import hashlib
        print("  ✓ %-40s %8d B  sha256=%s" % (name, len(data), hashlib.sha256(data).hexdigest()[:16]))
    print("  目录:", dst)


def cmd_env(cid):
    print(json.dumps(req("/api/game/%d/challenge/%d/env" % (GAME, cid)), ensure_ascii=False, indent=1))


def cmd_solved():
    sv = flat(req("/api/game/%d/solve" % GAME) or [])
    for s in sorted(sv, key=lambda x: x.get("challenge_id") or 0):
        print("  cid=%-4s %-28s score=%s  solved=%s" % (
            s.get("challenge_id"), (s.get("challenge_name") or "")[:26], s.get("score"), s.get("solved")))


ap = argparse.ArgumentParser()
ap.add_argument("cmd", choices=["list", "brief", "pull", "env", "solved"])
ap.add_argument("cid", nargs="?", type=int)
ap.add_argument("--dir", default=os.path.join(ROOT, "exp"))
a = ap.parse_args()
if a.cmd == "list":
    cmd_list()
elif a.cmd == "solved":
    cmd_solved()
elif a.cmd == "brief":
    cmd_brief(a.cid)
elif a.cmd == "pull":
    cmd_pull(a.cid, a.dir)
elif a.cmd == "env":
    cmd_env(a.cid)
