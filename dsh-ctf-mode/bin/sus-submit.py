#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""sus-submit.py —— SUSCTF 一键提交（抢血用，秒级）

用法:
    python bin/sus-submit.py <challenge_id> "<flag>"
    python bin/sus-submit.py 290 "flag{...}" --poll 20     # 提交后轮询评测结果最多 20 次

端点（从站点 bundle 挖出，实测结构）:
    POST /api/game/<game>/challenge/<cid>/submit   body {"content": "<flag>"}
    响应含 submission.status: pending(队列中) / solved(正确) / failed(错误)

退出码: 0 判对 | 2 判错 | 3 仍在评测 | 1 请求失败
"""
import argparse
import io
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("CTF_ROOT") or os.getcwd()
TOKEN_CANDIDATES = [
    os.path.join(ROOT, "exp", "mcp-browser", ".token"),
    os.path.join(HERE, "..", "..", "dsh666", "exp", "mcp-browser", ".token"),
]
BASE = "https://ctf.seusus.com"
GAME = 9
C = ssl.create_default_context(); C.check_hostname = False; C.verify_mode = ssl.CERT_NONE


def load_token():
    for p in TOKEN_CANDIDATES:
        p = os.path.abspath(p)
        if os.path.isfile(p):
            return io.open(p, encoding="utf-8").read().strip(), p
    raise SystemExit("✗ 找不到 token（exp/mcp-browser/.token）")


def post(path, payload):
    body = json.dumps(payload).encode("utf-8")
    r = urllib.request.Request(BASE + path, data=body, method="POST")
    r.add_header("Authorization", "Bearer " + TOK)
    r.add_header("Content-Type", "application/json")
    r.add_header("User-Agent", "Mozilla/5.0")
    try:
        with urllib.request.urlopen(r, context=C, timeout=30) as x:
            return x.status, x.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return -1, str(e)


def get(path):
    r = urllib.request.Request(BASE + path)
    r.add_header("Authorization", "Bearer " + TOK)
    r.add_header("User-Agent", "Mozilla/5.0")
    try:
        with urllib.request.urlopen(r, context=C, timeout=30) as x:
            return x.status, x.read().decode("utf-8", "replace")
    except Exception as e:
        return -1, str(e)


def judge_status(body):
    """真实响应形如 {id, challenge_id, content, solved: true|false|null, result}"""
    try:
        d = json.loads(body)
    except Exception:
        return None, body[:200]
    if isinstance(d, dict):
        sv = d.get("solved")
        if sv is True:
            return "solved", body[:300]
        if sv is False:
            return "failed", body[:300]
        r = d.get("result")
        if isinstance(r, str) and r.lower() in ("correct", "solved"):
            return "solved", body[:300]
        if isinstance(r, str) and r.lower() in ("wrong", "failed", "incorrect"):
            return "failed", body[:300]
        return "pending", body[:300]
    return None, body[:300]


ap = argparse.ArgumentParser()
ap.add_argument("cid", type=int)
ap.add_argument("flag")
ap.add_argument("--poll", type=int, default=20, help="评测轮询次数（默认 20，约 20 秒）")
a = ap.parse_args()

TOK, tokpath = load_token()
print("[1] 提交 cid=%d  flag=%s" % (a.cid, a.flag))
t0 = time.time()
code, body = post("/api/game/%d/challenge/%d/submit" % (GAME, a.cid), {"content": a.flag})
print("    -> HTTP %s  (%.2fs)" % (code, time.time() - t0))
st, snippet = judge_status(body)
print("    status=%r  body=%s" % (st, snippet))

if st in ("solved", "correct"):
    print("★★★ 判对！")
    sys.exit(0)
if st in ("failed", "wrong", "incorrect"):
    print("✗ 判错")
    sys.exit(2)

# pending 或解析不出 -> 回查 solve 列表
for i in range(a.poll):
    time.sleep(1.0)
    c2, b2 = get("/api/game/9/solve")
    if c2 == 200:
        try:
            d = json.loads(b2)
        except Exception:
            d = []
        flat = []

        def fl(x):
            if isinstance(x, list):
                for i2 in x:
                    fl(i2)
            elif isinstance(x, dict):
                flat.append(x)
        fl(d)
        for it in flat:
            cid = it.get("challenge_id") or it.get("cid") or it.get("id")
            if int(cid or 0) == a.cid:
                print("[2] ★★★ 已进入已解列表（第 %d 次轮询）%s" % (i + 1, it))
                sys.exit(0)
    print("    [轮询 %d/%d] 仍在评测…" % (i + 1, a.poll))
print("[3] 未确认判对，请到平台页面核对")
sys.exit(3)
