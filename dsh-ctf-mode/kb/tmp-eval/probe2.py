import urllib.request, urllib.parse
T="http://211.103.180.146:34520/"
def req(url, ua=None, method="GET", data=None):
    r=urllib.request.Request(url, method=method, data=data)
    if ua: r.add_header("User-Agent", ua)
    try:
        resp=urllib.request.urlopen(r, timeout=15)
        return resp.status, resp.read()
    except Exception as e:
        return "ERR", repr(e).encode()
cases=[
 ("a","a",None),
 ("abc123","abc123",None),
 ("no-cmd-param",None,None),
 ("cmd-empty","",None),
 ("a-normal-UA","a","Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
 ("a-curl-UA","a","curl/8.0"),
]
for name,val,ua in cases:
    url=T if val is None else T+"?cmd="+urllib.parse.quote(val, safe='')
    st,body=req(url, ua=ua)
    tail=body.split(b"?>")[-1] if b"?>" in body else body[-40:]
    print(f"[{name}] status={st} len={len(body)} tail={tail!r} tailhex={tail.hex()}")
print("--- POST body ---")
st,body=req(T, ua="a", method="POST", data=b"cmd=a")
print(f"[POST] status={st} len={len(body)} tail={body.split(b'?>')[-1]!r}")
