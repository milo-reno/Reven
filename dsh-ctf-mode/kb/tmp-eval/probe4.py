import socket, urllib.parse

def raw(req_bytes, host="211.103.180.146", port=34520, timeout=15):
    s=socket.create_connection((host,port), timeout=timeout)
    s.sendall(req_bytes)
    data=b""
    try:
        while True:
            c=s.recv(65536)
            if not c: break
            data+=c
    except Exception:
        pass
    s.close()
    return data

def get(path):
    req=(f"GET {path} HTTP/1.1\r\nHost: 211.103.180.146:34520\r\n"
         "Connection: close\r\n\r\n").encode()
    d=raw(req)
    if b"\r\n\r\n" in d:
        head,_,body=d.partition(b"\r\n\r\n")
        return head.split(b"\r\n")[0].decode(), body
    return d[:80].decode('latin1'), b""

print("=== same URL twice (cache test: fresh value 'zz9') ===")
for i in (1,2):
    st,b=get("/?cmd=zz9")
    print(f"  #{i} {st} len={len(b)} tail={b.split(b'?>')[-1]!r}")

print("=== raw socket, literal ? in value ===")
for v in ["a?b","a>b","<?","?>","q?","1?2"]:
    st,b=get("/?cmd="+v)
    print(f"  cmd={v!r:6} {st} len={len(b)} tail={b.split(b'?>')[-1][:24]!r}")

print("=== single chars ===")
for v in ["?","!",">","<","-","_"]:
    st,b=get("/?cmd="+urllib.parse.quote(v,safe=''))
    print(f"  cmd={v!r:4} {st} len={len(b)} tail={b.split(b'?>')[-1][:24]!r}")

print("=== HTTP/1.0 no-Host, and the exact argv-style payload ===")
d=raw(b"GET /?cmd=abc HTTP/1.0\r\n\r\n")
print("  http1.0:", d.split(b"?>")[-1][:30])
d=raw(b"GET /?cmd=a HTTP/1.1\r\nHost: 211.103.180.146:34520\r\nUser-Agent: curl/8.9.1\r\nAccept: */*\r\n\r\n")
print("  curl-ish:", d.split(b"?>")[-1][:30])
