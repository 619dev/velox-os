"""One local QEMU guestfwd socket. No upstream or forwarding."""
import socket
import ssl
import sys
import time
import hashlib

def event(s):
    with open("/proof/site.log", "a") as log:
        print(s, file=log)

port = int(sys.argv[1])
s = socket.socket(fileno=0)
s.settimeout(8)
if port in (8053,8054):
    f = s.makefile("rb")
    q = f.read(int.from_bytes(f.read(2),"big"))
    assert q[12:] == b'\x05velox\x04test\0\0\1\0\1'
    if port == 8053:
        r = q[:2]+bytes.fromhex("81800001000100000000")+q[12:]+bytes.fromhex("c00c000100010000000100040a000264")
        event("dns")
    else:
        r = q[:2]+bytes.fromhex("81830001000000000000")+q[12:]
        event("nxdomain")
    s.sendall(len(r).to_bytes(2,"big")+r)
    sys.exit()

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
name = "/work/velox" if port == 8443 else "/work/wrong"
ctx.load_cert_chain(name+".pem",name+".key")
try:
    with ctx.wrap_socket(s,server_side=True) as conn:
        f = conn.makefile("rb")
        line = f.readline(512)
        if not line:
            sys.exit()
        event("request")
        assert port == 8443
        assert f.readline(512)==b"Host: velox.test:8443\r\n"
        assert f.readline(512)==b"Connection: close\r\n"
        assert f.readline(512)==b"\r\n"
        method,path,protocol=line.decode().split()
        assert method=="GET" and protocol=="HTTP/1.1"
        assert path in ("/ok","/limit","/redirect","/slow","/timeout")
        event(path[1:])
        body=b"Velox05!"*8192
        status=b"302 Found\r\nLocation: https://other.test/" if path=="/redirect" else b"200 OK"
        size=1048577 if path=="/limit" else len(body)
        conn.sendall(b"HTTP/1.1 "+status+b"\r\nContent-Type: application/octet-stream\r\nContent-Length: "+str(size).encode()+b"\r\n\r\n")
        if path in ("/slow","/timeout"):
            time.sleep(12 if path=="/timeout" else 2)
        if path not in ("/redirect","/limit"):
            conn.sendall(body)
            if path=="/ok":
                event("200 65536 "+hashlib.sha256(body).hexdigest())
except ssl.SSLError:
    if port==8444:
        event("badcert")
    else:
        raise
except (BrokenPipeError,ConnectionResetError):
    pass
