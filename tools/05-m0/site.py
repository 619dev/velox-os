"""Only fixed local fixtures, in a container with no external network."""
import socketserver, ssl, threading, struct, time
from pathlib import Path

class DNS(socketserver.StreamRequestHandler):
    def handle(self):
        n, = struct.unpack('!H', self.rfile.read(2))
        q = self.rfile.read(n)
        if q[12:] != b'\x05velox\x04test\0\0\1\0\1':
            return
        r = q[:2]+bytes.fromhex('81800001000100000000')+q[12:]+bytes.fromhex('c00c000100010000000100040a000264')
        self.wfile.write(struct.pack('!H',len(r))+r)

class Site(socketserver.StreamRequestHandler):
    def handle(self):
        for _ in range(2):
            request = self.rfile.readline(256)
            assert self.rfile.readline(256)==b'Host: velox.test\r\n'
            assert self.rfile.readline(256)==b'\r\n'
            ok = request.startswith(b'GET /ok ')
            body = b'Velox05!'*8192 if ok else b'error'
            status = b'200 OK' if ok else b'503 Unavailable'
            self.wfile.write(b'HTTP/1.1 '+status+b'\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('cert.pem','key.pem')
servers = []
for port, handler in [(8053,DNS),(8443,Site)]:
    server = socketserver.ThreadingTCPServer(('127.0.0.1',port),handler)
    if port == 8443:
        server.socket = ctx.wrap_socket(server.socket,server_side=True)
    servers.append(server)
    threading.Thread(target=server.serve_forever,daemon=True).start()
Path('ready').touch()
while True:
    time.sleep(60)
