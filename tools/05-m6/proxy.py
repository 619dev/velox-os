"""Connect stdin/stdout of this isolated container to its sole diagnostic UART."""

import socket
import sys
import select

with socket.socket(socket.AF_UNIX) as s:
    s.connect("/work/phone")
    while True:
        for src in select.select([s, sys.stdin.buffer], [], [])[0]:
            data = s.recv(65536) if src is s else src.read1(65536)
            if not data:
                sys.exit()
            if src is s:
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
            else:
                s.sendall(data)
