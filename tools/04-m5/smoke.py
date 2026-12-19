import socket
import sys
import time
from pathlib import Path

d = Path("out/04m5") / sys.argv[1]
with socket.create_connection(("127.0.0.1", 6425)) as s:
    key = (d / "keys").read_text().splitlines()[0]
    s.sendall(("PAIR wrong\n1 1 0 0 9 78 1 2\n").encode())
    time.sleep(1)
    s.sendall(("PAIR " + key + "\n").encode())
    start = time.monotonic()
    for i in range(1, 1001):
        s.sendall(f"{i} {i * 40000000} 0 0 9 78 1 2\n".encode())
        if i == 50:
            (d / "control").write_text("allow")
        time.sleep(max(0, start + i * 0.04 - time.monotonic()))
    s.sendall(("STOP\nPAIR " + key + "\n").encode())
