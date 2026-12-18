"""Diagnostic guest only. Consume the compositor's F11 signal."""
import socket
import time
from pathlib import Path

flag = Path("/run/velox-display/test-pressure")
while True:
    time.sleep(0.2)
    if flag.exists():
        flag.unlink()
        with socket.socket(socket.AF_UNIX) as peer:
            peer.settimeout(5)
            peer.connect("/run/velox-tasks/control")
            peer.sendall(b"T2 pressure\n")
            print("M7 trim",peer.recv(128).decode().strip(),flush=True)
