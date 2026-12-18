"""Fault-lab only. Issue the normal desktop control request during capture."""
import json
import os
from pathlib import Path
import socket
import time

pause = Path("/run/pause")
event = Path("/run/capturing")
assert Path("/etc/velox-notes-test").is_file()
pause.touch()
for index in range(1,11):
    while not event.exists():
        time.sleep(.005)
    active = Path("/run/vapp/active").read_text()
    generation = int(Path(active).name[1:])
    event.unlink()
    pid = os.fork()
    if pid==0:
        os.setgroups([])
        os.setgid(61002)
        os.setuid(61002)
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(5)
            sock.connect("/run/vapp/control")
            sock.sendall(f"revoke org.example.notes {generation}\n".encode())
            reply=json.loads(sock.makefile("rb").readline())
            assert "error" not in reply and not reply["apps"][0]["active"]
        os._exit(0)
    assert os.waitpid(pid,0)[1]==0
    print("CUT revoked",index,flush=True)
pause.unlink()
