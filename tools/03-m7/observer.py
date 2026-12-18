"""Diagnostic VM only. A new owner record triggers a fixed set of assertions, never guest commands."""
import json
import os
import signal
from pathlib import Path
import socket
import subprocess
import time


unit = "velox-packages.service"

def exchange(endpoint, request):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(5)
        stream.connect(endpoint)
        stream.sendall(request + b"\n")
        return stream.makefile("rb").readline()

def rpc(epoch, op, **params):
    data = dict(epoch=epoch, sid="controlled", op=op, params=params)
    return json.loads(exchange("/run/vapp/data", json.dumps(data).encode()))

def main_pid():
    return int(subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", unit]))

def check(previous):
    listing = exchange("/run/velox-tasks/control", b"T2 list").decode().split()
    epoch, = [int(s.split(":")[1]) for s in listing if s.startswith("3:") and s.endswith(":Front")]
    active = Path(Path("/run/vapp/active").read_text())
    state = json.loads(Path("/srv/state").read_bytes().split(b"\n",1)[1])
    assert len(state["apps"]) == 2
    foreign = None
    for app in state["apps"].values():
        path = Path("/srv/g"+str(app["generation"]))
        private = path/"private"
        for uid in (61008,61009):
            pid = os.fork()
            if not pid:
                os.setgroups([])
                os.setgid(uid)
                os.setuid(uid)
                try:
                    os.listdir(private)
                except PermissionError:
                    os._exit(0)
                os._exit(1)
            assert os.waitpid(pid,0)[1] == 0
        if path != active and (private/"index").exists():
            records = json.loads((private/"index").read_bytes().split(b"\n",1)[1])["records"]
            foreign = records["owner"]["attachments"][0]["attachmentId"]
    before = main_pid()
    assert before>1
    # An explicit unit stop drops RuntimeDirectory and therefore the active
    # installation. Exercise Restart=on-failure, including the outage itself.
    assert Path("/etc/velox-notes-test").is_file()
    assert Path(f"/proc/{before}/exe").samefile("/usr/lib/velox/vappd")
    os.kill(before,signal.SIGKILL)
    for _ in range(100):
        if not Path(f"/proc/{before}").exists():
            break
        time.sleep(.01)
    assert not Path(f"/proc/{before}").exists()
    try:
        rpc(epoch,"check")
    except (ConnectionRefusedError,FileNotFoundError):
        pass
    else:
        raise AssertionError("endpoint remained live")

    for _ in range(100):
        try:
            result=rpc(epoch,"check")
            assert result.get("ok")=={"handles":[],"pending":False},result.get("error")
            break
        except (ConnectionRefusedError,FileNotFoundError):
            time.sleep(.1)
    else:
        raise TimeoutError("data service")
    assert main_pid() not in (0,before)
    if previous:
        assert previous!=epoch and foreign
        assert rpc(previous,"storage.get",key="owner")["error"]=="NOT_FOREGROUND"
        assert rpc(epoch,"files.read",attachmentId=foreign,offset=0,length=1)["error"]=="EXPIRED"
        print("PAIR directory epoch foreign-blob restart PASS",flush=True)
    else:
        print("PAIR seed restart PASS",flush=True)
    return epoch

previous = None
seen = set()
while True:
    time.sleep(.2)
    try:
        folder = Path("/run/vapp/active").read_text()
        index = Path(folder)/"private/index"
        records = json.loads(index.read_bytes().split(b"\n",1)[1])["records"]
    except FileNotFoundError:
        continue
    key = (folder,records["owner"]["revision"])
    if key not in seen:
        seen.add(key)
        time.sleep(3)
        previous = check(previous)
