import json
import os
import socket
import sys
import time
from pathlib import Path


def command(name, **kw):
    sock.sendall(json.dumps(dict(execute=name, arguments=kw)).encode() + b"\n")
    while True:
        r = json.loads(stream.readline())
        if "return" in r:
            return r["return"]
        if "error" in r:
            raise RuntimeError(r)


sock = socket.socket(socket.AF_UNIX)
while not Path("/work/qmp").exists():
    os.kill(int(sys.argv[1]), 0)
    time.sleep(0.1)
sock.connect("/work/qmp")
stream = sock.makefile("rb")
stream.readline()
command("qmp_capabilities")
proof = Path("/proof")
slot = 1
while True:
    data = (proof / "serial.log").read_text(errors="replace")
    if "reboot: Power down" in data or "M0 COMPLETE" in data:
        break
    if f"M0 FRAME {slot} " in data:
        time.sleep(2)
        command("screendump", filename=f"/proof/{slot}-ready.png", format="png")
        command(
            "input-send-event",
            events=[
                dict(type="abs", data=dict(axis=a, value=v))
                for a, v in [("x", 13000), ("y", 6000)]
            ],
        )
        time.sleep(0.35)
        for down in (True, False):
            command(
                "input-send-event",
                events=[dict(type="btn", data=dict(button="left", down=down))],
            )
            time.sleep(0.35)
        for k in ["n", "i", "h", "a", "o", "spc", "ret"]:
            command(
                "send-key", keys=[{"type": "qcode", "data": k}], **{"hold-time": 60}
            )
            time.sleep(0.35)
        time.sleep(1.3)
        command("screendump", filename=f"/proof/{slot}-edit.png", format="png")
        print("keys", slot)
        slot += 1
    if slot > 1 and f"M0 GAP {slot - 1} " in data:
        settled = proof / f"{slot - 1}-settled.png"
        if not settled.exists():
            command("screendump", filename=str(settled), format="png")
    if not Path("/work/qmp").exists():
        break
    time.sleep(0.15)
