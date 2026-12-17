"""Black-box B4 verification using the emulated monitor and physical input bus."""
import json
import os
from pathlib import Path
import socket
import time

output = Path(os.environ.get("VELOX_PROOF", "/proof"))
control = socket.socket(socket.AF_UNIX)
control.settimeout(10)
control.connect(os.environ["VELOX_QMP"])
stream = control.makefile("rb")
if "QMP" not in json.loads(stream.readline()):
    raise RuntimeError("missing QMP greeting")


def command(name, **args):
    message = {"execute": name, "arguments": args}
    control.sendall(json.dumps(message).encode() + b"\n")
    while True:
        reply = json.loads(stream.readline())
        if "error" in reply:
            raise RuntimeError(reply)
        if "return" in reply:
            return reply["return"]


def capture(name, x, y, color, seconds=22):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        time.sleep(0.4)
        command("screendump", filename="/work/check.ppm")
        data = Path("/work/check.ppm").read_bytes()
        if data.startswith(b"P6\n720 1440\n255\n"):
            offset = len(data) - 720 * 1440 * 3 + (720*y+x)*3
            last = data[offset:offset+3].hex()
            if last == color:
                command("screendump", filename=str(output / (name+".png")), format="png")
                print(f"VELOX-M3 frame={name} mode=720x1440 pixel={x},{y} rgb={last}", flush=True)
                return data[-720*1440*3:]
    (output / "failed.ppm").write_bytes(data)
    raise RuntimeError(f"{name}: {last} != {color}, {data[:18]!r}")


def key(code):
    command("send-key", keys=[{"type": "qcode", "data": code}], **{"hold-time": 80})
    time.sleep(0.25)


def click(x, y):
    axes = [{"type": "abs", "data": {"axis": axis, "value": int(32767*pos/length)}}
            for axis, pos, length in [("x", x, 719), ("y", y, 1439)]]
    command("input-send-event", events=axes)
    time.sleep(0.2)
    for down in (True, False):
        command("input-send-event", events=[{"type": "btn", "data": {"down": down, "button": "left"}}])
        time.sleep(0.15)


command("qmp_capabilities")
deadline = time.monotonic() + 125
while b"desktop page=Locked" not in Path("/work/serial.log").read_bytes():
    if time.monotonic() > deadline:
        raise TimeoutError("desktop did not reach lock screen")
    time.sleep(0.5)
capture("lock", 175, 1250, "005bb8")
key("ret")
home = capture("home", 360, 1170, "ffffff")
key("esc")
capture("relocked", 175, 1250, "005bb8")
click(360, 1268)
capture("pointer", 360, 1170, "ffffff")
click(442, 1226)
capture("system", 128, 800, "ffffff")
key("esc")
sample = (800 * 720 + 128) * 3
capture("back", 128, 800, home[sample:sample+3].hex())
click(278, 1226)
capture("night", 360, 1170, "1b222a")
key("f12")
