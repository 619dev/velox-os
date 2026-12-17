"""Check fault recovery from outside the VM using QMP frames and serial evidence."""
import os
from pathlib import Path
import re
import time
from display import capture, command, key, output

def log():
    return Path("/work/serial.log").read_text(errors="replace")

def wait(marker, count=1, seconds=18):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if log().count(marker) >= count:
            return
        time.sleep(0.025)
    raise RuntimeError(marker)

def launch(tag):
    key("ret")
    capture(tag, 360, 348, "475569", digit="ffffff")
    key("ret")
    capture(tag + "-one", 360, 348, "005bb8", digit="15202b")

def home(tag):
    key("ret")
    capture(tag, 360, 1170, "ffffff")

def shield(service, number=1):
    wait("M5 inject=" + service, number)
    start = time.monotonic()
    baseline = log().count("M5 app input")
    last = "unavailable"
    retained = 0
    samples = 0
    while time.monotonic() - start < 8:
        try:
            command("screendump", filename="/work/protect.ppm")
        except RuntimeError:
            time.sleep(0.03)
            continue
        data = Path("/work/protect.ppm").read_bytes()
        if data.startswith(b"P6\n720 1440\n255\n"):
            rgb = data[-720*1440*3:]
            last = rgb[:3].hex()
            samples += 1
            if last == "f5f7fa":
                retained = time.monotonic() - start
            if last.startswith("0f14") and rgb == rgb[:3] * (720*1440):
                break
        time.sleep(0.035)
    else:
        raise RuntimeError(("shield", service, last))
    elapsed = time.monotonic() - start
    tag = f"{service}-{number}"
    command("screendump", filename=str(output / (tag + "-shield.png")), format="png")
    print(f"VELOX-M5 shield={tag} observed_ms={elapsed*1000:.0f} last_app_ms={retained*1000:.0f} samples={samples} rgb={last}")
    for _ in range(12):
        key("up")
    if log().count("M5 app input") != baseline:
        raise RuntimeError("input leaked to old app")
    if number < 3:
        capture(tag + "-locked", 175, 1250, "005bb8")
        wait("M5 locked " + service, number)
    else:
        wait("M5 limited")
        capture("limited", 360, 564, last)
    print(f"VELOX-M5 blocked={tag} keys=12 app_events=0")

home("home")
if os.environ["VELOX_FAULT"] == "shell":
    key("ret")
    capture("hang", 360, 348, "475569")
    key("f9")
    wait("M5 freeze UI")
    wait("M5 ui stalled")
    capture("responsive", 360, 1170, "ffffff")
    launch("crash")
    wait("M5 inject=crash")
    capture("recovered", 360, 1170, "ffffff")
    launch("restarted")
    wait("M5 stable")
    for i in range(1, 4):
        shield("desktop", i)
    if len(set(re.findall(r"M4 connected uid=61005 pid=(\d+)", log()))) != 3:
        raise RuntimeError("expected three application processes")
else:
    launch("display")
    shield("display")
    home("unlocked")
    launch("session")
    shield("session")
    if log().count("M3 protected output") < 3:
        raise RuntimeError("missing compositor protection")
