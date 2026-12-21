"""Exercise one fault at a time. Failed recovery is never counted."""

import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"05-m6"))
from control import Path, sys, log, issue, serial, device, pair, until, time
import subprocess
import os

adb = Path.home() / "Library/Android/sdk/platform-tools/adb"


def stop_client():
    assert (
        subprocess.check_output(
            [adb, "-d", "shell", "getprop", "ro.product.model"], text=True
        ).strip()
        == "PJD110"
    )
    subprocess.run(
        [adb, "-d", "shell", "am", "force-stop", "org.velox.medialab"],
        check=True,
        timeout=6,
    )


def attempt(kind, fault):
    pair(kind)
    issue("restart")
    if kind == "network":
        issue("audio")
        issue("stop")
    elif kind == "camera":
        issue("camera")
    e = log(device).split("PAIR ")[-1].split()[0]
    begin = len(log(serial))
    if kind == "network":
        issue("link")
        until(lambda: log(serial)[begin:].count("M56 link") >= 3, 10)
    elif kind == "audio":
        issue("audio")
        until(lambda: "M56 played" in log(serial)[begin:], 10)
    else:
        issue("open")
        until(lambda: f"PREVIEW {e}\n" in log(device), 90)
    print("READY", kind, fault, e, flush=True)
    if fault in ("lock", "usb"):

        def interrupted():
            try:
                state = subprocess.check_output(
                    [adb, "-d", "shell", "dumpsys", "window", "policy"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=2,
                )
                return fault == "lock" and "showing=true" in state
            except subprocess.SubprocessError:
                return fault == "usb"

        until(interrupted, 58)
        print("PHYSICAL", fault, e, flush=True)
    if fault == "exit":
        stop_client()
    elif fault == "revoke":
        if kind == "camera":
            issue("discard")

        else:
            issue("stop")
    elif fault not in ("lock", "usb"):
        raise ValueError()
    until(lambda: f"END {e} " in log(device), 70)
    until(lambda: f"M56 pair 0 {e}" in log(serial)[begin:], 15)
    if kind != "camera":
        until(lambda: "N6 test Media React Revoked" in log(serial)[begin:], 12)
    if fault in ("lock", "usb", "exit"):
        assert f"DROP {e} " in log(device), "expiry is not a fault"
    time.sleep(1)
    tail = log(serial)[begin:].split(f"M56 pair 0 {e}")[-1]
    assert not any(
        k in tail for k in ("M56 played", "M56 link", "M56 received", "M56 delivered")
    )
    print("CLOSED", kind, fault, e, flush=True)
    if fault in ("lock", "usb"):

        def unlocked():
            try:
                if (
                    subprocess.check_output(
                        [adb, "-d", "shell", "getprop", "ro.product.model"],
                        text=True,
                        stderr=subprocess.DEVNULL,
                        timeout=3,
                    ).strip()
                    != "PJD110"
                ):
                    return False
                state = subprocess.check_output(
                    [adb, "-d", "shell", "dumpsys", "window", "policy"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=3,
                )
                return "showing=false" in state
            except subprocess.SubprocessError:
                return False

        time.sleep(6)
        until(unlocked, 120)
        time.sleep(16 if fault == "usb" else 5)


for fault in sys.argv[3:]:
    for _ in range(int(os.getenv("M6_COUNT", "5"))):
        attempt(sys.argv[2], fault)
