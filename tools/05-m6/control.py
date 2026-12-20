"""Sequence test-only controls with observable guest and USB barriers."""

import sys
import time
from pathlib import Path

batch = sys.argv[1]
assert batch.isalnum()
root = Path("out/05m6") / batch
host = root / "1/host.log"
serial = root / "1/serial.log"
device = root / "usb.log"


def log(path):
    return path.read_text(errors="replace")


def until(fn, timeout=120):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if fn():
            return
        time.sleep(0.2)
    raise TimeoutError()


def issue(action, path="gesture"):
    f = root / path
    assert not f.exists()
    pos = len(log(host))
    tmp = f.with_suffix(".new")
    tmp.write_text(action)
    tmp.replace(f)
    if path == "gesture":
        until(
            lambda: "DONE " + action in log(host)[pos:] or "FAILED" in log(host)[pos:],
            145,
        )
        assert "FAILED" not in log(host)[pos:]
        print(action, "done", flush=True)


def pair(mode):
    pos = len(log(serial))
    issue(mode, "select")
    k = ["off", "audio", "network", "camera"].index(mode)
    until(lambda: f"M56 pair {k} " in log(serial)[pos:])


def sound():
    pos = len(log(serial))
    issue("audio")
    until(lambda: log(serial)[pos:].count("M56 played") == 10, 25)
    issue("stop")


def pictures():
    for i in range(10):
        if i and i % 2 == 0:
            issue("camera")
        issue("cancel" if i % 2 == 0 else "confirm")
        print("shot", i + 1, flush=True)


if __name__ == "__main__":
    for action in sys.argv[2:]:
        if action.startswith("pair-"):
            pair(action[5:])
        elif action == "sound":
            sound()
        elif action == "pictures":
            pictures()
        else:
            issue(action)
