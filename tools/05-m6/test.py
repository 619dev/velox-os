"""QMP driver. Only fixed guest gestures, never exports screen or camera bytes."""

import time
from pathlib import Path
from driver import click, install, wait, key, command, log

root = Path("/proof")
install(2)


def start():
    p = click(1244, "V4 desktop open")
    wait("V4 application frame", p, 90)
    wait("N6 test Media React Start", p)
    time.sleep(1)


def hold(op, result):
    click(380, "V5 native prompt " + op)
    p = click(1032, "V5 decision OK")
    wait("N6 test Media React Held " + result, p, 12)


def stop():
    p = click(136, "V5 cancelSession OK")
    wait("N6 test Media React Revoked", p, 12)


def shot(confirm):
    p = click(266, "V5 native prompt camera.capture")
    click(1032, "M55 panel camera.live Phone")
    wait("M56 received", p, 100)
    click(1032, "M55 panel camera.review Phone")
    if confirm:
        click(1032, "V5 decision OK")
        wait("N6 test Media React JPEG", p)
        assert "V5 files.read OK" in log()[p:] and "V5 storage.commit OK" in log()[p:]
    else:
        click(1272, "V5 decision CANCELLED")
        assert "M56 delivered" not in log()[p:]


def before_camera():
    hold("audio.play", "Audio")
    hold("network.observe", "Link")
    hold("network.get", "HTTPS")
    stop()


start()
print("READY")
while True:
    f = root / "gesture"
    if not f.exists():
        time.sleep(0.15)
        continue
    action = f.read_text().strip()
    f.unlink()
    print("ACTION", action)
    try:
        if action == "off":
            command("system_powerdown")
            break
        if action == "restart":
            p = len(log())
            key("end")
            wait("T2 empty id=3", p)
            wait("W1 present home", p)
            start()
        elif action == "audio":
            hold("audio.play", "Audio")
        elif action == "link":
            hold("network.observe", "Link")
        elif action == "https":
            hold("network.get", "HTTPS")
        elif action == "stop":
            stop()
        elif action == "camera":
            before_camera()
        elif action in ("confirm", "cancel"):
            shot(action == "confirm")
        elif action == "open":
            click(266, "V5 native prompt camera.capture")
            click(1032, "M55 panel camera.live Phone")
        elif action == "discard":
            click(1272, "V5 decision CANCELLED")
        elif action == "deny":
            click(266, "V5 native prompt audio.play")
            click(1152, "V5 decision DENIED")
        else:
            raise ValueError("gesture")
        print("DONE", action)
    except Exception as e:
        print("FAILED", action, str(e))
