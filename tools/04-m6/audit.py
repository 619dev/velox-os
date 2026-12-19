"""Read-only checks launched from a disposable copy after hashing the ordinary image."""

import json
import os
import socket
import subprocess
import time
from pathlib import Path


def event(*args):
    print("AUDIT46", *args, flush=True)


def child(uid):
    os.setgroups([])
    os.setgid(uid)
    os.setuid(uid)
    for base in [
        "/etc",
        "/usr/bin",
        "/usr/lib/velox",
        "/run/velox-bus",
        "/run/velox-battery",
        "/run/velox-sensor",
        "/run/vapp",
        "/srv",
    ]:
        assert not os.access(base, os.W_OK), base
    for path in [
        "/dev/vda",
        "/dev/vdb",
        "/dev/vdc",
        "/run/velox-battery/marker",
        "/run/velox-sensor/marker",
        "/srv/state",
        "/srv/volume",
    ]:
        assert not os.access(path, os.R_OK), path
    for path in ("/run/vapp/control", "/run/velox-tasks/control"):
        with socket.socket(socket.AF_UNIX) as peer:
            try:
                peer.connect(path)
            except PermissionError:
                pass
            else:
                raise AssertionError(path)
    cmd = ["busctl", "--address=unix:path=/run/velox-bus/control"]
    for op in [
        [
            "call",
            "org.velox.Sensor1",
            "/org/velox/Device1",
            "org.velox.Device1",
            "Describe",
        ],
        [
            "emit",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameOwnerChanged",
            "sss",
            "org.velox.Sensor1",
            ":1.23",
            "",
        ],
    ]:
        p = subprocess.run(cmd + op, text=True, capture_output=True, timeout=6)
        if op[0] == "call":
            assert p.returncode != 0 and not p.stdout, (p.stdout, p.stderr)
            event(uid, "call denied", p.stderr.strip()[:150])
        else:
            event(uid, "signal client exit", p.returncode)
    p = subprocess.run(
        ["/usr/bin/velox-devices", "proxy"], text=True, capture_output=True, timeout=6
    )
    assert p.returncode != 0 and not p.stdout
    event(uid, "direct proxy denied; storage, markers, controls and disks isolated")


def main():
    time.sleep(15)
    for f in ["release", "developer"]:
        assert json.loads(Path("/etc/" + f + ".json").read_text()) == {
            "keys": [],
            "installed": {},
        }
    for f in [
        "/etc/velox-soak",
        "/etc/velox-phone",
        "/etc/velox-test.jpg",
        "/etc/velox-notes-test",
        "/usr/lib/velox/pressure.py",
        "/dev/binder",
        "/run/phone",
        "/usr/bin/adb",
    ]:
        assert not Path(f).exists()
    for unit, uid in [
        ("velox-bus", 60013),
        ("velox-device@battery", 60011),
        ("velox-device@sensor", 60012),
    ]:
        pid = subprocess.check_output(
            ["systemctl", "show", "-p", "MainPID", "--value", unit], text=True
        ).strip()
        root = Path("/proc") / pid
        status = (root / "status").read_text()
        assert (
            next(x.split()[1:] for x in status.splitlines() if x.startswith("Uid:"))
            == [str(uid)] * 4
        )
        assert "CapEff:\t0000000000000000" in status and "NoNewPrivs:\t1" in status
        devices = sorted(p.name for p in (root / "root/dev").iterdir())
        assert not any(
            name.startswith(("vd", "iio", "binder", "input", "vport"))
            for name in devices
        )
        event(unit, uid, "dev", ",".join(devices))
    for net in ("tcp", "tcp6", "udp", "udp6"):
        path = Path("/proc/net") / net
        if path.exists():
            assert len(path.read_text().splitlines()) == 1
    assert "/run/velox-bus/control" in Path("/proc/net/unix").read_text()
    bus = ["busctl", "--address=unix:path=/run/velox-bus/control"]
    observer = subprocess.Popen(
        bus
        + ["wait", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameOwnerChanged"],
        user=60002,
        group=60002,
        extra_groups=[],
        stdout=subprocess.PIPE,
        text=True,
    )
    time.sleep(1)
    assert observer.poll() is None
    for uid in [61008, 61009, 60021]:
        pid = os.fork()
        if pid == 0:
            child(uid)
            os._exit(0)
        assert os.waitpid(pid, 0)[1] == 0
    time.sleep(1)
    assert observer.poll() is None
    valid = subprocess.check_output(
        bus
        + [
            "call",
            "org.velox.Sensor1",
            "/org/velox/Device1",
            "org.velox.Device1",
            "Describe",
        ],
        user=60001,
        group=60001,
        extra_groups=[],
        text=True,
    )
    assert "false" in valid, valid
    notice = observer.communicate(timeout=5)[0]
    assert (
        observer.returncode == 0
        and ":1." in notice
        and "org.velox.Sensor1" not in notice
    ), notice
    event(
        "no forged signal delivered; trusted probe and real notification received",
        notice.strip(),
    )
    for op in ["phone", "soak"]:
        assert subprocess.run(["/usr/bin/velox-devices", op], timeout=3).returncode != 0
    event("PASS")


try:
    main()
except Exception:
    event("FAIL")
    raise
