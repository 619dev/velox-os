from pathlib import Path
import json
import os
import re
import subprocess as sp
import sys
import time

engine, count = sys.argv[1:]
count = int(count)


def run(*args):
    sp.run(args, check=True)


def available():
    return int(
        re.search(r"MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text())[1]
    )


def group(i):
    return Path(f"/sys/fs/cgroup/system.slice/web{i}.service")


def processes(i):
    return [
        Path("/proc") / p
        for f in group(i).rglob("cgroup.procs")
        for p in f.read_text().split()
    ]


def stats(i):
    pss = 0
    roles = []
    for p in processes(i):
        try:
            st = (p / "status").read_text()
            pss += int(re.search(r"Pss:\s+(\d+)", (p / "smaps_rollup").read_text())[1])
            role = (p / "comm").read_text().strip()
            if b"--type=renderer" in (p / "cmdline").read_bytes():
                role = "renderer"
            roles.append(
                [
                    role,
                    int(re.search(r"Uid:\s+(\d+)", st)[1]),
                    int(re.search(r"Seccomp:\s+(\d+)", st)[1]),
                    os.readlink(p / "ns/pid"),
                    os.readlink(p / "ns/net"),
                ]
            )
        except (OSError, TypeError):
            continue
    print("M0 PROCS", i, json.dumps(roles))
    return pss


def await_event(path, event, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        events = (
            dict(row.split() for row in path.read_text().splitlines())
            if path.exists()
            else {}
        )
        if "leak" in events or "exit" in events:
            raise RuntimeError(events)
        if event in events:
            return {k: float(v) for k, v in events.items()}
        time.sleep(0.2)
    raise TimeoutError(event)


print("M0 BASE", available())
for i in range(1, count + 1):
    user = "web" + str(i)
    events = Path("/home") / user / "events"
    start = time.monotonic()
    print("M0 START", i)
    run(
        "systemd-run",
        "--unit=" + user,
        "--uid=" + user,
        "-p",
        "PrivateNetwork=yes",
        "-p",
        "PrivateTmp=yes",
        "-p",
        "NoNewPrivileges=yes",
        "-p",
        "PrivateDevices=yes",
        "-p",
        "RuntimeDirectory=" + user,
        "-p",
        "RuntimeDirectoryMode=0700",
        "-E",
        "XDG_RUNTIME_DIR=/run/" + user,
        "-E",
        "WAYLAND_DISPLAY=/run/display/bench",
        "-E",
        "LIBGL_ALWAYS_SOFTWARE=1",
        "-E",
        "LP_NUM_THREADS=1",
        "-E",
        "LANG=C.UTF-8",
        "/usr/bin/dbus-run-session",
        "--",
        "/usr/bin/python3",
        "/run/lab/app.py",
        engine,
        str(i),
    )
    row = await_event(events, "frame", 180)
    print("M0 FRAME", i, round(row["frame"] - start, 3), row)
    try:
        row = await_event(events, "edited", 30)
    except TimeoutError:
        print("M0 MISSED", i, events.read_text().splitlines())
        row = None
    if row:
        print("M0 EDIT", i, round(row["edited"] - start, 3), row)
    time.sleep(3)
    if Path("/run/lab/origin.py").exists():
        if engine == "chromium":
            assert (
                events.parent / "origin-ok"
            ).read_text() == "http://127.0.0.1:18700/index.html?1"
            print("M0 ORIGIN PASS")
        for _ in range(90):
            if "gaps" in events.read_text():
                break
            time.sleep(0.5)
        time.sleep(2)
    print("M0 GAP", i, re.findall(r"gaps([0-9]+)", events.read_text()))
    if i in (1, 3, 5):
        totals = [stats(j) for j in range(1, i + 1)]
        print("M0 SAMPLE", i, sum(totals), available(), totals)
if count > 1:
    run("runuser", "-u", "web2", "--", "test", "!", "-r", "/home/web1/events")
    run("systemctl", "freeze", "web1")
    assert "frozen 1" in (group(1) / "cgroup.events").read_text()
    run("systemctl", "thaw", "web1")
    print("M0 ISOLATION PASS")
for i in range(1, count + 1):
    run("systemctl", "stop", f"web{i}")
    assert not processes(i)
print("M0 COMPLETE")
