"""Rebuild redacted M6 evidence. Pass --partial only to inspect completed lanes."""

from pathlib import Path
import hashlib
import re
import shutil
import csv
import sys
from watchdogs import verify

root = Path("out/04m6")
dest = Path("docs/04-m6")
dest.mkdir(exist_ok=True)
manifest = []


def read(path):
    data = path.read_bytes()
    manifest.append(hashlib.sha256(data).hexdigest() + "  " + str(path))
    return data.decode(errors="replace").replace("\r", "")


def extract(name, data, pattern):
    lines = [
        re.sub(r"\x1b\[[;0-9]*m", "", line).strip()
        for line in data.splitlines()
        if re.search(pattern, line)
    ]
    assert lines, name
    (dest / name).write_text("\n".join(lines) + "\n")


def guest(folder):
    s = read(folder / "serial.log")
    assert "reboot: Power down" in s
    assert not re.search(
        r"Kernel panic|W1 engine failure|reason=ui-timeout|layout timed out|EXT4-fs error|panicked at|Out of memory:|Traceback|result=LEAK",
        s,
    )
    if folder.parent.name != "longA":
        assert "Scheduled restart job" not in s
    return s


for name in ("auditD", "auditE"):
    d = root / name
    s = guest(d)
    b = read(d / "log")
    assert (
        "PASS clean ordinary" in b
        and "PASS runtime" in b
        and b.count("Mode:  0600") == 2
    )
    assert "no forged signal delivered" in s and s.count("direct proxy denied") == 3
    assert "AUDIT46 PASS" in s
    extract(
        name + ".txt",
        b + "\n" + s,
        r"PASS |root.raw$|seed/(volume|state)|Mode: +0600|AUDIT46 |reboot: Power down|V42 event=degraded",
    )

d = root / "motionA"
s = guest(d / "1")
h = read(d / "1/host.log")
b = read(d / "batch.log")
assert (
    "PASS motion 1" in b
    and "attachments 912c6d404a91825bccb8db2ff00212b2918eae82c22acb539e30fd62cacfb24e"
    in b
)
assert (
    s.count("M6 shield requested")
    == s.count("V5 cancelSession OK")
    == h.count("REVOKE LOCK ")
    == 20
)
assert h.count("READBACK") == 4 and h.count("frame=shield") == 20
assert "N6 test HAL React FAIL" not in s
assert s.count("V44 bus op=Subscribe") == s.count("V5 sensors.drain OK") == 44
assert len(set(re.findall(r"T2 empty id=3 epoch=(\d+) reason=clear", s))) == 20
for part in s.split("V5 cancelSession OK")[1:]:
    assert "V5 sensors.drain EXPIRED" in part.split("V5 decision OK")[0]
for part in s.split("M6 shield requested")[1:]:
    locked = part.split("desktop page=Home")[0]
    assert "M6 presented plane=locked" in locked
    assert "V5 sensors.drain OK" not in locked
    for device in ["battery", "sensor"]:
        assert (
            f"V42 event=release service={device} leases=0"
            in part.split("V5 decision OK")[0]
        )
extract(
    "motion.txt",
    s + "\n" + b,
    r"V4 verified installed|V44 bus op=Subscribe|V5 (?:cancelSession OK|sensors.drain (?:OK|EXPIRED)|decision OK|files.read OK)|V42 event=release|M6 shield requested|T2 empty id=3|reboot: Power down|^notes 1 |^PASS motion",
)

ipc = root / "ipcA/report"
with (ipc / "batches.csv").open() as f:
    rows = list(csv.DictReader(f))
assert len(rows) == 72 and sum(int(r["count"]) for r in rows) == 55800
gate = [
    r
    for r in rows
    if (r["transport"], r["bytes"], r["concurrency"]) == ("bus", "1024", "8")
    and int(r["batch"])
]
assert len(gate) == 3 and all(
    int(r["p95_ns"]) <= 20000000 and int(r["p99_ns"]) <= 50000000 for r in gate
)
for name in ("batches.csv", "guest.txt"):
    shutil.copyfile(ipc / name, dest / ("ipc-" + name))

for k in ["rc2", "m6"]:
    s = guest(root / f"upgrade/1-{k}")
    assert 'verified installed id="org.example.notes" version=3' in s
assert "PASS 1 m6" in read(root / "upgrade/log")

if "--partial" in sys.argv:
    print("ordinary, motion, upgrade and IPC PASS")
    sys.exit()

for name in ("m6Cross", "m6Legacy", "m6Missing"):
    d = Path("out/04m4") / name
    s = guest(d / "1")
    b = read(d / "batch.log")
    assert "PASS " in b and "exit=0" in b
    if name == "m6Cross":
        assert "HAL package PASS" in b and s.count("result=EXPIRED") >= 8
    else:
        assert ("UNSUPPORTED" if name == "m6Legacy" else "UNAVAILABLE") in s
    extract(
        name + ".txt",
        s + "\n" + b,
        r"V44 replay |distinct signers|V5 device.request (?:NOT_DECLARED|UNSUPPORTED|UNAVAILABLE)|N6 test HAL (?:React|Vue) Cancelled|reboot: Power down|^PASS |HAL package PASS",
    )

d = root / "longA/1"
verify((d / "serial.log").read_text(errors="replace"), 7200)
s = guest(d)
h = read(d / "host.log")
assert "V46 " in s and " PASS 7200 " in s and " FAIL" not in s
assert (
    s.count("Scheduled restart job")
    == s.count("velox-device@sensor.service: Scheduled restart job")
    == 20
)
assert s.count("Watchdog timeout") == s.count("V42 event=stall service=sensor") == 20
assert s.count("V42 event=starting service=battery") == 1
assert "limits PASS app=3 global=17 version=99 foreign=denied" in s
events = [line.split("V46 ")[1].split() for line in s.splitlines() if "V46 " in line]


def groups(k):
    return [e[2:] for e in events if e[1] == k]


for k, n in [
    ("watchdog", 20),
    ("death", 20),
    ("reconnect", 20),
    ("cycle", 80),
    ("grant", 121),
]:
    assert [int(r[0]) for r in groups(k)] == list(range(1, n + 1)), k
assert all(float(v[2]) <= 10 and float(v[3]) <= 15 for v in groups("watchdog"))
assert all(len(set(r[4:])) == len(r[4:]) == 16 for r in groups("grant"))
assert set(int(r[0]) for r in groups("identity")) == set(range(21, 30))
assert len(set(r[2] for r in groups("identity"))) == 21
assert float(groups("drained")[0][0]) >= 7200
assert groups("identity")[-1][-1] == "0"
a, b = [list(map(int, v)) for v in (groups("PASS")[0][1:7], groups("PASS")[0][7:])]
assert len(groups("before")) == len(groups("after")) == 5
assert a[1::2] == b[1::2]
assert max(sum(a[::2]), sum(b[::2])) <= 49152 and sum(b[::2]) - sum(a[::2]) <= 8192
switches = re.findall(r"^switch ([13]) (True|False) ([\d.]+)$", h, re.M)
assert len(switches) == 100 and sum(v == "True" for _, v, _ in switches) == 20
assert len(re.findall(r"^replaced=true ", h, re.M)) == 20 and h.count("PAIR ") == 50
extract("switches.txt", h, r"^switch |^replaced=true ")
extract(
    "soak.txt",
    s,
    r"V46 |Watchdog timeout|Scheduled restart job|V42 event=(?:stall|starting|release|ready)|reboot: Power down",
)
for f in [
    "out/04m4/diag",
    "out/04m4/counter",
    "out/04m4/vappd",
    "out/04m4/replay",
    "out/04m4/desktop",
    "out/04m6/release/velox-devices",
    "out/04m6/release/vappd",
    "out/04m6/release/counter",
    "out/04m6/release/desktop",
    "out/04m6/release/taskd",
    "out/04m6/release/compositor",
    "out/03m7/serial1-perf/data.raw",
]:
    with open(f, "rb") as fd:
        manifest.append(hashlib.file_digest(fd, "sha256").hexdigest() + "  " + f)
(dest / "inputs.sha256").write_text("\n".join(manifest) + "\n")
print("PASS", groups("drained"), a, b)
