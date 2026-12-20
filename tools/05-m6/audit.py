"""Check pair boundaries, actual delivery, stops and explicit QEMU recovery."""

from collections import Counter
from pathlib import Path
import re
import sys

if not __debug__:
    raise RuntimeError("assertions required")
totals = Counter()
for batch in sys.argv[1:]:
    root = Path("out/05m6") / batch
    assert "PASS 1" in (root / "boot.log").read_text()
    device = (root / "usb.log").read_text()
    s = (root / "1/serial.log").read_text(errors="replace")
    assert "reboot: Power down" in s and "panicked at" not in s
    ids = set()
    for path in sorted(root.glob("fault-*.log")):
        log = path.read_text()
        for kind, fault, e in re.findall(r"^CLOSED (\w+) (\w+) (\d+)$", log, re.M):
            assert e not in ids
            ids.add(e)
            k = {"audio": 1, "network": 2, "camera": 3}[kind]
            assert f"READY {kind} {fault} {e}\n" in log
            assert device.count(f"PAIR {e} {kind}\n") == 1
            end = re.findall(rf"^END {e} {k} (\d+)$", device, re.M)
            assert len(end) == 1
            n = int(end[0])
            if fault != "revoke" and f"DROP {e} " not in device:
                print("excluded", batch, e, "expiry")
                continue
            if kind == "audio" and n >= 10:
                print("excluded", batch, e, "completed before cut")
                continue
            marker = f"M56 open {k} {e}\n"
            assert s.count(marker) == 1
            before, after = s.split(marker, 1)
            section = before.split(f"M56 pair {k} {e}\n")[-1]
            op = {
                "audio": "audio.play",
                "network": "network.observe",
                "camera": "camera.capture",
            }[kind]
            assert f"V5 native prompt {op}" in section
            stop = f"M56 pair 0 {e}\n"
            assert stop in after
            active, rest = after.split(stop, 1)
            boundary = "closed" if fault == "revoke" else "interrupted"
            assert f"M56 {boundary} {k} {e}" in active
            assert "M56 received" not in active and "M56 delivered" not in active
            if kind == "camera":
                assert n == 0 and f"PREVIEW {e}\n" in device
                if fault == "revoke":
                    assert "V5 decision CANCELLED" in after.split("M56 open")[0]
            else:
                assert n > 0
                if kind == "audio":
                    assert f"APPROVED {e}\n" in device
                guest, phone = (
                    ("played", "TONE") if kind == "audio" else ("link", "LINK")
                )
                g = re.findall(rf"M56 {guest} {e} (.+)", active)
                h = re.findall(rf"^{phone} {e} (.+)$", device, re.M)
                assert g == h and len(g) == n
                assert f"M56 {guest} {e} " not in rest
                assert "N6 test Media React Revoked" in after.split("M56 open")[0]
            if fault in ("usb", "lock") and kind != "network":
                assert f"PHYSICAL {fault} {e}\n" in log
            totals[kind, fault] += 1
            print(batch, e, kind, fault, "samples", n, boundary)
    for line in device.splitlines():
        if line.startswith("PAIR "):
            _, e, mode = line.split()
            assert device.count(f"END {e} ") == 1
for kind in ("audio", "network", "camera"):
    for fault in ("revoke", "exit", "lock", "usb"):
        assert totals[kind, fault] >= 5
        print("PASS", kind, fault, totals[kind, fault])
