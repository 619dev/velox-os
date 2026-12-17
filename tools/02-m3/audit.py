"""Audit Shell test evidence, independent of QMP driving code."""
from pathlib import Path
import re
import statistics
import sys


def luminance(rgb):
    def linear(x):
        v = x / 255
        return v / 12.92 if v <= .04045 else ((v + .055) / 1.055) ** 2.4
    return sum(linear((rgb >> shift) & 255) * weight
               for shift, weight in [(16, .2126), (8, .7152), (0, .0722)])


def contrast():
    pairs = [(0xffffff, color) for color in (0x475569, 0x644798, 0x11776c, 0x934433)]
    for bg, surface, ink, accent, on in [
        (0xe6f1fa, 0xffffff, 0x15202b, 0x005bb8, 0xffffff),
        (0x101418, 0x1b222a, 0xf2f5f8, 0x8fc5ff, 0x092644)
    ]:
        pairs.extend([(ink, bg), (ink, surface), (accent, surface), (on, accent)])
    ratios = []
    for a, b in pairs:
        lo, hi = sorted((luminance(a), luminance(b)))
        ratios.append((hi + .05) / (lo + .05))
    if min(ratios) < 4.5:
        raise ValueError("contrast")
    print(f"PASS {len(pairs)} color pairs minimum={min(ratios):.3f}:1")


def audit(root):
    host = (root / "host.log").read_text()
    serial = (root / "serial.log").read_text(errors="replace")
    cycles = re.findall(r"Shell cycle PASS (\d+)", host)
    if list(map(int, cycles)) != list(range(1, 11)):
        raise ValueError(cycles)
    for token in ("Shell settings PASS", "02-01 PASS clean shutdown"):
        if token not in host:
            raise ValueError(token)
    for token, count in [("Shell matrix PASS layouts=1080", 2), ("M4 connected", 1),
                         ("Shell save failed", 1), ("Shell rotation locked", 1),
                         ("Shell restart test ready", 1), ("restarts=0", 3),
                         ("TAP Counter", 0), ("panicked at", 0), ("FAIL", 0)]:
        if serial.count(token) != count:
            raise ValueError((token, serial.count(token), count))
    for name in ("Recent apps", "Controls", "Notifications", "Counter", "Privacy", "Device", "Settings"):
        if serial.count("Shell frame " + name + " focus=") < 20:
            raise ValueError(name)
    if serial.count("Shell frame Locked ") < 72:
        raise ValueError("lock count")
    sequence = []
    for title in re.findall(r"Shell frame (.+?) focus=", serial.split("M4 connected", 1)[0]):
        if not sequence or title != sequence[-1]:
            sequence.append(title)
    expected = ["Locked", "Velox"]
    for _ in range(10):
        for name in ("Recent apps", "Controls", "Notifications", "Counter",
                     "Settings", "Privacy", "Device"):
            path = [name]
            back = ["Velox"]
            if name in ("Notifications", "Counter"):
                path.insert(0, "Controls")
            if name in ("Privacy", "Device"):
                path.insert(0, "Settings")
                back.insert(0, "Settings")
            expected.extend(path + back + path + ["Locked", "Velox"])
    if sequence != expected:
        raise ValueError(("panel order", len(sequence), len(expected)))
    if "transition=Some(80)" not in serial or "transition=Some(160)" not in serial:
        raise ValueError("motion")
    if "desktop focus=launcher" not in serial:
        raise ValueError("focus")
    times = sorted(int(v) for v in re.findall(r"Shell present_us=(\d+)", serial))
    print("PASS layouts=1080 panels=7 cycles=10 lock_interruptions=70")
    print("PASS launch=1 settings restart=1 failed_save=1 rollback=1")
    print(f"Render + present us n={len(times)} median={statistics.median(times)} "
          f"p95={times[int(len(times)*.95)]} max={max(times)}")
    contrast()


if __name__ == "__main__":
    audit(Path(sys.argv[1]))
