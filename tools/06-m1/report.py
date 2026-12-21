"""Check the ordered guest trace and export only experiment counters."""
from pathlib import Path
import re
import sys

EXPECTED = [
    ("online", "Locked"), ("unlock", "Absent"),
    ("absent", "Absent"), ("unknown", "Unknown"), ("online", "Ready"),
    ("offline", "Unplugged"), ("low", "LowCharge"), ("online", "Ready"),
    ("lock", "Locked"), ("tick", "Locked"), ("online", "Locked"), ("sleep", "Sleeping"),
    ("wake", "Locked"), ("unlock", "Absent"), ("online", "Ready"),
    ("restart", "Absent"), ("online", "Ready"), ("tick", "Locked"), ("unlock", "Absent"),
    ("online", "Ready"), ("tick", "Stale"),
]


def report(folder, require_rtc=False):
    serial = (folder / "serial.log").read_text(errors="replace")
    if (folder / "boot.log").read_text().splitlines()[-1] != "PASS":
        raise ValueError("boot driver incomplete")
    pos = 0
    for token in ("M61 wait H", "desktop page=Home", "M61 wait L", "M6 presented plane=locked", "M61 event lock ",
                  "M61 wait U", "desktop page=Home", "M61 event unlock ",
                  "M61 battery_restart verified", "M61 wait R", "M61 complete", "reboot: Power down"):
        pos = serial.index(token, pos) + len(token)
    if any(error in serial for error in ("Kernel panic", "EXT4-fs error", "Traceback (")):
        raise ValueError("guest errors")
    rows = re.findall(r"M61 event (\w+) (\w+) (-?\d+) (\d+)", serial)
    if [(a, b) for a, b, _, _ in rows] != EXPECTED:
        raise ValueError("unexpected policy transitions")
    for event, state, age, fds in rows:
        if int(fds) != 3 + (state == "Ready"):
            raise ValueError(f"lease mismatch during {event}")
        if state == "Stale":
            if int(age) <= 30000:
                raise ValueError("early expiry")
        elif int(age) != (-1 if state in {"Absent", "Sleeping", "Locked"} else 0):
            raise ValueError(f"sample age during {event}")
    idle, = re.findall(r"M61 idle (\d+) (\d+) (\d+) (\d+)", serial)
    if require_rtc and "velox.m1=rtc" not in serial:
        raise ValueError("missing RTC boot flag")
    if "velox.m1=rtc" in serial:
        times = re.findall(r"M61 rtc resumed_ms (\d+) (-?\d+)", serial)
        wakes = re.findall(r"M61 rtc wake 1 [^\n]*rtc-pl031", serial)
        if len(times) != 3 or len(wakes) != 3:
            raise ValueError("incomplete RTC sequence")
        start = serial.index("M61 event sleep Sleeping")
        end = serial.index("M61 event wake Locked", start)
        trace = serial[start:end]
        # Kernel printk and systemd console forwarding buffer independently.
        kernel = re.findall(r"PM: suspend (entry \(s2idle\)|exit)", serial)
        if kernel != ["entry (s2idle)", "exit"] * 3:
            raise ValueError("incomplete kernel suspend sequence")
        for elapsed, _ in times:
            if not 4000 < int(elapsed) < 45000:
                raise ValueError("unexpected freeze call duration")
            for marker in ("M61 rtc armed", "M61 rtc resumed_ms", "M61 rtc wake 1 "):
                trace = trace[trace.index(marker) + len(marker):]
        print("cycle freeze_call_ms boottime_minus_monotonic_ms wake_source")
        for number, row in enumerate(times, 1):
            print(number, *row, "rtc-pl031")
    print("idle_seconds tick_hz pss_before_KiB pss_after_KiB cpu_ticks")
    print(15, *idle)
    print("event decision age_ms open_fds")
    for row in rows:
        print(*row)


if __name__ == "__main__":
    report(Path(sys.argv[1]), "--rtc" in sys.argv[2:])
