"""Recheck a single no-phone regression with the final diagnostic binary."""

from collections import Counter
from pathlib import Path
import re
import sys

if not __debug__:
    raise RuntimeError("assertions required")
base = Path("out/05m6")
batch = base / sys.argv[1]
boot = (batch / "boot.log").read_text()
s = (batch / "1/serial.log").read_text(errors="replace")
h = (batch / "1/host.log").read_text()


def inputs(b):
    return re.findall(r"^[a-f0-9]{64}  /out/.*$", b, re.M)


assert "PASS 1" in boot and "M55 PASS 1" in h
assert (
    inputs(boot) == inputs((base / sys.argv[2] / "boot.log").read_text())
    and len(inputs(boot)) == 8
)
assert "M56 open" not in s and "reboot: Power down" in s
assert s.count("V5 decision DENIED") == 4 and s.count("V5 decision CANCELLED") == 4
assert s.count("V5 decision OK") == 36
assert h.count("lost before confirmation") == 4
assert "victim=3" in s and "M6 presented plane=locked" in s
assert h.count("8 bars") == 4
print("no phone; inputs match; QMP passed; shutdown verified")
counts = Counter(
    re.findall(r"M55 isolated (org.example.media(?:vue)?) ([a-z.]+) 20", s)
)
for op in ("audio.play", "network.observe", "network.get", "camera.capture"):
    assert f"V5 {op} NOT_DECLARED" in s
    for app in ("org.example.media", "org.example.mediavue"):
        count = counts[app, op] * 20
        assert count >= 20
        print("rejected", app, op, count)
print("rejections", sum(counts.values()) * 20)
