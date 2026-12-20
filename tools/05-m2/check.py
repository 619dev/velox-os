"""Verify the ordinary guest's playback against independent PCM expectations."""
import hashlib
import re
import struct
import sys
import wave
from pathlib import Path

root = Path("out/05m2")
batch = root / sys.argv[1]
log = (batch / "serial.log").read_text(errors="replace")
boot = (batch / "boot.log").read_text()
build = (root / "build.log").read_text()
events = re.findall(r"\[\s*(\d+\.\d+)\] bash\[\d+\]: M52 ([^\n]+)", log)
lines = [event for _, event in events]


def require(ok, msg):
    if not ok:
        sys.exit(msg)


require("reboot: Power down" in log and "VELOX_DATA:" in boot, "shutdown")
require(build.count("test result: ok. 7 passed; 0 failed") == 2, "build")
require("M52 FAIL" not in log and lines[-1] == "PASS", "guest")
require(any("Rejected send message" in line and "uid=60002" in line and
            "org.velox.Audio1" in line for line in log.splitlines()), "bus policy")
require(len(set(re.findall(r"desktop\[(\d+)\]:", log))) == 1, "desktop")
for key, expected in (
    ("valid", range(20)), ("invalid", range(20)), ("stop", range(10, 101, 10)),
    ("focus", range(1, 21)), ("rebind", range(1, 21)),
    ("progress", range(60, 1801, 60)),
):
    rows = [line.split() for line in lines if line.startswith(key + " ")]
    require([int(row[1]) for row in rows] == list(expected), key)
    if key == "rebind":
        require([int(row[2]) for row in rows] == list(range(2, 42, 2)), "generation")
    if key == "progress":
        require(all(row[3] == "0" for row in rows), "underrun")
require("bounds 4" in lines and "recovery" in lines, "negative tests")
require("pcm-ref frames=96000 xruns=0" in log, "reference")
duration = re.search(r"pcm-long frames=86448000 xruns=0 ms=(\d+)", log)
require(duration and int(duration[1]) >= 1800000, "continuous playback")
with wave.open(str(batch / "output.wav")) as wav:
    require(wav.getparams()[:3] == (2, 2, 48000), "format")
    prefix = wav.readframes(96000)
    reference = b"".join(struct.pack("<hh", i % 30001 - 15000, 500 + 1000 * (i // 30001))
                         for i in range(4800, 43200))
    require(prefix == bytes(52800*4) + reference + bytes(4800*4), "reference mismatch")
    # Check every sample in the final steady 30 minutes, independent of wave phase.
    count = wav.getnframes()
    wav.setpos(count - 48000 * 1800)
    cycle = struct.pack("<hh", 2048, 2048)*24 + struct.pack("<hh", -2048, -2048)*24
    first = wav.readframes(48000)
    phase = (cycle * 2).find(first[:len(cycle)])
    require(phase >= 0 and phase % 4 == 0, "phase")
    second = (cycle * 1001)[phase:phase+192000]
    require(first == second, "first second")
    for i in range(1, 1800):
        require(wav.readframes(48000) == second, f"wave discontinuity at {i}s")

out = batch / "report"
out.mkdir(exist_ok=True)
(out / "events.txt").write_text("".join(f"{t} {s}\n" for t, s in events))
summary = [f"playback_ms={duration[1]}", f"capture_frames={count}", "steady_frames=86400000",
           f"cycle_phase_bytes={phase}", "reference_frames=38400", "muted_frames=48000",
           "underruns=0", "bus_denial=60002", "poweroff=ok",
           hashlib.sha256(reference).hexdigest() + "  reference.pcm"]
for f in [root / "normal", root / "diagnostic", root / "build.log", batch / "boot.log",
          batch / "serial.log", batch / "output.wav", out / "events.txt"]:
    with f.open("rb") as stream:
        h = hashlib.sha256()
        for part in iter(lambda: stream.read(1048576), b""):
            h.update(part)
    if f.name in ("normal", "diagnostic"):
        require(h.hexdigest() in build, f.name)
    summary.append(f"{h.hexdigest()}  {f.name}")
(out / "summary.txt").write_text("\n".join(summary) + "\n")
