"""Check the complete guest trace, independently of the QMP sender."""
import re
import sys
from pathlib import Path

log = Path(sys.argv[1]).read_text(errors="replace")
for token in (
    "ID_INPUT_TOUCHSCREEN=1", "slots=11 axes=[(0, 32767), (0, 32767)]",
    "M0 global=zwp_text_input_manager_v3", "M0 global=zwp_input_method_manager_v2",
    "M0 freeze=10s group=2 guard=alive thaw=ok app-write=denied",
    "M0 watchdog=expired", "VELOX-M1 PASS", "reboot: Power down",
):
    if token not in log:
        raise ValueError(token)
expected = ["down 0", "down 1", "move 1", "move 0", "up 0", "up 1"]
for layer in ("ev", "wl", "li"):
    events = re.findall(rf"M0 {layer} (\w+ \d+)(.*)", log)
    if [name for name, _ in events] != expected:
        raise ValueError((layer, events))
    if layer == "ev":
        for i in (0, 1, 4, 5):
            if events[i][1].split()[0] != f"tracking={101 + i % 2}":
                raise ValueError(events)
    else:
        for (_, data), (x, y) in zip(events, [(132,352),(571,1055),(330,703),(439,791)]):
            a, b = map(int, data.split())
            if max(abs(x-a), abs(y-b)) > 2:
                raise ValueError((layer, data))
frames = sorted(map(int, re.findall(r"M0 pixman_present_us=(\d+)", log)))
print("PASS MT+IME-globals+freeze+watchdog pixman_us n/p50/p95/max",
      len(frames), frames[(len(frames)-1)//2], frames[(95*len(frames)-1)//100], frames[-1])
