"""Real QMP key/touch input plus guest-only sequences through both Wayland protocols."""
from __main__ import command, key, tap, log, wait, require
from pathlib import Path
import time
import runpy


def step(event, token, timeout=12):
    start = len(log())
    if isinstance(event, tuple):
        tap(*event)
    else:
        key(event)
    wait(token, start, timeout)
    return start


def snap(name):
    time.sleep(.6)
    command("screendump", filename=f"/proof/{name}.png", format="png")


wait("IME trusted ready")
step((585, 138), "Draft frame turn=0 field=0 shown=true")
snap("keyboard")
step((80, 1176), "Draft batch active=true")
step((192, 840), "Draft batch active=true")
snap("candidates")
step((120, 316), "Draft batch active=false")
step("f9", "Draft wire PASS rounds=20 turn=0", 85)
snap("mixed")
step("f6", "Draft frame turn=1 field=0 shown=true")
step("f9", "Draft wire PASS rounds=20 turn=1", 85)
snap("landscape")
for turn in [2, 3, 0]:
    step("f6", f"Draft frame turn={turn} field=0 shown=true")
print("PASS input portrait=20 landscape=20")
runpy.run_path("/src/tools/02-m4/interrupt.py", init_globals=globals())
