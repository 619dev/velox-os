"""Exercise the Android-side shell probe on a virtual console, never via USB."""
from pathlib import Path
import subprocess
import tempfile

from android_console import CONSOLE, REGION, analyze, probe
from device import require


def replay(console, capacity, label=None, *, restart=False, pmsg=False):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        (base / "mounts").write_text("pstore /sys/fs/pstore pstore rw 0 0\n")
        (base / "capacity").write_bytes(capacity.to_bytes(4, "big"))
        if console is not None:
            (base / "console").write_bytes(console)
        script = (probe(label, restart=restart, pmsg=pmsg).replace("/proc/mounts", "./mounts")
                  .replace(REGION + "/console-size", "./capacity")
                  .replace(CONSOLE, "./console").replace("[ -x /sys/fs/pstore ]", "[ -x . ]"))
        raw = subprocess.check_output(["/bin/sh", "-c", script], cwd=folder, timeout=8, text=True)
    return analyze(raw, label, restart=restart)


def validate(console, capacity, mode, label):
    result = replay(console, capacity, label)
    require(result["readable"] and result["console_bytes"] == len(console) and
            result["previous_pid1_category"] == mode and result["run_id_matched"] == (label is not None),
            "crDroid filter disagrees with virtual console")
    if mode == "ambiguous":
        require(result["previous_fault"] == "root-mount-panic", "missing previous panic")
