"""Only inspect the serial capture. End after all five first attempts have a result."""
import os
from pathlib import Path
import time

log = Path(os.environ["VELOX_PROOF"]) / "serial.log"
deadline = time.monotonic() + 255
while time.monotonic() < deadline:
    trace = log.read_text(errors="replace")
    if all(f"Started velox-{kind}@{name}.service" in trace or
           f"@{name}.service: start operation timed out" in trace
           for kind, names in (("device", ["battery", "sensor"]),
                               ("resource", ["audio", "network", "camera"])) for name in names):
        time.sleep(5)
        break
    time.sleep(.2)
else:
    raise TimeoutError("not all startup results observed")
