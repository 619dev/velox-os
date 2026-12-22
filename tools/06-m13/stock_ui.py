"""Require real readiness of all five services before ending the stock boot."""
import os
import re
import time
from driver import click, command, wait, log

wait("V4 status OK seq=1 dev=true apps=1", 0)
click(1244, "V4 open UNTRUSTED_SIGNER")
deadline = time.monotonic() + 30
while time.monotonic() < deadline:
    text = re.sub(r"\x1b\[[0-9;]*m", "", log())
    if "start operation timed out" in text:
        raise RuntimeError("device service timeout")
    if all("Started velox-" + key + ".service" in text for key in
           ("device@battery", "device@sensor", "resource@audio", "resource@camera", "resource@network")):
        break
    time.sleep(.1)
else:
    raise TimeoutError("missing service readiness")
if os.environ["EVENT"] != "deny-cut":
    command("system_powerdown")
