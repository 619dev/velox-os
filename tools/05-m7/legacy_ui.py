import os
from driver import click, command, wait

wait("V4 status OK seq=1 dev=true apps=1", 0)
click(1244, "V4 open UNTRUSTED_SIGNER")
if os.environ["EVENT"] != "deny-cut":
    command("system_powerdown")
