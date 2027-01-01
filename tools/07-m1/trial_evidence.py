# SPDX-License-Identifier: AGPL-3.0-only
"""Read a strict trial's two independent receipts in one authorized shell session."""
import shlex

from android_console import analyze as console_result, probe as console_probe
from device import adb, require, usb_shell
from initrd_range import check_identity
from pmsg_receipt import probe as message_probe


def probe(label):
    message = message_probe(label)
    console = console_probe(label, restart=True, pmsg=True)
    return f"""set -e
read_receipt() (
{message}
)
before=$(read_receipt)
echo "VXREAD current $before"
echo "VXCONSOLE begin"
(
{console}
)
echo "VXCONSOLE end"
after=$(read_receipt)
[ "$before" = "$after" ] || exit 1
"""


def analyze(raw, label):
    lines = [line for line in raw.splitlines() if line.strip()]
    require(len(lines) in (5, 13) and lines[1] == "VXCONSOLE begin" and lines[-1] == "VXCONSOLE end",
            "missing trial sample")
    message = lines[0].removeprefix("VXREAD current ")
    require(lines[0] == "VXREAD current " + message and message in ("match", "other", "missing"),
            "invalid message status")
    console = console_result("\n".join(lines[2:-1]), label, restart=True)
    require(console["console_capacity"] == 0x40000, "wrong console layout")
    status = "missing" if not console["readable"] else ("match" if console["run_id_matched"] else "other")
    if "other" in (status, message):
        outcome = "inconsistent"
    elif status == message:
        outcome = "both" if message == "match" else "missing"
    else:
        outcome = "console_only" if status == "match" else "pmsg_only"
    return dict(pmsg=message, console=status, correlation=outcome, native_boot_verified=False)


def observe(label, run=adb):
    script = probe(label)
    shell = usb_shell(run)
    check_identity(shell)
    require(shell("getprop", "ro.bootmode") in ("normal", "reboot"), "unexpected boot mode")
    result = analyze(shell("su -c " + shlex.quote(script)), label)
    check_identity(shell)
    return result
