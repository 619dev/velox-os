"""Read only allowlisted Recovery facts. No reboot, partition reads or log export."""
import json
import re
import subprocess
import sys

from device import adb, require
from early_args import EXPECTED
from rehearse import record
from target.outcomes import STATUS, console_filter


def observe(run=adb):
    rows = [r.split() for r in run("devices", "-l").splitlines() if "usb:" in r]
    require(len(rows) == 1 and rows[0][1:2] == ["recovery"], "need one authorized Recovery USB")
    ids = [s[13:] for s in rows[0] if re.fullmatch(r"transport_id:[0-9]+", s)]
    require(len(ids) == 1, "missing transport ID")

    def shell(command):
        return run("-t", ids[0], "shell", command).strip()

    def identity():
        require(shell("uname -r") == record("usb")["kernel"], "different Recovery kernel")
        require(shell("getprop ro.bootmode") == "recovery", "wrong boot mode")
        for key in EXPECTED:
            require(shell("getprop ro.boot." + key) == EXPECTED[key], "unexpected " + key)

    identity()
    # Never return full bootconfig, pstore text, or arbitrary kernel strings.
    matched = {}
    for key, value in EXPECTED.items():
        line = f'androidboot.{key} = "{value}"'
        response = shell(f"""if [ ! -r /proc/bootconfig ]; then echo unknown; elif """
                         f"""[ "$(grep -Fxc '{line}' /proc/bootconfig)" = 1 ]; """
                         "then echo match; else echo other; fi")
        require(response in ("match", "other", "unknown"), "unrecognized property result")
        matched[key] = response
    path = "/sys/fs/pstore/console-ramoops-0"
    console = shell(f"if [ ! -r {path} ]; then echo unknown; "
                    f"elif grep -Fq 'Linux version ' {path}; then echo kernel; "
                    f"elif grep -Fq 'reboot:' {path}; then echo reboot; "
                    "else echo unconfirmed; fi")
    require(console in ("kernel", "reboot", "unconfirmed", "unknown"), "unexpected console response")
    # Fixed strings can belong to a previous run. Never mark a boot verified.
    outcome = "unavailable"
    if console != "unknown":
        outcome = shell(f"( {console_filter()} ) < {path}")
        require(outcome in {*STATUS, "absent", "ambiguous"}, "unexpected PID 1 category")

    def permitted(test):
        value = shell(f"if [ {test} ]; then echo yes; else echo no; fi")
        require(value in ("yes", "no"), "unexpected access result")
        return value == "yes"

    uid = int(shell("id -u"))
    enforcing = shell("getenforce")
    require(enforcing in ("Enforcing", "Permissive", "Disabled"), "unexpected SELinux state")
    mounted = shell("grep -c ' /sys/fs/pstore pstore ' /proc/mounts || true")
    require(mounted in ("0", "1"), "ambiguous pstore mount")
    readable = permitted("-r /proc/bootconfig")
    searchable = permitted("-x /sys/fs/pstore")
    identity()
    return dict(mode="recovery", properties=EXPECTED.copy(), shell_uid=uid, selinux=enforcing,
                pstore_mounted=mounted == "1", pstore_directory_searchable=searchable,
                bootconfig_readable=readable, recovery_bootconfig=matched, previous_console_signature=console,
                previous_pid1_category=outcome, independent_recovery_verified=False, velox_marker_verified=False,
                native_boot_verified=False)


if __name__ == "__main__":
    try:
        print(json.dumps(observe(), indent=2, sort_keys=True))
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
