"""Compare selected Android boot properties with visible kernel inputs. No reboot."""
import json
import subprocess
import sys

from device import adb, require, usb_shell
from rehearse import record

EXPECTED = dict(hardware="qcom", usbcontroller="a600000.dwc3", dtb_idx="2",
                dtbo_idx="11", prjname="22825", slot_suffix="_b")


def classify(lines):
    keys = {"init": "/init", "loglevel": "6", "console": "ttynull"}
    counts = dict.fromkeys([*keys, "bootconfig"], 0)
    for token in lines.splitlines():
        if token == "bootconfig":
            counts[token] += 1
        else:
            key, sep, value = token.partition("=")
            require(sep and keys.get(key) == value, "unreviewed or conflicting boot argument")
            counts[key] += 1
    require(counts == dict(init=1, loglevel=1, console=1, bootconfig=2), "unexpected boot arguments")
    return dict(init="/init", rdinit_present=False, loglevel=6, console="ttynull",
                bootconfig_flags=2, selected_androidboot_keys_in_cmdline=[])


def collect(run=adb):
    shell = usb_shell(run)
    expected = record("receipt")["build"]
    require(shell("getprop", "ro.product.model") == "PJD110" and
            shell("getprop", "ro.build.fingerprint") == expected and
            shell("getprop", "sys.boot_completed") == "1" and
            shell("getprop", "ro.bootmode") == "normal" and
            shell("uname", "-r") == record("usb")["kernel"], "wrong Android environment")
    for key, value in EXPECTED.items():
        require(shell("getprop", "ro.boot." + key) == value, "different " + key)
    # Filter on the phone. The complete command line can include identifiers.
    names = "|".join(EXPECTED)
    cmd = (r"tr ' ' '\n' </proc/cmdline | grep -E '^(androidboot\.(" + names +
           r")|rdinit|init|bootconfig|console|loglevel)(=|$)'")
    report = classify(shell(cmd))
    access = shell("if [ -r /proc/bootconfig ]; then echo yes; else echo no; fi")
    require(access in ("yes", "no"), "unknown bootconfig access")
    require(shell("getprop", "ro.boot.slot_suffix") == "_b", "slot changed")
    return dict(report, properties=EXPECTED, shell_can_read_bootconfig=access == "yes",
                early_identity_verified=False, native_boot_verified=False)


if __name__ == "__main__":
    try:
        print(json.dumps(collect(), sort_keys=True, indent=2))
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
