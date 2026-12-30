"""Separate, opt-in check for one expected Velox receipt. No log export."""
import argparse
import json
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from target.outcomes import run_suffix

FILE = "/sys/fs/pstore/pmsg-ramoops-0"


def expected(label):
    suffix = run_suffix(label)
    require(suffix, "missing receipt ID")
    return "VELOX07 pmsg worker-ready" + suffix + "\n"


def probe(label):
    text = expected(label)
    # Skip other sizes without opening the file. Never expose cmp diagnostics.
    return f"""set -e
grep -q ' /sys/fs/pstore pstore ' /proc/mounts
[ -x /sys/fs/pstore ] || exit 1
file={FILE}
[ ! -L "$file" ] || exit 1
if [ ! -e "$file" ]; then echo missing; exit 0; fi
[ -f "$file" ] && [ -r "$file" ] || exit 1
size=$(stat -c %s "$file")
if [ "$size" != {len(text)} ]; then echo other; exit 0; fi
if printf '%s' {shlex.quote(text)} | cmp - "$file" >/dev/null 2>&1; then
    echo match
else
    [ "$?" = 1 ] || exit 1
    echo other
fi"""


def observe(label, run=adb):
    script = probe(label)
    shell = usb_shell(run)
    check_identity(shell)
    require(shell("getprop", "ro.bootmode") in ("normal", "reboot"), "normal crDroid required")
    result = shell("su -c " + shlex.quote(script))
    check_identity(shell)
    require(result in ("missing", "other", "match"), "unexpected receipt result")
    return dict(receipt=result, run_id_matched=result == "match", native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    print(json.dumps(observe(parser.parse_args().run_id), indent=2, sort_keys=True))
