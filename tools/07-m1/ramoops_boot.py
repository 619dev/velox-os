"""Opt-in metadata counters in the current Android kernel ring. Never export lines."""
import json
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity

KEYS = ("registered", "mapped", "invalid_header", "empty_header", "old_buffer",
        "bad_signature", "allocation_failure", "console_missing", "pmsg_missing",
        "console_other_failure", "pmsg_other_failure")
MODES = ("cold", "warm", "hard", "soft", "gpio", "undefined", "unknown")


def script():
    initial = " ".join(k + "=0" for k in KEYS)
    values = " ".join("$" + k for k in KEYS)
    return f"""set -e
mode=$(cat /sys/kernel/reboot/mode 2>/dev/null || true)
case "$mode" in
    {'|'.join(MODES)}) echo "$mode" ;;
    *) echo unknown ;;
esac
( dmesg && echo VX_DMESG_DONE ) | (
{initial}
done_read=no
while IFS= read -r line; do
    case "$line" in
        VX_DMESG_DONE) done_read=yes ;;
        *'pstore: Registered ramoops as persistent store backend'*) registered=$((registered+1)) ;;
        *'ramoops: using '*', ecc: '*) mapped=$((mapped+1)) ;;
        *'ramoops: found existing invalid buffer,'*) invalid_header=$((invalid_header+1)) ;;
        *'ramoops: found existing empty buffer'*) empty_header=$((empty_header+1)) ;;
        *'ramoops: found existing buffer,'*) old_buffer=$((old_buffer+1)) ;;
        *'ramoops: no valid data in buffer'*) bad_signature=$((bad_signature+1)) ;;
        *'ramoops: failed to allocate buffer'*) allocation_failure=$((allocation_failure+1)) ;;
        *'init: Command '*'/sys/fs/pstore/console-ramoops-0'*'failed:'*'No such file or directory'*)
            console_missing=$((console_missing+1)) ;;
        *'init: Command '*'/sys/fs/pstore/pmsg-ramoops-0'*'failed:'*'No such file or directory'*)
            pmsg_missing=$((pmsg_missing+1)) ;;
        *'init: Command '*'/sys/fs/pstore/console-ramoops-0'*'failed:'*)
            console_other_failure=$((console_other_failure+1)) ;;
        *'init: Command '*'/sys/fs/pstore/pmsg-ramoops-0'*'failed:'*)
            pmsg_other_failure=$((pmsg_other_failure+1)) ;;
    esac
done
[ "$done_read" = yes ] || exit 1
echo {values}
)"""


def analyze(raw):
    fields = raw.split()
    require(len(fields) == 1+len(KEYS) and fields[0] in MODES and
            all(v.isascii() and v.isdigit() and len(v) <= 7 for v in fields[1:]),
            "invalid kernel counters")
    return dict(slot="b", reboot_mode=fields[0], counts=dict(zip(KEYS, map(int, fields[1:]))),
                retention_verified=False, native_boot_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    require(shell("getprop", "ro.bootmode") in ("normal", "reboot"), "normal crDroid required")
    result = shell("su -c " + shlex.quote(script()))
    check_identity(shell)
    return analyze(result)


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
