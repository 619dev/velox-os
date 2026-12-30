"""Query an existing crDroid PSCI debugfs file. Never mount or request a reset."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity

SCRIPT = """set -e
cat /sys/kernel/reboot/mode
file=
while read -r source path kind rest; do
    if [ "$kind" = debugfs ]; then
        case "$path" in
            /sys/kernel/debug|/d) file="$path/psci" ;;
        esac
    fi
done < /proc/mounts
if [ -z "$file" ]; then echo no_standard_mount; exit 0; fi
if [ ! -r "$file" ] || [ ! -f "$file" ] || [ -L "$file" ]; then echo unavailable; exit 0; fi
data=$(cat "$file")
printf '%s\\n' "$data" | while IFS= read -r line; do
    case "$line" in
        PSCIv[0-9]*.[0-9]*) echo "$line" ;;
        'SYSTEM_RESET2 is supported') echo supported ;;
        *SYSTEM_RESET2*) echo error ;;
    esac
done"""


def analyze(raw):
    lines = raw.splitlines()
    require(len(lines) in (2, 3) and lines[0] in ("cold", "warm", "hard", "soft", "gpio"),
            "invalid reboot inventory")
    mode, status, *extra = lines
    version = None
    support = "unknown"
    if status in ("no_standard_mount", "unavailable"):
        require(not extra, "unexpected PSCI data")
    else:
        match = re.fullmatch(r"PSCIv([0-9]{1,3})\.([0-9]{1,3})", status)
        require(match and extra in ([], ["supported"], ["error"]), "invalid PSCI report")
        version = status
        status = "readable"
        if int(match[1]) >= 1:
            support = extra[0] if extra else "not_advertised"
        else:
            require(not extra, "unexpected pre-1.0 features")
    return dict(slot="b", reboot_mode=mode, psci_file=status, version=version,
                system_reset2=support, warm_reset_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    require(shell("getprop", "ro.bootmode") in ("normal", "reboot"), "normal crDroid required")
    result = shell("su -c " + shlex.quote(SCRIPT))
    check_identity(shell)
    return analyze(result)


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
