# SPDX-License-Identifier: AGPL-3.0-only
"""One authorized B-slot check. Only fixed categories leave the device."""
import json
import shlex
import sys

from images import require
from device import adb, usb_shell
from initrd_range import check_identity

KNOWN = frozenset((b"boot-recovery", b"boot-fastboot", b"bootloader",
                   b"bootonce-bootloader", b"boot-rescue"))

# PJD110 reference GPT: LUN 0, partition 3, one MiB. Never follow an unknown link.
IDENTITY = r"""
set -eu
p=/dev/block/by-name/misc
node=$(readlink -f "$p")
[ "$node" = /dev/block/sda3 ] && [ -b "$node" ] || exit 2
[ "$(blockdev --getsize64 "$node")" = 1048576 ] || exit 3
"""
CHECK = IDENTITY + r"""set -- $(od -An -v -tu1 -N 2048 "$node")
[ "$#" = 2048 ] || exit 4
idx=0 cmd=0 recovery=0 stage=0
for byte in "$@"; do
    case "$byte" in *[!0-9]*|'') exit 5;; esac
    if [ "$byte" -ne 0 ]; then
        if [ "$idx" -lt 32 ]; then cmd=1
        elif [ "$idx" -ge 64 ] && [ "$idx" -lt 832 ]; then recovery=1
        elif [ "$idx" -ge 832 ] && [ "$idx" -lt 864 ]; then stage=1
        fi
    fi
    idx=$((idx+1))
done
printf '%s %s %s\n' "$cmd" "$recovery" "$stage"
"""


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    fields = shell("su -c " + shlex.quote(CHECK)).split()
    require(len(fields) == 3 and set(fields) <= {"0", "1"}, "incomplete BCB classification")
    check_identity(shell)
    return dict(zip(("command_zero", "recovery_zero", "stage_zero"), [x == "0" for x in fields]))


def classify_command(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    modes = sorted(item.decode("ascii") for item in KNOWN)
    cases = ""
    for mode in modes:
        pattern = " ".join(map(str, mode.encode("ascii")))
        cases += f'" {pattern}") echo {mode};; '
    script = IDENTITY + """
set -- $(od -An -v -tu1 -N 32 "$node")
[ "$#" = 32 ] || exit 4
value=
for byte in "$@"; do
    case "$byte" in *[!0-9]*|'') exit 5;; esac
    [ "$byte" -ne 0 ] || break
    value="$value $byte"
done
case "$value" in "") echo empty;; """ + cases + "*) echo other;; esac"
    category = shell("su -c " + shlex.quote(script))
    require(category in (*modes, "empty", "other"), "unknown classification")
    check_identity(shell)
    return category


if __name__ == "__main__":
    try:
        require(sys.argv[1:] in ([], ["--command-only"]), "unknown mode")
        print(json.dumps(classify_command() if sys.argv[1:] else observe(), indent=2))
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
