# SPDX-License-Identifier: AGPL-3.0-only
"""Two authorized, on-device BCB classifications. No raw field leaves the phone."""
import json
import shlex
import sys

from recovery_pending import IDENTITY, adb, check_identity, require, usb_shell


def pattern(value):
    return " ".join(map(str, value.ljust(32, b"\0")))


CHECK = IDENTITY + r"""
set -- $(od -An -v -tu1 -N 2048 "$node")
[ "$#" = 2048 ] || exit 4
i=0 command= status=0 recovery=0 stage=0 reserved=0
for b in "$@"; do
    case "$b" in *[!0-9]*|'') exit 5;; esac
    if [ "$i" -lt 32 ]; then
        command="$command $b"
    elif [ "$b" -ne 0 ]; then
        if [ "$i" -lt 64 ]; then status=1
        elif [ "$i" -lt 832 ]; then recovery=1
        elif [ "$i" -lt 864 ]; then stage=1
        else reserved=1
        fi
    fi
    i=$((i+1))
done
case "$command" in
    " EMPTY") label=empty;;
    " ONCE") label=once;;
    *) label=other;;
esac
printf '%s %s %s %s %s\n' "$label" "$status" "$recovery" "$stage" "$reserved"
""".replace("EMPTY", pattern(b"")).replace("ONCE", pattern(b"bootonce-bootloader"))


def observe(run=adb):
    shell = usb_shell(run)
    samples = []
    for _ in range(2):
        check_identity(shell)
        row = shell("su -c " + shlex.quote(CHECK)).split()
        require(len(row) == 5 and row[0] in {"empty", "once", "other"} and
                set(row[1:]) <= {"0", "1"}, "incomplete BCB classification")
        samples.append(row)
    check_identity(shell)
    require(samples[0] == samples[1], "BCB classification changed")
    label, *flags = samples[0]
    return dict(command=label, classifications_match=True,
                **{key+"_zero": flag == "0" for key, flag in
                   zip(("status", "recovery", "stage", "reserved"), flags)})


if __name__ == "__main__":
    try:
        print(json.dumps(observe(), indent=2))
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
