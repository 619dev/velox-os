# SPDX-License-Identifier: AGPL-3.0-only
"""One authorized double sample of bootloader_message. Never print arbitrary command bytes."""
import json
import re
import shlex
import sys

from recovery_pending import IDENTITY, KNOWN, adb, check_identity, require, usb_shell

SAMPLE = IDENTITY + r"""
for pass in 1 2; do
    set -- $(od -An -v -tu1 -N 2048 "$node")
    [ "$#" = 2048 ] || exit 4
    idx=0 recovery=0 stage=0 cmd=
    for byte in "$@"; do
        case "$byte" in *[!0-9]*|'') exit 5;; esac
        if [ "$idx" -lt 32 ]; then
            cmd="$cmd $byte"
        elif [ "$byte" -ne 0 ]; then
            if [ "$idx" -ge 64 ] && [ "$idx" -lt 832 ]; then recovery=1
            elif [ "$idx" -ge 832 ] && [ "$idx" -lt 864 ]; then stage=1
            fi
        fi
        idx=$((idx+1))
    done
    printf '%s %s %s\n' "$cmd" "$recovery" "$stage"
done
"""


def describe(raw):
    require(len(raw) == 32, "command width")
    name, end, tail = raw.partition(b"\0")
    if not name:
        kind = "empty"
    elif raw == bytes([255])*32:
        kind = "all_ff"
    elif name in KNOWN:
        kind = name.decode("ascii")
    elif re.fullmatch(rb"[ -~]+", name):
        kind = "unknown_ascii"
    else:
        kind = "unknown_binary"
    padding = ("none" if not end else "zero" if not any(tail) else
               "ff" if all(b == 255 for b in tail) else "mixed")
    return dict(category=kind, length=len(name), terminated=bool(end), padding=padding)


def parse(text):
    rows = text.splitlines()
    require(len(rows) == 2, "need two samples")
    results = []
    for row in rows:
        tokens = row.split()
        require(len(tokens) == 34 and all(re.fullmatch("[0-9]{1,3}", t) and int(t) <= 255 for t in tokens)
                and set(tokens[-2:]) <= {"0", "1"}, "invalid BCB summary")
        results.append(bytes(map(int, tokens)))
    first, second = results
    require(first == second, "BCB changed between samples")
    return dict(**describe(first[:32]), stable=True, recovery_zero=not first[32],
                stage_zero=not first[33], all_checked_bytes_zero=not any(first))


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    summary = parse(shell("su -c " + shlex.quote(SAMPLE)))
    check_identity(shell)
    return summary


if __name__ == "__main__":
    try:
        print(json.dumps(observe(), indent=2))
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
