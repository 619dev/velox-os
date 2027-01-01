# SPDX-License-Identifier: AGPL-3.0-only
"""Consent required. The Oplus proc callback NUL-terminates its RAM buffer."""
import json
import shlex
import sys

from device import adb, require, usb_shell
from initrd_range import check_identity

KEYS = ("nonempty", "fastboot_mode", "kernel_size", "stock_size", "panel_size",
        "kernel_magic_check", "exit_announcement", "size_failure", "stack_failure",
        "map_failure", "exit_failure", "dt_overlap", "dtbo_failure", "over_limit")

# Match only fixed size literals from the reviewed stock/panel Image and their
# page-aligned lengths. No arbitrary log text or addresses leave the device.
AWK = r"""
{
 s=tolower($0)
 if (length(s)) seen=1
 if (index(s,"fastboot mode")) fast++
 if (s ~ /kernel *size/) {
  sizes++
  if (s ~ /(^|[^0-9a-z])(0x0*(21fda00|21fe000)|35641856|35643392)([^0-9a-z]|$)/) stock++
  if (s ~ /(^|[^0-9a-z])(0x0*(242da00|242e000)|37935616|37937152)([^0-9a-z]|$)/) panel++
 }
 if (index(s,"kernel mode check 32/64")) magic++
 if (index(s,"shutting down uefi boot services")) announcement++
 if (index(s,"failed to get size of kernel region")) size_error++
 if (index(s,"error getting kernel stack protocol")) stack_error++
 if (index(s,"failed to allocate pages for memory map")) map_error++
 if (index(s,"can not shutdown uefi boot services")) exit_error++
 if (index(s,"dtb header can get corrupted due to runtime kernel size")) overlap++
 if (index(s,"bootlinux: failed to get dtbo image")) dtbo++
 if (index(s,"kernel size is over the limit")) limit++
}
END {
 print seen+0,fast+0,sizes+0,stock+0,panel+0,magic+0,announcement+0,size_error+0,stack_error+0,map_error+0,exit_error+0,overlap+0,dtbo+0,limit+0
}
"""
SCRIPT = """set -e
f=/proc/bootloader_log
if ! [ -r "$f" ] || [ -L "$f" ]; then echo unavailable; exit 0; fi
LC_ALL=C awk """ + shlex.quote(AWK) + ' "$f" 2>/dev/null'


def analyze(raw):
    result = dict(native_boot_verified=False, trial_attribution_verified=False)
    if raw == "unavailable":
        return dict(result, available=False)
    counts = raw.split()
    require(len(counts) == len(KEYS) and all(n.isascii() and n.isdigit() and len(n) <= 5
            and int(n) <= 65536 for n in counts) and counts[0] in ("0", "1"), "invalid log counts")
    return dict(result, available=True, counts=dict(zip(KEYS, map(int, counts))))


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    result = analyze(shell("su -c " + shlex.quote(SCRIPT)))
    check_identity(shell)
    return result


if __name__ == "__main__":
    require(sys.argv[1:] == ["--allow-ram-terminator"], "need consent for the RAM terminator")
    print(json.dumps(observe(), indent=2))
