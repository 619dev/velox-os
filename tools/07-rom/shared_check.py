# SPDX-License-Identifier: AGPL-3.0-only
"""Check only the four current B logical devices with a separate read-only grant."""
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys

from images import OUT, digest, record, require
from compact_lab import SHARED, manifest
from rom import NAME
from device import usb_shell
from initrd_range import check_identity


def compare(name,part):
    require(name in SHARED and re.fullmatch("[0-9a-f]{64}",part["sha256"]) and
            type(part["size"]) is int and 0<part["size"]<2**31,"invalid reference")
    return f"""
set -eu
[ "$(getprop ro.boot.slot_suffix)" = _b ] || exit 2
node=$(readlink -f /dev/block/mapper/{name}_b) || exit 3
case "$node" in /dev/block/dm-[0-9]|/dev/block/dm-[0-9][0-9]) ;; *) echo unmapped;exit;; esac
[ -b "$node" ] && [ "$(cat /sys/class/block/${{node##*/}}/dm/name)" = {name}_b ] || {{ echo unmapped;exit; }}
[ "$(blockdev --getsize64 "$node")" = {part["size"]} ] || {{ echo size_mismatch;exit; }}
sum=$(sha256sum "$node") || exit 4
[ "$(readlink -f /dev/block/mapper/{name}_b)" = "$node" ] || exit 5
if [ "${{sum%% *}}" = {part["sha256"]} ]; then echo match; else echo different; fi
"""


def run(*args):
    adb=Path.home()/"Library/Android/sdk/platform-tools/adb"
    result=subprocess.run([adb,*args],capture_output=True,text=True,timeout=150)
    require(result.returncode==0,"read failed")
    return result.stdout


def observe(stock):
    require(digest(stock)==record("receipt")["zip_sha256"],"unexpected source")
    original,rom=manifest(stock),manifest(OUT/NAME)
    require(all(original[n]==rom[n] for n in SHARED),"different ROM targets")
    shell=usb_shell(run)
    check_identity(shell)
    results={}
    for name in sorted(SHARED):
        status=shell("su -c "+shlex.quote(compare(name,original[name])))
        require(status in ("unmapped","size_mismatch","match","different"),"unexpected status")
        results[name]=status
    check_identity(shell)
    return results


if __name__=="__main__":
    print(json.dumps(observe(Path(sys.argv[1])),indent=2))
