# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only PSCI availability checks. No mount or namespace changes."""
import json
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from psci_status import SCRIPT, analyze as capability

TOOLS = ("unshare", "mount", "umount", "readlink")
CHECK = """set -e
awk '$NF == "debugfs" {n++} END {print n+0}' /proc/filesystems
awk 'BEGIN {state="default"}
{
  for(i=1;i<=NF;i++) {
    if ($i=="--") break
    if ($i ~ /^debugfs=/) {
      n++
      if ($i=="debugfs=on") state="on"
      else if ($i=="debugfs=off") state="off"
      else if ($i=="debugfs=no-mount") state="no-mount"
      else state="unknown"
    }
  }
} END {if(NR!=1 || n>1) print "unknown"; else print state}' /proc/cmdline
if [ -d /sys/kernel/debug ]; then echo 1; else echo 0; fi
for tool in """ + " ".join(TOOLS) + """; do
    if command -v "$tool" >/dev/null; then echo 1; else echo 0; fi
done
""" + SCRIPT


def analyze(raw):
    rows = raw.splitlines()
    stop = 3 + len(TOOLS)
    require(len(rows) >= stop+2 and rows[1] in ("default", "on", "off", "no-mount", "unknown")
            and all(x in ("0", "1") for x in rows[:1]+rows[2:stop]), "invalid debugfs check")
    return dict(capability("\n".join(rows[stop:])), debugfs_registered=rows[0] == "1",
                debugfs_option=rows[1], mountpoint_present=rows[2] == "1",
                tools=dict(zip(TOOLS, (x == "1" for x in rows[3:stop]))))


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    report = analyze(shell("su -c " + shlex.quote(CHECK)))
    check_identity(shell)
    return report


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2, sort_keys=True))
