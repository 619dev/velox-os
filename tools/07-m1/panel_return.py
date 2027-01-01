# SPDX-License-Identifier: AGPL-3.0-only
"""Read only fixed categories after an authorized panel trial."""
import shlex
import time

from device import adb, require, usb_shell
from initrd_range import check_identity
from target.outcomes import run_suffix
from trial_return import REASONS


def probe(token):
    require(run_suffix(token), "missing label")
    return r"""set -e
cut -d. -f1 /proc/uptime
for f in /proc/cmdline /proc/bootconfig; do
awk '
{
 gsub(/[[:space:]]*=[[:space:]]*/, "=")
 for(i=1;i<=NF;i++){
  if ($i ~ /^VELOX_RUN=("TOKEN"|TOKEN)$/) r++
  if ($i ~ /^VELOX_PANEL=("TOKEN"|TOKEN)$/) p++
 }
}
END { print r+0, p+0 }' "$f"
done
f=/sys/fs/pstore/console-ramoops-0
if ! [ -x /sys/fs/pstore ]; then echo unavailable
elif ! [ -e "$f" ]; then echo missing
elif ! [ -r "$f" ]; then echo unavailable
else
awk '
/VELOX07 waffle pid1 .* run=TOKEN$/ {hits++}
/Kernel panic/ {panic++}
/[Ww]atchdog/ {wdog++}
END {print hits+0, panic+0, wdog+0}' "$f"
fi""".replace("TOKEN", token)


def analyze(raw):
    lines = raw.splitlines()
    require(len(lines) == 4, "incomplete return sample")

    def counters(row, keys):
        parts = row.split()
        require(len(parts) == len(keys) and all(v.isascii() and v.isdigit() and len(v) <= 9 for v in parts),
                "invalid return counts")
        return dict(zip(keys, map(int, parts)))

    console = lines[3] if lines[3] in ("missing", "unavailable") else counters(
        lines[3], ("panel_markers", "panic", "watchdog"))
    return dict(counters(lines[0], ("uptime_seconds",)), console=console,
                cmdline=counters(lines[1], ("run", "panel")), bootconfig=counters(lines[2], ("run", "panel")))


def observe(lock, run=adb):
    script = probe(lock.read_text())
    shell = usb_shell(run)
    check_identity(shell)
    props = {}
    for name in ("ro.boot.bootreason", "sys.boot.reason"):
        value = shell("getprop", name)
        props[name] = value if value in REASONS else "other" if value else "missing"
    start = time.time()
    result = analyze(shell("su -c "+shlex.quote(script)))
    stop = time.time()
    check_identity(shell)
    return dict(result, reasons=props, host_elapsed_floor=int(start-lock.stat().st_mtime),
                sample_seconds_ceil=int(stop-start)+1, native_boot_verified=False)
