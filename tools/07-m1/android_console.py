"""Opt-in read of the previous kernel console on crDroid. No raw log leaves the phone."""
import argparse
import json
import shlex

from boot_path import REGION
from device import adb, require, usb_shell
from initrd_range import cell, check_identity
from target.outcomes import STATUS, console_filter, restart_filter, root_fault_filter, run_suffix

CONSOLE = "/sys/fs/pstore/console-ramoops-0"


def probe(run_id=None, *, restart=False, pmsg=False):
    # Validate the optional local label before opening USB. No user-provided paths.
    require(not pmsg or restart, "pmsg requires restart")
    classify = restart_filter(run_id, pmsg=pmsg) if restart else console_filter(run_id)
    return f"""set -e
grep -q ' /sys/fs/pstore pstore ' /proc/mounts
od -An -tx1 {REGION}/console-size
file={CONSOLE}
[ -x /sys/fs/pstore ] || exit 1
if [ ! -e "$file" ]; then echo missing; exit 0; fi
[ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || exit 1
wc -c < "$file"
for pattern in 'Linux version ' 'reboot: Power down' 'reboot: Restarting system' 'Kernel panic' 'VELOX07 waffle pid1 '; do
    grep -Fc "$pattern" "$file" || [ $? = 1 ]
done
classify_console() {{
{classify}
}}
classify_console < "$file"
if [ "$result" = ambiguous ]; then
    ( {root_fault_filter()} ) < "$file"
else
    echo unavailable
fi
wc -c < "$file"
"""


def analyze(raw, run_id=None, *, restart=False):
    require(run_suffix(run_id) or not restart, "restart requires a trial ID")
    rows = [line for line in raw.splitlines() if line.strip()]
    require(len(rows) in (2, 10), "incomplete pstore check")
    capacity = cell(rows[0])
    require(0 < capacity <= 1 << 26, "invalid console capacity")
    report = dict(slot="b", pstore_mounted=True, console_capacity=capacity, readable=False,
                  run_id_matched=False, velox_boot_verified=False, retention_after_poweroff_verified=False)
    if len(rows) == 2:
        require(rows[1] == "missing", "unknown pstore state")
        return report
    require(all(s.strip().isdigit() for s in rows[1:7]+rows[9:]), "invalid log counters")
    size, kernel, poweroff, resets, panic, markers = map(int, rows[1:7])
    require(size == int(rows[9]) and 0 < size <= capacity, "inconsistent console size")
    outcome, fault = rows[7:9]
    require(outcome in {*STATUS, "absent", "ambiguous"} and
            fault in ("unavailable", "root-mount-panic", "strict-init-stop", "inconclusive"), "unknown category")
    require((outcome == "ambiguous") == (fault != "unavailable"), "inconsistent fault result")
    if fault == "strict-init-stop":
        require((markers, panic, poweroff, resets) == (0, 0, 1, 0) and kernel <= 1,
                "conflicting strict stop events")
    if outcome == "absent":
        require(not markers and not panic, "unclassified events")
    if outcome in STATUS:
        require(markers == 1 and not panic and kernel <= 1
                and (poweroff, resets) == ((0, 1) if restart else (1, 0))
                and (not restart or outcome == "board"),
                "conflicting console events")
    return dict(report, readable=True, console_bytes=size, kernel_lines=kernel,
                poweroff_lines=poweroff, restart_lines=resets, panic_lines=panic,
                marker_lines=markers, previous_pid1_category=outcome, previous_fault=fault,
                run_id_matched=run_id is not None and outcome in STATUS)


def observe(run=adb, *, run_id=None, restart=False, pmsg=False):
    command = probe(run_id, restart=restart, pmsg=pmsg)
    shell = usb_shell(run)
    check_identity(shell)
    require(shell("getprop", "ro.bootmode") in ("normal", "reboot"), "normal crDroid required")
    raw = shell("su -c " + shlex.quote(command))
    check_identity(shell)
    return analyze(raw, run_id, restart=restart)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id")
    parser.add_argument("--expect-restart", action="store_true")
    parser.add_argument("--expect-pmsg", action="store_true")
    args = parser.parse_args()
    print(json.dumps(observe(run_id=args.run_id, restart=args.expect_restart, pmsg=args.expect_pmsg), indent=2, sort_keys=True))
