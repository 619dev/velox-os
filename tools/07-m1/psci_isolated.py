# SPDX-License-Identifier: AGPL-3.0-only
"""Separately authorized, short-lived PSCI query in a private mount namespace."""
import json
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from psci_status import SCRIPT, analyze

# No storage operations, mountpoint creation, remounts or global mount changes.
ABSENT = """awk '$3=="debugfs" || $2=="/sys/kernel/debug" {bad=1}
END {exit (!NR || bad)}' /proc/mounts"""
PRIVATE = """awk '$5=="/" || $5=="/sys" || $5=="/sys/kernel" {
    if ($5=="/sys") found=1
    for(i=7;i<=NF && $i!="-";i++) if ($i ~ /^(shared|master|propagate_from):/) bad=1
} END {exit (!found || bad)}' /proc/self/mountinfo"""
READONLY = """awk '$3=="debugfs" {
    n++
    if ($2=="/sys/kernel/debug" && $4 ~ /^ro,/) ok=1
} END {exit (n!=1 || !ok)}' /proc/mounts"""


def command():
    inner = f"""set -e
child=$(readlink /proc/self/ns/mnt)
[ -n "$child" ] && [ "$child" != "$1" ] || exit 1
echo isolated
if ! {PRIVATE}; then
    mount -t none -o private none / || exit 1
    mount -t none -o private none /sys || exit 1
fi
{PRIVATE}
echo private
{ABSENT}
[ -d /sys/kernel/debug ] && [ ! -L /sys/kernel/debug ] || exit 1
mount -t debugfs -o ro,nodev,noexec,nosuid debugfs /sys/kernel/debug || exit 1
trap 'umount /sys/kernel/debug' EXIT
{READONLY}
echo readonly
(
{SCRIPT}
)
umount /sys/kernel/debug
trap - EXIT
{ABSENT}
echo removed"""
    return f"""set -e
parent=$(readlink /proc/self/ns/mnt)
[ -n "$parent" ] || exit 1
{ABSENT}
echo initial
unshare -m sh -c {shlex.quote(inner)} check "$parent" || echo stopped
[ "$(readlink /proc/self/ns/mnt)" = "$parent" ] || exit 1
{ABSENT}
echo unchanged"""


def result(raw):
    lines = raw.splitlines()
    require(lines and lines[0] == "initial" and lines[-1] == "unchanged", "check parent mount state")
    if lines[-2] == "stopped":
        phases = ["initial", "isolated", "private", "readonly"]
        stage = next((s for s in reversed(phases) if s in lines), "initial")
        raise ValueError("isolated query stopped after " + stage + ", original mount state unchanged")
    require(lines[:4] == ["initial", "isolated", "private", "readonly"]
            and lines[-2:] == ["removed", "unchanged"], "incomplete isolation evidence")
    return dict(analyze("\n".join(lines[4:-2])), isolated_readonly=True,
                temporary_mount_removed=True, parent_mount_unchanged=True)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    raw = shell("su -c " + shlex.quote(command()))
    check_identity(shell)
    return result(raw)


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2, sort_keys=True))
