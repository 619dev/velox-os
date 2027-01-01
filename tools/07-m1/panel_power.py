# SPDX-License-Identifier: AGPL-3.0-only
"""Count display regulator links only. No voltage, state or control files."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from rehearse import record
from target.panel_rails import checks


def probe():
    manifest = checks(record("panel-resources"))
    lines = [r"""set -e
root=/sys/class/regulator
[ -d "$root" ] && [ -r "$root" ] || exit 1
matches() {
    [ "$(readlink -f "$item/subsystem")" = "$root" ] &&
    [ "$(readlink -f "$item/device/of_node")" = "$1" ] &&
    [ "$(readlink -f "$item/device/driver")" = "$2" ] &&
    [ "$(readlink -f "$item/device/driver/module")" = "$3" ]
}"""]
    # Resolve each of_node only once, even on systems with hundreds of regulators.
    for i in range(len(manifest)):
        lines.append(f"n{i}=0 m{i}=0")
    lines.append(r"""for item in "$root"/*; do
    [ -L "$item/of_node" ] || continue
    node=$(readlink -f "$item/of_node")
    case "$node" in""")
    for i, (node, *links) in enumerate(manifest):
        lines.append(f"    {shlex.quote(node)}) n{i}=$((n{i}+1))")
        lines.append(f"        if matches {shlex.join(links)}; then m{i}=$((m{i}+1)); fi ;;")
    lines.append("    esac\ndone")
    for i in range(len(manifest)):
        lines.append(f'echo "$n{i} $m{i}"')
    return "\n".join(lines)


def analyze(raw):
    rows = raw.splitlines()
    require(len(rows) == 8 and all(re.fullmatch(r"[0-9]{1,3} [0-9]{1,3}", row) for row in rows),
            "invalid display regulator counts")
    counts = [list(map(int, row.split())) for row in rows]
    require(all(matches <= found for found, matches in counts), "inconsistent display regulator counts")
    return dict(system="crDroid", counts=counts, unique=all(row == [1, 1] for row in counts),
                native_boot_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    result = analyze(shell("su -c " + shlex.quote(probe())))
    check_identity(shell)
    return result


if __name__ == "__main__":
    print(json.dumps(observe(), sort_keys=True))
