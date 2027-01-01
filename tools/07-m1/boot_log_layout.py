# SPDX-License-Identifier: AGPL-3.0-only
"""Check two reservation descriptors and a driver link. Never open a log."""
import json
import shlex

from device import adb, require, usb_shell
from display_status import regions, parse_regions
from initrd_range import check_identity

NAMES = "aop_tme_uefi_merged_region botloader_mem"
SCRIPT = "set -e\n" + regions(NAMES) + r"""
for name in REGION_NAMES; do
    count=0
    for d in "$base/$name" "$base/$name"@*; do
        [ -d "$d" ] || continue
        count=$((count+1))
        node=$d
    done
    if [ "$count" != 1 ] || ! [ -x "$node" ]; then echo unknown unknown; continue; fi
    if ! [ -e "$node/status" ]; then status=default
    elif [ -r "$node/status" ]; then
        case "$(tr -d '\000' < "$node/status")" in
            ok|okay) status=enabled ;;
            disabled) status=disabled ;;
            *) status=unknown ;;
        esac
    else status=unknown
    fi
    if [ -e "$node/no-map" ]; then echo "$status nomap"; else echo "$status mapped"; fi
done
driver=/sys/bus/platform/drivers/bootloader_log
if ! [ -d "$driver" ]; then echo not_visible
elif ! [ -x "$driver" ] || ! [ -r "$driver" ]; then echo unavailable
else
    n=0
    for link in "$driver"/*; do
        [ -L "$link" ] && [ -L "$link/of_node" ] || continue
        [ "$(readlink -f "$link/of_node")" = /sys/firmware/devicetree/base/soc/bootloader_log ] || continue
        [ "$(readlink -f "$link/driver")" = "$driver" ] || continue
        n=$((n+1))
    done
    echo "$n"
fi""".replace("REGION_NAMES", NAMES)


def analyze(raw):
    lines = raw.splitlines()
    require(len(lines) == 4, "unexpected layout response")
    match, outer, inner = parse_regions(lines[0])
    result = dict(relation=match[3], log_contents_read=False, native_boot_verified=False)
    for name, row, length, state in (("firmware", lines[1], outer, match[4]),
                                     ("boot_log", lines[2], inner, match[5])):
        status, mapping = row.split()
        require(status in ("default", "enabled", "disabled", "unknown")
                and mapping in ("nomap", "mapped", "unknown"), "unexpected region metadata")
        result[name] = dict(status=status, mapping=mapping, length=length, reg=state)
    require(lines[3] in ("not_visible", "unavailable", "0", "1"), "unexpected binding")
    result["driver"] = {"0": "no_match", "1": "bound"}.get(lines[3], lines[3])
    return result


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    result = analyze(shell("su -c "+shlex.quote(SCRIPT)))
    check_identity(shell)
    return result


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
