# SPDX-License-Identifier: AGPL-3.0-only
"""Classify the physical GPIO volume-down route using sysfs metadata only."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity

PROBE = r"""set -e
node=/sys/firmware/devicetree/base/soc/gpio_keys
driver=/sys/bus/platform/drivers/gpio-keys
found=0
bound=0
keys=0
mapped=0
for event in /sys/class/input/event*; do
    [ -L "$event" ] || continue
    input="$event/device"
    device="$input/device"
    [ -L "$device/of_node" ] || continue
    [ "$(readlink -f "$device/of_node")" = "$node" ] || continue
    found=$((found+1))
    [ "$(readlink -f "$device/driver")" = "$driver" ] || continue
    [ ! -L "$driver/module" ] || continue
    [ "$(cat "$input/phys")" = gpio-keys/input0 ] || continue
    bound=$((bound+1))
    [ "$(cat "$input/capabilities/key")" = "4000000000000 0" ] || continue
    keys=$((keys+1))
    dev=$(cat "$event/dev")
    case "$dev" in 13:*) ;; *) continue ;; esac
    case "${dev#13:}" in ""|*[!0-9]*) continue ;; esac
    [ "$(readlink -f "/sys/dev/char/$dev")" = "$(readlink -f "$event")" ] || continue
    mapped=$((mapped+1))
done
echo "$found $bound $keys $mapped"
"""


def analyze(raw):
    require(re.fullmatch(r"[0-9]{1,3}( [0-9]{1,3}){3}", raw), "invalid input counts")
    found, bound, keys, mapped = map(int, raw.split())
    require(found >= bound >= keys >= mapped, "inconsistent input counts")
    return dict(gpio_events=found, driver_matches=bound, volume_down_only=keys, device_matches=mapped,
                unique=found == mapped == 1, input_opened=False, native_boot_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    result = analyze(shell("su -c " + shlex.quote(PROBE)))
    check_identity(shell)
    return result


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
