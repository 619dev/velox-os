# SPDX-License-Identifier: AGPL-3.0-only
"""Check the PJD110 DRM sysfs route without opening DRM devices."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity

PROBE = r"""set -e
cards=0
links=0
device=0
driver=/sys/bus/platform/drivers/msm_drm
node=/sys/firmware/devicetree/base/soc/qcom,mdss_mdp@ae00000
for c in /sys/class/drm/card*; do
    [ -L "$c" ] || continue
    case "${c##*card}" in ""|*[!0-9]*) continue ;; esac
    cards=$((cards+1))
    [ "$c" = /sys/class/drm/card0 ] || continue
    [ "$(cat "$c/dev")" = 226:0 ] || continue
    [ "$(readlink -f /sys/dev/char/226:0)" = "$(readlink -f "$c")" ] || continue
    device=1
    [ "$(readlink -f "$c/device/of_node")" = "$node" ] || continue
    [ "$(readlink -f "$c/device/driver")" = "$driver" ] || continue
    [ "$(readlink -f "$driver/module")" = /sys/module/msm_drm ] || continue
    for item in "$driver"/*; do
        [ -L "$item" ] || continue
        [ "$(readlink -f "$item")" = "$(readlink -f "$c/device")" ] || continue
        links=$((links+1))
    done
done
echo "$cards $device $links"
"""


def analyze(raw):
    require(re.fullmatch(r"[0-9]{1,3} [01] [0-9]{1,3}\n?", raw), "invalid DRM counts")
    cards, device, links = map(int, raw.split())
    require(cards >= device and (device or not links), "inconsistent DRM route")
    return dict(cards=cards, card0_matches=bool(device), owner_links=links,
                unique=cards == device == links == 1, native_boot_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    result = analyze(shell("su -c " + shlex.quote(PROBE)))
    check_identity(shell)
    return result


if __name__ == "__main__":
    print(json.dumps(observe(), sort_keys=True))
