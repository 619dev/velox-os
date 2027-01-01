# SPDX-License-Identifier: AGPL-3.0-only
"""Count active DSI outputs and classify boot selector positions without opening DRM."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from panel_position import analyze, probe

OUTPUTS = r"""
for d in /sys/class/drm/card0-DSI-*; do
    [ -d "$d" ] || continue
    case "$(cat "$d/status")" in
        connected) status=connected ;;
        disconnected) status=disconnected ;;
        *) status=unknown ;;
    esac
    case "$(cat "$d/enabled")" in
        enabled) enabled=enabled ;;
        disabled) enabled=disabled ;;
        *) enabled=unknown ;;
    esac
    echo "$status $enabled"
done
"""


def classify(raw):
    rows = raw.splitlines()
    require(2 <= len(rows) <= 6 and all(re.fullmatch(
        "(connected|disconnected|unknown) (enabled|disabled|unknown)", s) for s in rows[2:]),
        "invalid DSI status")
    return dict(analyze("\n".join(rows[:2])), outputs=sorted(rows[2:]), native_boot_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    report = classify(shell("su -c "+shlex.quote(probe()+OUTPUTS)))
    check_identity(shell)
    return report


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
