# SPDX-License-Identifier: AGPL-3.0-only
"""Compare DSI boot selections locally on Android. Do not return panel IDs."""
import json
import re
import shlex

from device import adb, require, usb_shell
from display_status import PANELS
from initrd_range import check_identity

NAMES = dict(PANELS, AA545_P3_second=PANELS["AA545_P3"]+"_2nd")


def probe():
    markers = "\n".join(f'if(a[1]=="{name}") p="{key}"' for key, name in NAMES.items())
    return r"""set -e
for port in 0 1; do
    awk -v key="msm_drm.dsi_display$port=" '
    NR==1 {
        for(i=1;i<=NF;i++) {
            if($i=="--") break
            if(index($i,key)==1){count++;arg=substr($i,length(key)+1)}
        }
        next
    }
    { value=$0 }
    END {
        if(NR>2 || count>1) exit 1
        n=split(arg,a,":")
        p=(arg==""?"absent":"unknown")
        """ + markers + r"""
        out=""
        for(i=2;i<=n;i++) {
            s=a[i]
            if(s~/^PanelID-0x[0-9a-fA-F]+$/ && length(s)==18) s="id8"
            else if(s~/^PanelID/) s="invalid_id"
            else if(s=="") s="empty"
            else if(s!~/^(config|timing)[0-9][0-9]?$/) s="unknown"
            out=out " " s
        }
        print p,(arg==value?"equal":"different") out
    }' /proc/cmdline "/sys/module/msm_drm/parameters/dsi_display$port"
done"""


def analyze(raw):
    lines = raw.splitlines()
    require(len(lines) == 2, "missing panel selection")
    report = {}
    for port, row in enumerate(lines):
        fields = row.split()
        require(2 <= len(fields) <= 10 and fields[0] in set(NAMES) | {"unknown", "absent"} and
                fields[1] in ("equal", "different") and all(re.fullmatch(
                    r"id8|invalid_id|unknown|empty|(?:config|timing)[0-9]{1,2}", s) for s in fields[2:]),
                "invalid panel selection")
        report[str(port)] = dict(panel=fields[0], param_matches=fields[1] == "equal", fields=fields[2:])
    return report


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    result = analyze(shell("su -c " + shlex.quote(probe())))
    check_identity(shell)
    return result


if __name__ == "__main__":
    print(json.dumps(observe(), sort_keys=True, indent=2))
