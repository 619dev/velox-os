# SPDX-License-Identifier: AGPL-3.0-only
"""Classify the boot display without reading pixels, EDID, physical memory or serials."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity

PANELS = {
    "AA545_P3": "qcom,mdss_dsi_panel_AA545_P_3_A0005_dsc_cmd",
    "AA545_P1": "qcom,mdss_dsi_panel_AA545_P_1_A0006_dsc_cmd",
    "VT_video": "qcom,mdss_dsi_vtdr6130_fhd_plus_vid",
    "VT_cmd": "qcom,mdss_dsi_vtdr6130_fhd_plus_cmd",
}


def probe():
    choices = "\n".join(f'    {node}) echo {key} ;;' for key, node in PANELS.items())
    return r"""set -e
panel() {
    case "${1%%:*}" in
""" + choices + r"""
    '') echo absent ;;
    *) echo unknown ;;
    esac
}
arg=$(awk '{for(i=1;i<=NF;i++){if($i=="--")break;if(sub(/^msm_drm[.]dsi_display0=/,"",$i)) print $i}}' /proc/cmdline)
panel "$arg"
param=/sys/module/msm_drm/parameters/dsi_display0
if [ -r "$param" ]; then value=$(cat "$param"); panel "$value"; else echo unavailable; fi
for d in /sys/class/drm/card*-DSI-*; do
    [ -d "$d" ] || continue
    case "$(cat "$d/status")" in
        connected) state=connected ;;
        disconnected) state=disconnected ;;
        *) state=unknown ;;
    esac
    echo "connector $state"
    awk 'match($0, /[0-9]+x[0-9]+/) {
        size=substr($0,RSTART,RLENGTH)
        if(!seen[size]++) print "mode",size
    }'  "$d/modes"
done
""" + regions("splash_region disp_rdump_region")


def regions(names):
    require(re.fullmatch(r"[a-z0-9_]+ [a-z0-9_]+", names), "invalid reservation names")
    return r"""base=/sys/firmware/devicetree/base/reserved-memory
for name in REGION_NAMES; do
    count=0
    for node in "$base/$name" "$base/$name"@*; do
        [ -d "$node" ] || continue
        count=$((count+1))
        path="$node/reg"
    done
    if [ ! -r "$base" ] || [ ! -x "$base" ]; then echo end unavailable
    elif [ "$count" = 0 ]; then echo end missing
    elif [ "$count" != 1 ]; then echo end ambiguous
    elif [ ! -r "$path" ]; then echo end unavailable
    elif od -An -v -tu1 "$path" 2>/dev/null; then echo end read
    else echo end unavailable
    fi
done | awk '
BEGIN { n=0; i=0 }
$1=="end" {
  state[n]=$2
  l[n]=0
  if($2=="read") {
    if(i==16 && !bad) {s[n]=a; l[n]=b; state[n]=(b>0?"single":"zero")}
    else state[n]="invalid"
  }
  n++; i=0; a=0; b=0; bad=0; next
}
{
  for(j=1;j<=NF;j++){
    if($j !~ /^[0-9]+$/ || $j>255) bad=1
    if(i++<8) a=a*256+$j; else b=b*256+$j
    if(a>=2^48 || b>=2^40) bad=1
  }
}
END {
  if(n!=2) exit 1
  how="unknown"
  if(l[0]>0 && l[1]>0) {
    how="separate"
    if(s[0]<s[1]+l[1] && s[1]<s[0]+l[0]) how="overlap"
    if(s[0]<=s[1] && s[0]+l[0]>=s[1]+l[1]) how="contains"
  }
  printf "regions %.0f %.0f %s %s %s\n",l[0],l[1],how,state[0],state[1]
}'""".replace('REGION_NAMES', names)


def analyze(raw):
    rows = raw.splitlines()
    known = set(PANELS) | {"absent", "unknown"}
    require(3 <= len(rows) <= 64 and rows[0] in known and rows[1] in known | {"unavailable"},
            "invalid panel sample")
    connectors = []
    for line in rows[2:-1]:
        if line in ("connector connected", "connector disconnected", "connector unknown"):
            connectors.append(dict(status=line.split()[1], modes=[]))
        else:
            require(connectors and re.fullmatch(r"mode [1-9][0-9]{1,3}x[1-9][0-9]{1,3}", line),
                    "invalid display mode")
            connectors[-1]["modes"].append(line.split()[1])
    match, splash, dump = parse_regions(rows[-1])
    return dict(cmdline_panel=rows[0], module_panel=rows[1], connectors=connectors,
                splash_state=match[4], dump_state=match[5], splash_bytes=splash, dump_bytes=dump, relation=match[3], velox_display_verified=False)


def parse_regions(line):
    state = r" (missing|ambiguous|unavailable|invalid|single|zero)"
    match = re.fullmatch(r"regions ([0-9]{1,13}) ([0-9]{1,13}) (unknown|separate|overlap|contains)"
                         + state * 2, line)
    require(match, "invalid display regions")
    splash, dump = int(match[1]), int(match[2])
    require(all(size < 2**40 and (size > 0) == (kind == "single")
                for size, kind in ((splash, match[4]), (dump, match[5]))) and
            (min(splash, dump) > 0) == (match[3] != "unknown") and
            (match[3] != "contains" or splash >= dump), "inconsistent display regions")
    return match, splash, dump


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    report = analyze(shell("su -c " + shlex.quote(probe())))
    check_identity(shell)
    return report


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2, sort_keys=True))
