# SPDX-License-Identifier: AGPL-3.0-only
"""Compare the two different DT cell formats on-device, without returning addresses."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity


PROBE = r"""set -e
cd /sys/firmware/devicetree/base
cells() {
    raw=$(od -An -v -tu1 "$1" 2>/dev/null) || exit 1
    expected=$2
    set -- $raw
    [ "$#" = "$expected" ] || exit 1
    echo "$raw"
}
region() {
    n=0
    for d in "$1" "$1"@*; do
        [ -d "$d" ] || continue
        n=$((n+1))
        match=$d
    done
    [ "$n" = 1 ] || exit 1
    cells "$match/reg" "$2"
}
ac=$(cells 'reserved-memory/#address-cells' 4)
sc=$(cells 'reserved-memory/#size-cells' 4)
dc=$(cells 'soc/#address-cells' 4)
ds=$(cells 'soc/#size-cells' 4)
splash=$(region reserved-memory/splash_region 16)
dump=$(region soc/disp_rdump_region 8)
[ -r chosen ] && [ -x chosen ] || exit 1
count=0
for child in chosen/*; do
    [ -d "$child" ] && [ -e "$child/compatible" ] || continue
    [ -r "$child/compatible" ] || exit 1
    names=$(tr '\000' '\n' < "$child/compatible")
    if printf '%s\n' "$names" | grep -Fxq simple-framebuffer; then count=$((count+1)); fi
done
printf '%s\n' "$ac" "$sc" "$dc" "$ds" "$splash" "$dump" | awk -v count="$count" '
function cell(i, width,   v,j) {
    v=0
    for(j=i;j<i+width;j++) v=v*256+b[j]
    return v
}
{ for(i=1;i<=NF;i++) {
    if($i !~ /^[0-9]+$/ || $i>255) bad=1
    b[++n]=$i
} }
END {
    if(bad || n!=40 || cell(1,4)!=2 || cell(5,4)!=2 || cell(9,4)!=1 || cell(13,4)!=1) exit 1
    a=cell(17,8); x=cell(25,8); d=cell(33,4); y=cell(37,4)
    if(!a || !d || a>=2^48 || !x || x>=2^40 || !y) exit 1
    r=(a==d?"same":(a<=d && d+y<=a+x?"inside":(a<d+y && d<a+x?"overlap":"separate")))
    printf "%.0f %.0f %s %d\n",x,y,r,count
}'"""


def analyze(raw):
    m = re.fullmatch(r"([1-9][0-9]{0,12}) ([1-9][0-9]{0,9}) (same|inside|overlap|separate) ([0-9]{1,3})", raw)
    require(m, "unexpected layout response")
    x, y = int(m[1]), int(m[2])
    require(x < 2**40 and y < 2**32 and (m[3] != "inside" or x > y), "invalid range")
    return dict(splash_bytes=x, dump_bytes=y, splash_reg_bytes=16, dump_reg_bytes=8,
                relation=m[3], dump_contained=m[3] in ("same", "inside") and x >= y,
                chosen_simple_framebuffers=int(m[4]), active_scanout_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    report = analyze(shell("su -c " + shlex.quote(PROBE)))
    check_identity(shell)
    return report


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2, sort_keys=True))
