# SPDX-License-Identifier: AGPL-3.0-only
"""Classify the selector location and tokenizer hazards without returning command lines."""
import json
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from panel_args import patterns
from rehearse import record


def probe():
    primary, secondary = patterns(record("panel-live")["selectors"], record("panel-modes"))
    require(not secondary, "expected one display selector")
    template = "msm_drm.dsi_display0="+primary
    program = r"""
NR==1 { dt=$0 }
{
    line=$0
    pos=0; count=0; size=0; valid=0; quotes=0; separator=0; offset=0
    while (match(line,/[^ \t\r\n]+/)) {
        word=substr(line,RSTART,RLENGTH)
        at=offset+RSTART
        offset+=RSTART+RLENGTH-1
        line=substr(line,RSTART+RLENGTH)
        if(word=="--") { separator=at; break }
        if(index(word,"\"")) quotes++
        if(word !~ /^msm[-_]drm[.]dsi[-_]display/) continue
        count++
        pos=at
        size=length(word)
        if(size!=length(pattern)) continue
        for(j=1;j<=size;j++){
            c=substr(pattern,j,1)
            v=substr(word,j,1)
            if(c=="#" ? v!~/^[0-9a-fA-F]$/ : c!=v) break
        }
        if(j>size) valid++
    }
    print length($0), index($0,dt), count, pos, size, valid, quotes, separator
}
END {if(NR!=2)exit 1}
"""
    return r"""set -e
export LC_ALL=C
{ tr '\000' '\n' < /sys/firmware/devicetree/base/chosen/bootargs
cat /proc/cmdline
} | awk -v """ + shlex.quote("pattern="+template) + " " + shlex.quote(program)


def analyze(raw):
    rows = raw.splitlines()
    require(len(rows) == 2, "missing display argument sample")
    report = {}
    for name, row in zip(("chosen", "proc"), rows):
        parts = row.split()
        require(len(parts) == 8 and all(s.isascii() and s.isdigit() and len(s) <= 5 for s in parts),
                "invalid selector counters")
        length, first, count, pos, size, valid, quotes, stop = map(int, parts)
        require(0 < length <= 65536 and max(first, count, quotes, stop) <= length and
                valid <= count and bool(count) == bool(pos) == bool(size) and
                pos+size <= (stop or length+1), "invalid selector positions")
        report[name] = dict(length=length, chosen_at=first, count=count, start=pos, size=size,
                            matching=valid, quoted_tokens=quotes, separator=stop)
    dt, proc = report.values()
    require(dt["chosen_at"] == 1 and (not proc["chosen_at"] or
            proc["chosen_at"] + dt["length"] - 1 <= proc["length"]), "inconsistent command extent")
    return report


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    report = analyze(shell("su -c "+shlex.quote(probe())))
    check_identity(shell)
    return report


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
