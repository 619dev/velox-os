# SPDX-License-Identifier: AGPL-3.0-only
"""Check only the prior trial's three labels in the returned Android boot parameters."""
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from target.outcomes import run_suffix

FIELDS = ("RUN", "RETURN", "PMSG")


def probe(token):
    require(run_suffix(token), "missing trial label")
    return """set -e
for f in /proc/cmdline /proc/bootconfig; do
awk '
BEGIN { n=0; r=0; t=0; p=0 }
{
 gsub(/[[:space:]]*=[[:space:]]*/, "=")
 for(i=1;i<=NF;i++){
  if ($i ~ /^VELOX_(RUN|RETURN|PMSG)=/) n++
  if ($i ~ /^VELOX_RUN=("TOKEN"|TOKEN)$/) r++
  if ($i ~ /^VELOX_RETURN=("TOKEN"|TOKEN)$/) t++
  if ($i ~ /^VELOX_PMSG=("TOKEN"|TOKEN)$/) p++
 }
}
END { print n, r, t, p }' "$f"
done
cut -d. -f1 /proc/uptime""".replace("TOKEN", token)


def analyze(text):
    lines = text.splitlines()
    require(len(lines) == 3 and lines[2].isascii() and lines[2].isdigit()
            and len(lines[2]) <= 9, "unexpected uptime")
    result = {}
    for key, row in zip(("cmdline", "bootconfig"), lines[:2]):
        counts = row.split()
        require(len(counts) == 4 and all(v.isascii() and v.isdigit() and len(v) <= 4 for v in counts),
                "bad label counters")
        total, *hits = map(int, counts)
        require(sum(hits) <= total, "inconsistent label totals")
        result[key] = dict(found=total, matches=dict(zip(FIELDS, hits)))
    return dict(result, uptime_seconds=int(lines[2]), velox_pid1_verified=False)


def observe(token, run=adb):
    cmd = probe(token)
    shell = usb_shell(run)
    check_identity(shell)
    result = analyze(shell("su -c " + shlex.quote(cmd)))
    check_identity(shell)
    return result
