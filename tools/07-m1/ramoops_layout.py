"""Read-only ramoops metadata. Compare addresses in memory, never in reports."""
import shlex

from boot_path import REGION
from device import require
from initrd_range import check_identity

SCRIPT = f"""set -e
cd /sys/module/ramoops/parameters
cat mem_address mem_size console_size pmsg_size
cd {REGION}
for key in reg size alloc-ranges; do
    if [ -f "$key" ]; then echo yes; else echo no; fi
done
od -An -tx1 mem-type
grep -q ' /sys/fs/pstore pstore ' /proc/mounts
[ -x /sys/fs/pstore ]
for name in console-ramoops-0 pmsg-ramoops-0; do
    if [ -f "/sys/fs/pstore/$name" ]; then echo present; else echo missing; fi
done"""


def parse(raw):
    rows = raw.splitlines()
    require(len(rows) == 10 and all(x.isascii() and x.isdigit() for x in rows[:4])
            and all(x in ("yes", "no") for x in rows[4:7])
            and all(x in ("present", "missing") for x in rows[8:]), "invalid ramoops response")
    address, total, console, pmsg = map(int, rows[:4])
    require(0 < address < 2**64 - total and address % 4096 == 0
            and 0 < console + pmsg <= total <= 1 << 26, "invalid ramoops range")
    kind = "".join(rows[7].split())
    require(kind in ("00000000", "00000001", "00000002"), "unrecognized memory type")
    return address, dict(total_bytes=total, console_bytes=console, pmsg_bytes=pmsg,
                         has_reg=rows[4] == "yes", has_size=rows[5] == "yes",
                         has_alloc_ranges=rows[6] == "yes", dt_mem_type=int(kind, 16),
                         console_file=rows[8], pmsg_file=rows[9])


def sample(shell):
    check_identity(shell)
    require(shell("getprop", "ro.bootmode") in ("normal", "reboot"), "normal crDroid required")
    raw = shell("su -c " + shlex.quote(SCRIPT))
    check_identity(shell)
    return parse(raw)


def compare(before, after):
    return dict(slot="b", ordinary_android_reboots=1, same_base=before[0] == after[0],
                before=before[1], after=after[1], contents_read=False,
                retention_verified=False, velox_boot_verified=False)
