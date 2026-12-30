"""Filter the PJD110 bootconfig on-device and compare with Velox's early checks."""
import json
import re
import shlex

from device import adb, require, usb_shell
from early_args import EXPECTED
from initrd_range import check_identity

LIVE_COMPAT = ("qcom,pineapple-mtp", "qcom,pineapple", "qcom,pineapplep-mtp",
               "qcom,pineapplep", "qcom,mtp")
LIVE_IDS = (557, 131072, 577, 131072)


def properties():
    return (b"".join(s.encode() + b"\0" for s in LIVE_COMPAT),
            b"".join(n.to_bytes(4, "big") for n in LIVE_IDS))


# Count bytes in the C locale. Only the six identity lines leave the phone.
COMMAND = r"""export LC_ALL=C
n=0; total=0; longest=0
while IFS= read -r line; do
    len=${#line}
    n=$((n+1))
    total=$((total+len+1))
    if [ "$len" -gt "$longest" ]; then longest=$len; fi
    case "$line" in
        @KEYS@) printf 'key:%s\n' "$line" ;;
    esac
done < /proc/bootconfig
echo "stats:$n $total $longest"
od -An -v -tx1 /sys/firmware/devicetree/base/compatible | tr -d ' \n'
echo
od -An -v -tx1 /sys/firmware/devicetree/base/qcom,msm-id | tr -d ' \n'
echo done
""".replace("@KEYS@", "|".join("androidboot."+key+"[[:space:]]*" for key in EXPECTED))


def analyze(raw):
    rows = raw.splitlines()
    require(len(rows) >= 3 and rows[-1].endswith("done"), "incomplete identity sample")
    stats = re.fullmatch(r"stats:(\d+) (\d+) (\d+)", rows[-3])
    require(stats and rows[-2] and rows[-1][:-4], "missing identity inputs")
    count, total, longest = map(int, stats.groups())
    require(count > 0 and longest < total and count <= total, "empty bootconfig")
    keys = {}
    for row in rows[:-3]:
        match = re.fullmatch(r"key:androidboot\.(\w+)\s.*", row)
        require(match and match[1] in EXPECTED, "unexpected selected line")
        key = match[1]
        exact = row == f'key:androidboot.{key} = "{EXPECTED[key]}"'
        keys[key] = "duplicate" if key in keys else ("match" if exact else "different")
    for key in EXPECTED:
        keys.setdefault(key, "missing")
    compat, ids = properties()
    matched = rows[-2] == compat.hex() and rows[-1][:-4] == ids.hex()
    return dict(fields=keys, lines=count, rendered_bytes=total, longest_line_bytes=longest,
                fits_reader=longest <= 4094, live_pair_matches=matched,
                compatible=list(LIVE_COMPAT) if matched else None,
                msm_cells=list(LIVE_IDS) if matched else None, velox_boot_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    raw = shell("su -c " + shlex.quote(COMMAND))
    check_identity(shell)
    return analyze(raw)


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2, sort_keys=True))
