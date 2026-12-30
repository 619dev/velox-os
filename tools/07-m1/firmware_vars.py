"""Read only selected Fastboot metadata on an already connected bootloader."""
import json
import re

from device import require
from entry import run
from fastboot_rejoin import identify, query
from firmware_check import TARGETS
from usb_watch import registry

KEYS = ("slot-successful:a", "slot-retry-count:a", "slot-retry-count:b",
        *("partition-size:" + name for name in TARGETS))


def parse(key, response):
    require(key in KEYS, "unsupported variable")
    text = response.stdout + "\n" + response.stderr
    matches = re.findall("^" + re.escape(key) + r":[ \t]*([^\r\n]*)", text, re.M)
    if response.returncode:
        require(not matches and "variable not found" in text.lower(), "query failed for " + key)
        return None
    require(len(matches) == 1, "missing or duplicate " + key)
    value = matches[0].strip()
    if key.startswith("partition-size:"):
        require(re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", value), "bad size")
        size = int(value, 16)
        require(size > 0 and size % 512 == 0, "invalid partition size")
        return size
    if key.startswith("slot-retry-count:"):
        require(re.fullmatch("[0-7]", value), "invalid retry count")
        return int(value)
    require(value in ("yes", "no"), "invalid slot state")
    return value


def observe(identity, command=run, scan=registry):
    def sample():
        query(command, scan, identity)
        result = {}
        for key in KEYS:
            require(identify(command, scan) == identity, "Fastboot changed")
            result[key] = parse(key, command("-s", identity[0], "getvar", key))
        return result

    first = sample()
    require(first == sample(), "inconsistent firmware variables")
    query(command, scan, identity)
    return dict(slot="b", query_rounds=2, variables=first, firmware_contents_verified=False)


if __name__ == "__main__":
    print(json.dumps(observe(identify(run, registry)), indent=2, sort_keys=True))
